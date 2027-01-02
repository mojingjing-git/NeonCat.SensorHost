using System.Collections.Concurrent;
using System.Globalization;
using NeonCat.Protocol;
using NeonCat.SensorHost.Server;

namespace NeonCat.SensorHost.Providers;

/// <summary>
/// Pure Win32 advapi32.dll real-time ETW network exclusion provider subscribing to
/// Microsoft-Windows-Kernel-Network ({7dd42a49-5329-4832-8dfd-43d979153a88}) TCP/UDP send/recv events
/// using NativeAOT-compatible [UnmanagedCallersOnly] callbacks and GCHandle user context.
///
/// Privacy &amp; Overhead Guarantees:
/// - Zero NuGet dependencies (pure advapi32.dll P/Invoke).
/// - Zero overhead when disabled or when rule list is empty (ETW session is never started).
/// - Strict privacy boundary: aggregates ONLY per-interface / total excluded Rx/Tx byte deltas and counters;
///   NEVER retains or emits raw remote IPs, ports, or process names over IPC.
/// </summary>
public sealed unsafe partial class NativeEtwNetworkProvider : IDisposable
{
    public const string SessionNamePrefix = "NeonCatNativeNet_";

    public static readonly Guid MicrosoftWindowsKernelNetworkProviderGuid =
        new("7dd42a49-5329-4832-8dfd-43d979153a88");

    /// <summary>Microsoft-Windows-Kernel-Network keyword mask: KERNEL_NETWORK_KEYWORD_IPV4 (0x10) | IPV6 (0x20).</summary>
    public const ulong KernelNetworkKeywordIpv4AndIpv6 = 0x30UL;

    // Task & Opcode constants for Microsoft-Windows-Kernel-Network manifest events.
    internal const ushort TcpTaskId = 10;
    internal const ushort UdpTaskId = 11;
    internal const byte TcpSendOpcode = 10;
    internal const byte TcpRecvOpcode = 11;
    internal const byte TcpRetransmitOpcode = 14;
    internal const byte TcpCopyOpcode = 18;
    internal const byte UdpSendOpcode = 42;
    internal const byte UdpRecvOpcode = 43;

    private const uint EventTraceRealTimeMode = 0x00000100;
    private const uint ProcessTraceModeRealTime = 0x00000100;
    private const uint ProcessTraceModeEventRecord = 0x10000000;
    private const uint EventControlCodeEnableProvider = 1;
    private const byte TraceLevelVerbose = 5;
    private const uint ErrorAlreadyExists = 183;
    internal const ulong InvalidProcessTraceHandle = ulong.MaxValue;
    private const int AggregateInterfaceKey = -1;

    private readonly IEtwSessionController _etwController;
    private readonly IHostLocalAddressResolver _addressResolver;
    private readonly INativeNetEtwSessionRunner? _customRunner;
    private readonly INativeNetTraceApi _traceApi;
    private readonly Func<ulong, string, (bool Ok, uint EventsLost)>? _queryEventsLost;
    private readonly Func<ulong, string, bool>? _stopSessionByHandle;
    private readonly int _stopJoinTimeoutMs;
    private readonly object _sync = new();

    private sealed record ActiveSessionSnapshot(
        bool Enabled,
        bool CaptureActive,
        NetTraceSessionContext? Session,
        NetworkExclusionGenerationState? Generation);

    private readonly bool _authorized;
    private NetTraceSessionContext? _activeSession;
    private Thread? _drainingThread;
    private NetworkExclusionGenerationState? _activeGeneration;
    private ActiveSessionSnapshot? _activeSnapshot;
    private long _nextGenerationId;
    private bool _enabled;
    private bool _captureActive;
    private bool _idleSuspended;
    private bool _systemSuspended;
    private int _activationCount;
    private string _state = "Disabled";
    private string? _detail;
    private long _eventsProcessed;
    private long _eventsLost;
    private long _unattributedEvents;
    private long _copyOrRetransmitSkipped;
    private bool _disposed;

    public string EtwSessionName { get; }
    public bool IsAuthorized => _authorized;
    public bool IsAvailable => _authorized && !_disposed;
    public int ActivationCount => Volatile.Read(ref _activationCount);
    public long EventsProcessed => Interlocked.Read(ref _eventsProcessed);
    public long EventsLost => Interlocked.Read(ref _eventsLost);
    public long UnattributedEvents => Interlocked.Read(ref _unattributedEvents);
    public long CopyOrRetransmitSkipped => Interlocked.Read(ref _copyOrRetransmitSkipped);

    private void PublishActiveSnapshotLocked() =>
        Volatile.Write(
            ref _activeSnapshot,
            (_enabled && _captureActive && _activeGeneration is not null)
                ? new ActiveSessionSnapshot(_enabled, _captureActive, _activeSession, _activeGeneration)
                : null);

    public bool IsCaptureActive
    {
        get
        {
            lock (_sync)
            {
                return _captureActive;
            }
        }
    }

    public string StatusCode
    {
        get
        {
            lock (_sync)
            {
                if (!_authorized)
                {
                    return "CAPABILITY_NOT_AUTHORIZED";
                }

                return _state switch
                {
                    "Running" => "OK_NATIVE_NETWORK_ETW",
                    "PermissionRequired" => "NATIVE_NET_ETW_PRIVILEGE_REQUIRED",
                    "Faulted" => _detail ?? "NATIVE_NET_ETW_FAULTED",
                    _ => "STANDBY_NATIVE_NETWORK_ETW"
                };
            }
        }
    }

    public NativeEtwNetworkProvider(
        bool authorized,
        IEtwSessionController? etwController = null,
        IHostLocalAddressResolver? addressResolver = null,
        INativeNetEtwSessionRunner? customRunner = null,
        Func<long>? monotonicClockMs = null,
        int? hostProcessId = null)
        : this(
            authorized,
            etwController,
            addressResolver,
            customRunner,
            monotonicClockMs,
            hostProcessId,
            traceApi: null,
            stopJoinTimeoutMs: 2000)
    {
    }

    internal NativeEtwNetworkProvider(
        bool authorized,
        IEtwSessionController? etwController,
        IHostLocalAddressResolver? addressResolver,
        INativeNetEtwSessionRunner? customRunner,
        Func<long>? monotonicClockMs,
        int? hostProcessId,
        INativeNetTraceApi? traceApi,
        int stopJoinTimeoutMs = 2000,
        Func<ulong, string, (bool Ok, uint EventsLost)>? queryEventsLost = null,
        Func<ulong, string, bool>? stopSessionByHandle = null)
    {
        _authorized = authorized;
        int pid = hostProcessId ?? Environment.ProcessId;
        EtwSessionName = $"{SessionNamePrefix}{pid}";
        _etwController = etwController ?? new WindowsEtwSessionController();
        Func<long> clock = monotonicClockMs ?? (() => Environment.TickCount64);
        _addressResolver = addressResolver ?? new WindowsHostLocalAddressResolver(clock);
        _customRunner = customRunner;
        _traceApi = traceApi ?? Win32NativeNetTraceApi.Instance;
        _queryEventsLost = queryEventsLost;
        _stopSessionByHandle = stopSessionByHandle;
        _stopJoinTimeoutMs = Math.Clamp(stopJoinTimeoutMs, 10, 10_000);
    }

    /// <summary>
    /// Applies network exclusion configuration for session 0 (single-caller direct API).
    /// </summary>
    public NetworkExclusionStatusDto Configure(NetworkExclusionConfigDto config) =>
        ConfigureForSession(sessionId: 0, config).Status;

    /// <summary>
    /// Applies network exclusion configuration with strict per-session ownership and per-generation counter isolation.
    /// Zero overhead when disabled or rule list is empty: never starts ETW.
    /// </summary>
    public (NetworkExclusionStatusDto Status, string? ErrorCode) ConfigureForSession(
        long sessionId,
        NetworkExclusionConfigDto config)
    {
        ArgumentNullException.ThrowIfNull(config);
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (config.TargetInterfaceIndex is < 0)
        {
            lock (_sync)
            {
                return (BuildStatusSnapshotLocked(generation: null, drainDeltas: false), "INVALID_TARGET_INTERFACE_INDEX");
            }
        }

        Thread? threadToJoin = null;
        bool needStartCapture = false;
        bool shouldRefreshResolver = false;
        NetworkExclusionStatusDto? earlyResult = null;
        string? earlyError = null;
        NetworkExclusionGenerationState? targetGen = null;

        lock (_sync)
        {
            if (!_authorized)
            {
                threadToJoin = DetachCaptureLocked();
                _activeGeneration = null;
                _enabled = false;
                PublishActiveSnapshotLocked();
                _state = "PermissionRequired";
                _detail = "CAPABILITY_NOT_AUTHORIZED";
                earlyResult = BuildStatusSnapshotLocked(generation: null, drainDeltas: false);
            }
            else if (!config.Enabled)
            {
                if (_activeGeneration is not null && _activeGeneration.OwnerSessionId != sessionId)
                {
                    earlyError = "RULES_NOT_ACTIVE";
                    earlyResult = BuildRejectedStatusLocked();
                }
                else
                {
                    AccumulateNativeEventsLostLocked(_activeSession, _activeGeneration);
                    _enabled = false;
                    _activeGeneration = null;
                    _idleSuspended = false;
                    threadToJoin = DetachCaptureLocked();
                    ResetAllCountersLocked();
                    _state = _systemSuspended ? "Suspended" : "Disabled";
                    _detail = _systemSuspended ? "SYSTEM_POWER_SUSPENDED" : null;
                    earlyResult = BuildStatusSnapshotLocked(generation: null, drainDeltas: false);
                }
            }
            else if (!string.IsNullOrWhiteSpace(config.ReuseRuleToken))
            {
                string requestedToken = config.ReuseRuleToken.Trim();
                int? requestedIfIndex = config.TargetInterfaceIndex;
                NetworkExclusionGenerationState? active = _activeGeneration;
                bool sessionHealthy = _captureActive &&
                    (_customRunner is not null
                        ? _customRunner.IsRunning
                        : _activeSession?.ProcessingThread is { IsAlive: true });

                if (active is null ||
                    !_enabled ||
                    !sessionHealthy ||
                    active.OwnerSessionId != sessionId ||
                    active.TargetInterfaceIndex != requestedIfIndex ||
                    !string.Equals(active.RuleToken, requestedToken, StringComparison.Ordinal))
                {
                    // Reject token mismatch/non-owner without stopping or disturbing active ETW capture.
                    earlyError = "RULES_NOT_ACTIVE";
                    earlyResult = BuildRejectedStatusLocked();
                }
                else
                {
                    earlyResult = BuildStatusSnapshotLocked(active, drainDeltas: true);
                }
            }
            else if (config.Rules is null || config.Rules.Count == 0)
            {
                if (_activeGeneration is not null && _activeGeneration.OwnerSessionId != sessionId)
                {
                    earlyError = "RULES_NOT_ACTIVE";
                    earlyResult = BuildRejectedStatusLocked();
                }
                else
                {
                    AccumulateNativeEventsLostLocked(_activeSession, _activeGeneration);
                    _enabled = false;
                    _activeGeneration = null;
                    PublishActiveSnapshotLocked();
                    _idleSuspended = false;
                    threadToJoin = DetachCaptureLocked();
                    ResetAllCountersLocked();
                    _state = _systemSuspended ? "Suspended" : "Disabled";
                    _detail = _systemSuspended ? "SYSTEM_POWER_SUSPENDED" : null;
                    earlyResult = BuildStatusSnapshotLocked(generation: null, drainDeltas: false);
                }
            }
            else
            {
                string newSignature = BuildConfigSignature(config);
                NetworkExclusionGenerationState? current = _activeGeneration;
                bool canReuseGeneration = current is not null &&
                    current.OwnerSessionId == sessionId &&
                    string.Equals(current.ConfigSignature, newSignature, StringComparison.Ordinal);

                if (!canReuseGeneration)
                {
                    if (_activeGeneration is not null && _activeGeneration.OwnerSessionId != sessionId)
                    {
                        earlyError = "RULES_NOT_ACTIVE";
                        earlyResult = BuildRejectedStatusLocked();
                    }
                    else
                    {
                        HostIpExclusionRuleSet compiled = HostIpExclusionRuleSet.Compile(config.Rules);
                        if (compiled.IsEmpty)
                        {
                            AccumulateNativeEventsLostLocked(_activeSession, _activeGeneration);
                            _enabled = false;
                            _activeGeneration = null;
                            PublishActiveSnapshotLocked();
                            _idleSuspended = false;
                            threadToJoin = DetachCaptureLocked();
                            _state = _systemSuspended ? "Suspended" : "Disabled";
                            _detail = compiled.Diagnostics.Count > 0 ? "NO_VALID_RULES" : null;
                            earlyResult = BuildStatusSnapshotLocked(generation: null, drainDeltas: false);
                        }
                        else
                        {
                            AccumulateNativeEventsLostLocked(_activeSession, _activeGeneration);
                            long genId = Interlocked.Increment(ref _nextGenerationId);
                            string token = $"netexcl-{genId}-{Guid.NewGuid():N}";
                            _activeGeneration = new NetworkExclusionGenerationState(
                                generationId: genId,
                                ownerSessionId: sessionId,
                                ruleToken: token,
                                configSignature: newSignature,
                                compiledRules: compiled,
                                targetInterfaceIndex: config.TargetInterfaceIndex);
                            if (_activeSession is not null)
                            {
                                EstablishEventsLostBaselineLocked(_activeSession, _activeGeneration);
                            }
                            _enabled = true;
                            PublishActiveSnapshotLocked();
                            shouldRefreshResolver = true;
                        }
                    }
                }

                if (earlyResult is null)
                {
                    targetGen = _activeGeneration;
                    _idleSuspended = false;
                    if (_systemSuspended)
                    {
                        _state = "Suspended";
                        _detail = "SYSTEM_POWER_SUSPENDED";
                        earlyResult = BuildStatusSnapshotLocked(targetGen, drainDeltas: false);
                    }
                    else
                    {
                        bool sessionHealthy = _captureActive &&
                            (_customRunner is not null
                                ? _customRunner.IsRunning
                                : _activeSession?.ProcessingThread is { IsAlive: true });

                        if (!sessionHealthy)
                        {
                            threadToJoin = DetachCaptureLocked() ?? _drainingThread;
                            needStartCapture = true;
                        }
                        else
                        {
                            earlyResult = BuildStatusSnapshotLocked(targetGen, drainDeltas: true);
                        }
                    }
                }
            }
        }

        if (shouldRefreshResolver)
        {
            _addressResolver.Refresh();
        }

        JoinThreadOutsideLock(threadToJoin);

        if (earlyResult is not null)
        {
            return (earlyResult, earlyError);
        }

        lock (_sync)
        {
            // Re-verify generation identity and owner after cross-lock thread join to prevent cross-session preemption races.
            if (!ReferenceEquals(_activeGeneration, targetGen) ||
                _activeGeneration is null ||
                _activeGeneration.OwnerSessionId != sessionId)
            {
                return (BuildRejectedStatusLocked(), "RULES_NOT_ACTIVE");
            }

            if (needStartCapture && !_disposed && _authorized && _enabled && !_activeGeneration.CompiledRules.IsEmpty && !_idleSuspended && !_systemSuspended && !_captureActive)
            {
                TryStartCaptureLocked();
            }

            return (BuildStatusSnapshotLocked(_activeGeneration, drainDeltas: true), null);
        }
    }

    public void OnSessionDisconnected(long sessionId)
    {
        Thread? threadToJoin = null;
        lock (_sync)
        {
            if (_activeGeneration is not null && _activeGeneration.OwnerSessionId == sessionId)
            {
                AccumulateNativeEventsLostLocked(_activeSession, _activeGeneration);
                _enabled = false;
                _activeGeneration = null;
                PublishActiveSnapshotLocked();
                _idleSuspended = false;
                threadToJoin = DetachCaptureLocked();
                _state = _systemSuspended ? "Suspended" : "Disabled";
                _detail = _systemSuspended ? "SYSTEM_POWER_SUSPENDED" : null;
            }
        }

        JoinThreadOutsideLock(threadToJoin);
    }

    public NetworkExclusionStatusDto DrainStatusSnapshot(long sessionId = 0)
    {
        lock (_sync)
        {
            NetworkExclusionGenerationState? active = _activeGeneration;
            if (active is not null && sessionId != 0 && active.OwnerSessionId != sessionId)
            {
                return BuildRejectedStatusLocked();
            }

            return BuildStatusSnapshotLocked(active, drainDeltas: true);
        }
    }

    public void SetSystemSuspended(bool suspended)
    {
        Thread? threadToJoin = null;
        bool shouldStart = false;
        lock (_sync)
        {
            if (suspended)
            {
                _systemSuspended = true;
                if (_captureActive)
                {
                    AccumulateNativeEventsLostLocked(_activeSession, _activeGeneration);
                    threadToJoin = DetachCaptureLocked();
                }
                _state = "Suspended";
                _detail = "SYSTEM_POWER_SUSPENDED";
            }
            else
            {
                _systemSuspended = false;
                if (_authorized && _enabled && _activeGeneration is { CompiledRules.IsEmpty: false } && !_idleSuspended && !_disposed && !_captureActive)
                {
                    threadToJoin = DetachCaptureLocked() ?? _drainingThread;
                    shouldStart = true;
                }
                else if (!_captureActive && _state == "Suspended")
                {
                    _state = "Disabled";
                    _detail = null;
                }
            }
        }

        JoinThreadOutsideLock(threadToJoin);

        if (shouldStart)
        {
            lock (_sync)
            {
                if (!_systemSuspended && !_idleSuspended && _authorized && _enabled && _activeGeneration is { CompiledRules.IsEmpty: false } && !_disposed && !_captureActive)
                {
                    TryStartCaptureLocked();
                }
            }
        }
    }

    public void EnterIdleSleep()
    {
        Thread? threadToJoin = null;
        lock (_sync)
        {
            if (_captureActive)
            {
                AccumulateNativeEventsLostLocked(_activeSession, _activeGeneration);
                _idleSuspended = true;
                threadToJoin = DetachCaptureLocked();
                _state = _systemSuspended ? "Suspended" : "Disabled";
                _detail = _systemSuspended ? "SYSTEM_POWER_SUSPENDED" : "IDLE_SLEEP_PAUSED";
            }
        }

        JoinThreadOutsideLock(threadToJoin);
    }

    public void WakeFromIdle()
    {
        Thread? threadToJoin = null;
        bool shouldStart = false;
        lock (_sync)
        {
            if (_idleSuspended && !_systemSuspended && _authorized && _enabled && _activeGeneration is { CompiledRules.IsEmpty: false } && !_disposed)
            {
                _idleSuspended = false;
                if (!_captureActive)
                {
                    threadToJoin = DetachCaptureLocked() ?? _drainingThread;
                    shouldStart = true;
                }
            }
        }

        JoinThreadOutsideLock(threadToJoin);

        if (shouldStart)
        {
            lock (_sync)
            {
                if (!_idleSuspended && !_systemSuspended && _authorized && _enabled && _activeGeneration is { CompiledRules.IsEmpty: false } && !_disposed && !_captureActive)
                {
                    TryStartCaptureLocked();
                }
            }
        }
    }

    public void StopCapture()
    {
        Thread? threadToJoin;
        lock (_sync)
        {
            threadToJoin = DetachCaptureLocked();
            if (_state == "Running")
            {
                _state = "Disabled";
            }
        }

        JoinThreadOutsideLock(threadToJoin);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        Thread? threadToJoin;
        lock (_sync)
        {
            threadToJoin = DetachCaptureLocked();
            _customRunner?.Dispose();
        }

        JoinThreadOutsideLock(threadToJoin);
    }

    internal static bool TryClassifyNetworkEvent(
        in Guid providerId,
        ushort eventId,
        ushort task,
        byte opcode,
        out bool isSend,
        out bool isCountableData,
        out bool isCopyOrRetransmit) =>
        NativeKernelNetworkEventDecoder.TryClassifyNetworkEvent(
            in providerId, eventId, task, opcode, out isSend, out isCountableData, out isCopyOrRetransmit);

    internal static bool TryDecodePayloadSpan(
        ReadOnlySpan<byte> payload,
        bool isSend,
        out uint sizeBytes,
        out ReadOnlySpan<byte> remoteAddressBytes,
        out ReadOnlySpan<byte> localAddressBytes) =>
        NativeKernelNetworkEventDecoder.TryDecodePayloadSpan(
            payload, isSend, out sizeBytes, out remoteAddressBytes, out localAddressBytes);

    private void OnCustomRunnerEvent(DecodedNetTrafficEvent ev)
    {
        if (ev.IsCopyOrRetransmit)
        {
            Interlocked.Increment(ref _copyOrRetransmitSkipped);
            return;
        }

        ProcessDecodedTraffic(ev.IsSend, ev.SizeBytes, ev.RemoteAddressBytes, ev.LocalAddressBytes);
    }

    private void OnCustomRunnerEventsLost(long lostCount)
    {
        if (lostCount > 0)
        {
            Interlocked.Add(ref _eventsLost, lostCount);
            NetworkExclusionGenerationState? active;
            lock (_sync)
            {
                active = _activeGeneration;
            }

            if (active is not null)
            {
                Interlocked.Add(ref active.EventsLost, lostCount);
            }
        }
    }

    private void JoinThreadOutsideLock(Thread? thread) =>
        EtwSessionHelpers.JoinThreadOutsideLock(
            thread,
            _stopJoinTimeoutMs,
            _sync,
            t =>
            {
                if (ReferenceEquals(_drainingThread, t))
                {
                    _drainingThread = null;
                }
            });

    private static (long RxDelta, long TxDelta) DrainBuckets(NetworkExclusionGenerationState? generation)
    {
        if (generation is null)
        {
            return (0L, 0L);
        }

        long totalRx = 0;
        long totalTx = 0;

        foreach (KeyValuePair<int, InterfaceDeltaBucket> kv in generation.Buckets)
        {
            long rx = Interlocked.Exchange(ref kv.Value.ExcludedRxBytes, 0);
            long tx = Interlocked.Exchange(ref kv.Value.ExcludedTxBytes, 0);

            if (!generation.TargetInterfaceIndex.HasValue || kv.Key == generation.TargetInterfaceIndex.Value)
            {
                if (rx > 0) totalRx += rx;
                if (tx > 0) totalTx += tx;
            }
        }

        return (totalRx, totalTx);
    }

    private void ResetAllCountersLocked()
    {
        Interlocked.Exchange(ref _eventsProcessed, 0);
        Interlocked.Exchange(ref _eventsLost, 0);
        Interlocked.Exchange(ref _unattributedEvents, 0);
        Interlocked.Exchange(ref _copyOrRetransmitSkipped, 0);
    }

    private NetworkExclusionStatusDto BuildStatusSnapshotLocked(NetworkExclusionGenerationState? generation, bool drainDeltas)
    {
        if (generation is not null)
        {
            AccumulateNativeEventsLostLocked(_activeSession, generation);
        }

        (long rxDelta, long txDelta) = drainDeltas ? DrainBuckets(generation) : (0L, 0L);
        return new NetworkExclusionStatusDto(
            State: _state,
            Detail: _detail is null ? null : DiagnosticRedactor.Redact(_detail),
            ExcludedRxBytesDelta: rxDelta,
            ExcludedTxBytesDelta: txDelta,
            EventsProcessed: generation is not null ? Interlocked.Read(ref generation.EventsProcessed) : 0L,
            EventsLost: generation is not null ? Interlocked.Read(ref generation.EventsLost) : 0L,
            ActiveRuleCount: generation?.CompiledRules.ActiveRuleCount ?? 0,
            ActiveRuleToken: generation is not null && _enabled ? generation.RuleToken : null);
    }

    private NetworkExclusionStatusDto BuildRejectedStatusLocked() =>
        new(
            State: _state,
            Detail: "RULES_NOT_ACTIVE",
            ExcludedRxBytesDelta: 0,
            ExcludedTxBytesDelta: 0,
            EventsProcessed: 0,
            EventsLost: 0,
            ActiveRuleCount: 0,
            ActiveRuleToken: null);

    private static string BuildConfigSignature(NetworkExclusionConfigDto config)
    {
        string target = config.TargetInterfaceIndex?.ToString(CultureInfo.InvariantCulture) ?? "*";
        string rulesJoined = config.Rules is null ? string.Empty : string.Join("\n", config.Rules);
        return $"{(config.Enabled ? '1' : '0')}|{target}|{rulesJoined}";
    }

    private int ExtractPidFromSessionName() =>
        EtwSessionHelpers.ExtractPidFromSessionName(EtwSessionName, SessionNamePrefix);

    public readonly record struct DecodedNetTrafficEvent(
        bool IsSend,
        uint SizeBytes,
        byte[] RemoteAddressBytes,
        byte[] LocalAddressBytes,
        bool IsCopyOrRetransmit = false);

    private sealed class InterfaceDeltaBucket
    {
        public long ExcludedRxBytes;
        public long ExcludedTxBytes;
    }

    private sealed class NetworkExclusionGenerationState(
        long generationId,
        long ownerSessionId,
        string ruleToken,
        string configSignature,
        HostIpExclusionRuleSet compiledRules,
        int? targetInterfaceIndex)
    {
        public long GenerationId { get; } = generationId;
        public long OwnerSessionId { get; } = ownerSessionId;
        public string RuleToken { get; } = ruleToken;
        public string ConfigSignature { get; } = configSignature;
        public HostIpExclusionRuleSet CompiledRules { get; } = compiledRules;
        public int? TargetInterfaceIndex { get; } = targetInterfaceIndex;
        public ConcurrentDictionary<int, InterfaceDeltaBucket> Buckets { get; } = new();
        public long EventsProcessed;
        public long EventsLost;
    }
}
