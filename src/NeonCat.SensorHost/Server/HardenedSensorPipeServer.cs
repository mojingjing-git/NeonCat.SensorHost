using System.IO.Pipes;
using System.Security.Principal;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Win32.SafeHandles;
using NeonCat.Contracts;
using NeonCat.Protocol;
using NeonCat.SensorHost.Providers;
using NeonCat.SensorHost.Security;

namespace NeonCat.SensorHost.Server;

/// <summary>
/// Hardened Named Pipe server for NeonCat.OpenSensors.v1.
/// Enforces:
/// - FILE_FLAG_FIRST_PIPE_INSTANCE and PIPE_REJECT_REMOTE_CLIENTS
/// - SE_DACL_PROTECTED explicit Owner/Service SID (0x001F01FF) vs Client SID (0x00100083)
/// - Per-connection SQOS SecurityIdentification verification, client SID &amp; Session isolation
/// - SensorProtocolValidator whitelist + Enum.IsDefined + 64 KiB frame limit + depth-8 JSON limit
/// - Atomic Authorized Capability Gate (never activating ETW or hardware providers when unauthorized)
/// - Flat sensor catalog pagination (&lt;= 48 KiB / &lt;= 64 entries per page) and bounded rescan rate limiting
/// - Bounded per-connection send queue with wait backpressure and outbound write-timeout disconnect
/// - 15s idle zero-poll sleep state machine and redacted diagnostics
/// </summary>
public sealed partial class HardenedSensorPipeServer : IAsyncDisposable
{
    public const int MaxObservedClients = 64;
    public const int MaxConcurrentSessionsPerClientPid = 4;
    public const long DefaultRescanCooldownMs = 5_000;

    private readonly SensorHostConfiguration _config;
    private readonly LhmSensorProvider _lhmProvider;
    private readonly INativeEtwFpsBackend _fpsProvider;
    private readonly NativeEtwNetworkProvider _networkExclusionProvider;
    private readonly IdleSleepController _idleController;
    private readonly Func<long> _monotonicClockMs;
    private readonly HashSet<SensorCapabilityKind> _authorizedCapabilities;
    private readonly HashSet<string>? _allowedClientSidStrings;
    private readonly PipeSecurityDescriptorHandle _securityDescriptor;
    private readonly SafePipeHandle _primaryPipeHandle;
    private readonly NamedPipeServerStream _primaryPipeStream;
    private readonly List<(SafePipeHandle Handle, NamedPipeServerStream Stream)> _extraPipeInstances = [];
    private readonly List<Task> _acceptLoopTasks = [];
    private readonly CancellationTokenSource _cts = new();
    private readonly long _startedTickMs;
    // Lock ordering invariant: only _idleTransitionLock -> _sampleCacheLock is permitted (via BumpProviderGeneration); never reversed.
    private readonly object _auditLock = new();
    private readonly object _rescanLock = new();
    private readonly object _policyLock = new();
    private readonly object _sampleCacheLock = new();
    private readonly object _idleTransitionLock = new();
    private readonly Queue<ClientPipeIdentity> _observedClients = new(MaxObservedClients);
    private readonly Dictionary<uint, int> _activePidSessionCounts = new();
    private readonly Dictionary<long, ActiveSessionPolicyState> _activeSessionPolicies = new();
    private string? _activePolicyOwnerSid;
    private long _policySubmitOrder;
    private readonly Dictionary<SampleCacheKey, SampleCacheSlot> _sampleCache = new();
    private readonly long _rescanCooldownMs;

    private Task? _idleLoopTask;
    private long _nextSessionId;
    private long _policyGeneration;
    private long _providerGeneration;
    private long _sequenceId;
    private long _progressSeq;
    private long _lastSamplingDurationMs;
    private long _lastBatchTimestampMs = long.MinValue;
    private long _lastRescanAcceptedMs = long.MinValue;
    private long _latestPowerEpoch;
    private volatile bool _systemSuspended;
    private int _oversizedFrameRejections;
    private int _deepJsonRejections;
    private int _invalidOperationRejections;
    private int _unauthorizedCapabilityRejections;
    private int _clientIsolationRejections;
    private int _sqosRejections;
    private int _droppedOutboundFrames;
    private int _unhandledSessionErrors;
    private int _disposed;

    public string PipeName => _config.PipeName;
    public SafePipeHandle PrimaryPipeHandle => _primaryPipeHandle;
    public IdleSleepController IdleController => _idleController;
    public LhmSensorProvider LhmProvider => _lhmProvider;
    public INativeEtwFpsBackend FpsProvider => _fpsProvider;
    public NativeEtwNetworkProvider NetworkExclusionProvider => _networkExclusionProvider;

    public int EtwActivationCount => _fpsProvider.ActivationCount;
    public int NetworkEtwActivationCount => _networkExclusionProvider.ActivationCount;
    public int OversizedFrameRejections => Volatile.Read(ref _oversizedFrameRejections);
    public int DeepJsonRejections => Volatile.Read(ref _deepJsonRejections);
    public int InvalidOperationRejections => Volatile.Read(ref _invalidOperationRejections);
    public int UnauthorizedCapabilityRejections => Volatile.Read(ref _unauthorizedCapabilityRejections);
    public int ClientIsolationRejections => Volatile.Read(ref _clientIsolationRejections);
    public int SqosRejections => Volatile.Read(ref _sqosRejections);
    public int DroppedOutboundFrames => Volatile.Read(ref _droppedOutboundFrames);
    public int UnhandledSessionErrors => Volatile.Read(ref _unhandledSessionErrors);

    public IReadOnlyList<ClientPipeIdentity> GetObservedClients()
    {
        lock (_auditLock)
        {
            return _observedClients.ToArray();
        }
    }

    public HardenedSensorPipeServer(
        SensorHostConfiguration config,
        LhmSensorProvider? lhmProvider = null,
        INativeEtwFpsBackend? fpsProvider = null,
        IdleSleepController? idleController = null,
        Func<long>? monotonicClockMs = null,
        long rescanCooldownMs = DefaultRescanCooldownMs,
        NativeEtwNetworkProvider? networkExclusionProvider = null,
        Func<uint?>? foregroundPidResolver = null)
    {
        _config = config ?? throw new ArgumentNullException(nameof(config));
        _monotonicClockMs = monotonicClockMs ?? (() => Environment.TickCount64);
        _startedTickMs = _monotonicClockMs();
        _rescanCooldownMs = Math.Max(0, rescanCooldownMs);

        _authorizedCapabilities = new HashSet<SensorCapabilityKind>(_config.AuthorizedCapabilities);
        _lhmProvider = lhmProvider ?? new LhmSensorProvider();
        _fpsProvider = fpsProvider ?? new NativeEtwFpsProvider(
            etwFpsAuthorized: _authorizedCapabilities.Contains(SensorCapabilityKind.GameFpsEtw),
            monotonicClockMs: _monotonicClockMs,
            foregroundPidResolver: foregroundPidResolver ?? TryGetForegroundProcessId);
        _networkExclusionProvider = networkExclusionProvider ?? new NativeEtwNetworkProvider(
            authorized: _authorizedCapabilities.Contains(SensorCapabilityKind.NetworkTrafficEtw),
            monotonicClockMs: _monotonicClockMs);
        _idleController = idleController ?? new IdleSleepController(_config.IdleSleepThresholdMs, _monotonicClockMs);

        if (_config.AllowedClientSids is { Count: > 0 })
        {
            _allowedClientSidStrings = new HashSet<string>(
                _config.AllowedClientSids.Select(s => s.Value),
                StringComparer.OrdinalIgnoreCase);
        }

        SecurityIdentifier ownerSid = _config.OwnerServiceSid
            ?? WindowsIdentity.GetCurrent().User
            ?? throw new InvalidOperationException("Unable to resolve host owner SID.");
        SecurityIdentifier clientSid = _config.AuthorizedClientSid
            ?? new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, domainSid: null);

        _securityDescriptor = PipeDaclBuilder.BuildSensorHostPipeDescriptor(
            ownerSid,
            clientSid,
            _config.RestrictedServiceSid);

        (SafePipeHandle? handle, int createErr) = SecurePipeFactory.TryCreateServerPipe(
            pipeName: _config.PipeName,
            securityDescriptor: _securityDescriptor,
            firstPipeInstance: true,
            maxInstances: Math.Clamp(_config.MaxPipeInstances, 1u, 16u));

        if (handle is null || createErr != Win32PipeInterop.ErrorSuccess)
        {
            _securityDescriptor.Dispose();
            throw new InvalidOperationException(
                $"Failed to create hardened primary pipe '{_config.PipeName}' with FILE_FLAG_FIRST_PIPE_INSTANCE (Win32={createErr}).");
        }

        _primaryPipeHandle = handle;
        _primaryPipeStream = new NamedPipeServerStream(
            PipeDirection.InOut,
            isAsync: true,
            isConnected: false,
            safePipeHandle: _primaryPipeHandle);
    }

    public void Start()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (_acceptLoopTasks.Count > 0)
        {
            throw new InvalidOperationException("HardenedSensorPipeServer is already running.");
        }

        uint maxInstances = Math.Clamp(_config.MaxPipeInstances, 1u, 16u);
        _acceptLoopTasks.Add(Task.Run(() => AcceptLoopAsync(_primaryPipeHandle, _primaryPipeStream, _cts.Token)));

        for (uint i = 1; i < maxInstances; i++)
        {
            (SafePipeHandle? extraHandle, int err) = SecurePipeFactory.TryCreateServerPipe(
                pipeName: _config.PipeName,
                securityDescriptor: _securityDescriptor,
                firstPipeInstance: false,
                maxInstances: maxInstances);

            if (extraHandle is null || err != Win32PipeInterop.ErrorSuccess)
            {
                extraHandle?.Dispose();
                break;
            }

            NamedPipeServerStream extraStream = new(
                PipeDirection.InOut,
                isAsync: true,
                isConnected: false,
                safePipeHandle: extraHandle);
            _extraPipeInstances.Add((extraHandle, extraStream));
            _acceptLoopTasks.Add(Task.Run(() => AcceptLoopAsync(extraHandle, extraStream, _cts.Token)));
        }

        _idleLoopTask = Task.Run(() => IdleMonitorLoopAsync(_cts.Token));
    }

    /// <summary>
    /// Evaluates idle transition once immediately (also invoked periodically by the idle monitor loop).
    /// Suspends all providers when transitioning into idle sleep so zero polling occurs.
    /// </summary>
    public bool EvaluateIdleSleepNow()
    {
        lock (_idleTransitionLock)
        {
            if (Volatile.Read(ref _disposed) != 0 || _systemSuspended)
            {
                return false;
            }

            if (_idleController.EvaluateIdleTransition())
            {
                _lhmProvider.EnterIdleSleep();
                _fpsProvider.EnterIdleSleep();
                _networkExclusionProvider.EnterIdleSleep();
                return true;
            }

            return false;
        }
    }

    /// <summary>
    /// Instant one-click ETW FPS disable for anti-cheat compatibility.
    /// </summary>
    public void DisableEtwFpsImmediately()
    {
        _fpsProvider.DisableImmediately();
    }

    /// <summary>
    /// Pauses hardware handles before Windows system sleep (PBT_APMSUSPEND).
    /// </summary>
    public void OnSystemPowerSuspend() => OnSystemPowerSuspend(powerEpoch: null);

    public void OnSystemPowerSuspend(long? powerEpoch)
    {
        lock (_idleTransitionLock)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            if (powerEpoch.HasValue)
            {
                if (powerEpoch.Value < _latestPowerEpoch)
                {
                    return;
                }

                _latestPowerEpoch = powerEpoch.Value;
            }

            _systemSuspended = true;
            _lhmProvider.OnSystemPowerSuspend();
            _fpsProvider.SetSystemSuspended(true);
            _networkExclusionProvider.SetSystemSuspended(true);
            BumpProviderGeneration();
        }
    }

    /// <summary>
    /// Reconciles system-power suspension state across all providers after Windows resume,
    /// gating expensive hardware reopening on active subscriber demand.
    /// </summary>
    public void OnSystemPowerResumeRebuild() => OnSystemPowerResumeRebuild(powerEpoch: null);

    public void OnSystemPowerResumeRebuild(long? powerEpoch)
    {
        lock (_idleTransitionLock)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            if (powerEpoch.HasValue)
            {
                if (powerEpoch.Value < _latestPowerEpoch)
                {
                    return;
                }

                _latestPowerEpoch = powerEpoch.Value;
            }

            _systemSuspended = false;
            bool hasSubscribers = _idleController.ActiveSubscribers > 0;
            _lhmProvider.ClearSystemPowerSuspend(reopenHardwareNow: hasSubscribers, _monotonicClockMs());
            _fpsProvider.SetSystemSuspended(false);
            _networkExclusionProvider.SetSystemSuspended(false);
            if (hasSubscribers && !_idleController.IsIdleSleeping)
            {
                _lhmProvider.WakeFromIdle();
                _fpsProvider.WakeFromIdle();
                _networkExclusionProvider.WakeFromIdle();
            }

            BumpProviderGeneration();
        }
    }

    private async Task IdleMonitorLoopAsync(CancellationToken ct)
    {
        int delayMs = Math.Clamp(_config.IdleMonitorTickMs, 50, 5000);
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(delayMs, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }

            EvaluateIdleSleepNow();
        }
    }

    private async Task AcceptLoopAsync(
        SafePipeHandle serverPipeHandle,
        NamedPipeServerStream pipeStream,
        CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await pipeStream.WaitForConnectionAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (IOException)
            {
                if (ct.IsCancellationRequested)
                {
                    break;
                }

                try
                {
                    _ = Win32PipeInterop.DisconnectNamedPipe(serverPipeHandle);
                }
                catch
                {
                }

                try
                {
                    await Task.Delay(50, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    break;
                }

                continue;
            }

            try
            {
                await HandleClientSessionAsync(serverPipeHandle, pipeStream, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException) when (ct.IsCancellationRequested || Volatile.Read(ref _disposed) != 0)
            {
                break;
            }
            catch (Exception)
            {
                Interlocked.Increment(ref _unhandledSessionErrors);
            }
            finally
            {
                if (pipeStream.IsConnected)
                {
                    try
                    {
                        pipeStream.Disconnect();
                    }
                    catch (IOException)
                    {
                    }
                    catch (ObjectDisposedException)
                    {
                    }
                }
            }
        }
    }

    private async Task HandleClientSessionAsync(
        SafePipeHandle serverPipeHandle,
        NamedPipeServerStream pipeStream,
        CancellationToken ct)
    {
        long sessionId = Interlocked.Increment(ref _nextSessionId);
        bool identityChecked = false;
        ClientPipeIdentity? trackedIdentity = null;
        bool waitForClientDrainOnClose = false;
        int subscribedFlag = 0;
        int networkExclusionActiveFlag = 0;
        SessionSubscriptionCache subscriptionCache = new();

        int queueCapacity = Math.Clamp(_config.OutboundSendQueueCapacity, 1, 256);
        Channel<SensorPipeResponse> outboundQueue = Channel.CreateBounded<SensorPipeResponse>(
            new BoundedChannelOptions(queueCapacity)
            {
                FullMode = BoundedChannelFullMode.Wait,
                SingleReader = true,
                SingleWriter = false
            });

        using CancellationTokenSource sessionCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        int writeTimeoutMs = Math.Clamp(_config.OutboundWriteTimeoutMs, 250, 30_000);
        int firstFrameTimeoutMs = Math.Clamp(_config.FirstFrameTimeoutMs, 250, 60_000);
        int idleTimeoutMs = Math.Clamp(_config.SessionIdleTimeoutMs, 500, 300_000);

        Task writerTask = RunBoundedWriterAsync(pipeStream, outboundQueue.Reader, writeTimeoutMs, sessionCts);

        try
        {
            while (!sessionCts.IsCancellationRequested && pipeStream.IsConnected)
            {
                SensorPipeRequest? request;
                using CancellationTokenSource frameDeadlineCts = CancellationTokenSource.CreateLinkedTokenSource(sessionCts.Token);
                frameDeadlineCts.CancelAfter(identityChecked ? idleTimeoutMs : firstFrameTimeoutMs);
                try
                {
                    request = await LengthPrefixedFrameCodec.ReadFrameAsync(
                        pipeStream,
                        SensorProtocolJsonContext.Default.SensorPipeRequest,
                        frameDeadlineCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!sessionCts.IsCancellationRequested && !ct.IsCancellationRequested)
                {
                    // Per-frame read deadline expired: terminate only this session without cancelling server _cts.
                    sessionCts.Cancel();
                    return;
                }
                catch (InvalidDataException)
                {
                    // Oversized (> 64 KiB) or non-positive frame header: terminate immediately.
                    Interlocked.Increment(ref _oversizedFrameRejections);
                    TryCancelSessionCts(sessionCts);
                    return;
                }
                catch (JsonException ex)
                {
                    bool isDepth = ex.Message.Contains("depth", StringComparison.OrdinalIgnoreCase);
                    if (isDepth)
                    {
                        Interlocked.Increment(ref _deepJsonRejections);
                    }
                    else
                    {
                        Interlocked.Increment(ref _invalidOperationRejections);
                    }

                    string errorCode = isDepth ? "JSON_DEPTH_EXCEEDED" : "INVALID_JSON_OR_OPERATION";
                    waitForClientDrainOnClose = await TryEnqueueResponseAsync(
                        outboundQueue,
                        BuildErrorResponse(string.Empty, errorCode),
                        writeTimeoutMs,
                        sessionCts).ConfigureAwait(false);
                    break;
                }
                catch (EndOfStreamException)
                {
                    TryCancelSessionCts(sessionCts);
                    return;
                }
                catch (IOException)
                {
                    TryCancelSessionCts(sessionCts);
                    return;
                }

                if (request is null)
                {
                    return;
                }

                // First-frame security inspection: SQOS + client SID + client session isolation + per-PID limit
                if (!identityChecked)
                {
                    identityChecked = true;
                    (bool allowed, string? rejectCode, ClientPipeIdentity? verifiedIdentity) = VerifyClientIdentityAndIsolation(serverPipeHandle, sessionId);
                    if (!allowed)
                    {
                        waitForClientDrainOnClose = await TryEnqueueResponseAsync(
                            outboundQueue,
                            BuildErrorResponse(request.RequestId ?? string.Empty, rejectCode ?? "CLIENT_ISOLATION_DENIED"),
                            writeTimeoutMs,
                            sessionCts).ConfigureAwait(false);
                        break;
                    }

                    trackedIdentity = verifiedIdentity;
                }

                SensorPipeResponse response;
                try
                {
                    response = await ProcessRequestAsync(
                            request,
                            sessionId,
                            trackedIdentity?.ClientUserSid,
                            subscriptionCache,
                            () => Interlocked.Exchange(ref subscribedFlag, 1) == 0,
                            () => Interlocked.Exchange(ref subscribedFlag, 0) == 1,
                            () => Interlocked.Exchange(ref networkExclusionActiveFlag, 1) == 0,
                            () => Interlocked.Exchange(ref networkExclusionActiveFlag, 0) == 1,
                            sessionCts.Token)
                        .ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (sessionCts.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception)
                {
                    Interlocked.Increment(ref _unhandledSessionErrors);
                    response = BuildErrorResponse(request.RequestId ?? string.Empty, "INTERNAL_SERVER_ERROR");
                }

                if (!await TryEnqueueResponseAsync(outboundQueue, response, writeTimeoutMs, sessionCts).ConfigureAwait(false))
                {
                    return;
                }
            }
        }
        finally
        {
            if (Interlocked.Exchange(ref subscribedFlag, 0) == 1)
            {
                _idleController.OnSubscriberRemoved();
            }

            if (Interlocked.Exchange(ref networkExclusionActiveFlag, 0) == 1)
            {
                _idleController.OnSubscriberRemoved();
            }

            if (trackedIdentity is not null)
            {
                ReleaseTrackedClientSession(sessionId, trackedIdentity);
            }

            _networkExclusionProvider.OnSessionDisconnected(sessionId);

            outboundQueue.Writer.TryComplete();
            if (sessionCts.IsCancellationRequested && pipeStream.IsConnected)
            {
                // Interrupt any blocked outbound pipe write BEFORE awaiting writerTask teardown.
                try { pipeStream.Disconnect(); } catch { }
            }

            bool writerCompletedCleanly = false;
            try
            {
                await writerTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
                writerCompletedCleanly = true;
            }
            catch (TimeoutException)
            {
                TryCancelSessionCts(sessionCts);
                if (pipeStream.IsConnected)
                {
                    try { pipeStream.Disconnect(); } catch { }
                }
                try { await writerTask.ConfigureAwait(false); } catch { }
            }
            catch (OperationCanceledException)
            {
            }
            catch (IOException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
            catch (Exception)
            {
                Interlocked.Increment(ref _unhandledSessionErrors);
                TryCancelSessionCts(sessionCts);
            }

            if (writerCompletedCleanly && waitForClientDrainOnClose && !sessionCts.IsCancellationRequested && pipeStream.IsConnected)
            {
                using CancellationTokenSource drainCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                drainCts.CancelAfter(250);
                try
                {
                    byte[] eofProbe = new byte[1];
                    _ = await pipeStream.ReadAsync(eofProbe, drainCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                }
                catch (IOException)
                {
                }
                catch (ObjectDisposedException)
                {
                }
            }
        }
    }

    internal static bool TryEnqueueBounded(
        Channel<SensorPipeResponse> channel,
        SensorPipeResponse response,
        int capacity,
        ref int droppedCounter)
    {
        if (channel.Reader.Count >= capacity)
        {
            Interlocked.Increment(ref droppedCounter);
        }

        return channel.Writer.TryWrite(response);
    }

    private async ValueTask<bool> TryEnqueueResponseAsync(
        Channel<SensorPipeResponse> outboundQueue,
        SensorPipeResponse response,
        int writeTimeoutMs,
        CancellationTokenSource sessionCts)
    {
        using CancellationTokenSource writeCts = CancellationTokenSource.CreateLinkedTokenSource(sessionCts.Token);
        writeCts.CancelAfter(writeTimeoutMs);
        try
        {
            await outboundQueue.Writer.WriteAsync(response, writeCts.Token).ConfigureAwait(false);
            return true;
        }
        catch (OperationCanceledException)
        {
            Interlocked.Increment(ref _droppedOutboundFrames);
            TryCancelSessionCts(sessionCts);
            return false;
        }
        catch (ChannelClosedException)
        {
            return false;
        }
    }

    private static void TryCancelSessionCts(CancellationTokenSource sessionCts)
    {
        try
        {
            sessionCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private async Task RunBoundedWriterAsync(
        NamedPipeServerStream pipeStream,
        ChannelReader<SensorPipeResponse> reader,
        int writeTimeoutMs,
        CancellationTokenSource sessionCts)
    {
        try
        {
            await foreach (SensorPipeResponse response in reader.ReadAllAsync(sessionCts.Token).ConfigureAwait(false))
            {
                if (!pipeStream.IsConnected)
                {
                    break;
                }

                using CancellationTokenSource writeCts = CancellationTokenSource.CreateLinkedTokenSource(sessionCts.Token);
                writeCts.CancelAfter(writeTimeoutMs);
                try
                {
                    await LengthPrefixedFrameCodec.WriteFrameAsync(
                        pipeStream,
                        response,
                        SensorProtocolJsonContext.Default.SensorPipeResponse,
                        writeCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!sessionCts.IsCancellationRequested)
                {
                    Interlocked.Increment(ref _droppedOutboundFrames);
                    TryCancelSessionCts(sessionCts);
                    if (pipeStream.IsConnected)
                    {
                        try { pipeStream.Disconnect(); } catch { }
                    }
                    break;
                }
                catch (IOException)
                {
                    TryCancelSessionCts(sessionCts);
                    break;
                }
                catch (ObjectDisposedException)
                {
                    TryCancelSessionCts(sessionCts);
                    break;
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private void BumpProviderGeneration()
    {
        Interlocked.Increment(ref _providerGeneration);
        lock (_sampleCacheLock)
        {
            List<SampleCacheKey>? idleKeys = null;
            foreach (KeyValuePair<SampleCacheKey, SampleCacheSlot> kv in _sampleCache)
            {
                if (kv.Value.InFlight is null)
                {
                    idleKeys ??= [];
                    idleKeys.Add(kv.Key);
                }
            }

            if (idleKeys is not null)
            {
                foreach (SampleCacheKey k in idleKeys)
                {
                    _sampleCache.Remove(k);
                }
            }
        }
    }

    private long ReadCurrentProviderGeneration() =>
        Volatile.Read(ref _providerGeneration) + _lhmProvider.CatalogVersion;

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _cts.CancelAsync().ConfigureAwait(false);
        await _primaryPipeStream.DisposeAsync().ConfigureAwait(false);
        foreach ((_, NamedPipeServerStream extraStream) in _extraPipeInstances)
        {
            await extraStream.DisposeAsync().ConfigureAwait(false);
        }
        _extraPipeInstances.Clear();

        foreach (Task acceptTask in _acceptLoopTasks)
        {
            try
            {
                await acceptTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        }
        _acceptLoopTasks.Clear();

        if (_idleLoopTask is not null)
        {
            try
            {
                await _idleLoopTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }

        _networkExclusionProvider.Dispose();
        _fpsProvider.Dispose();
        _lhmProvider.Dispose();
        _securityDescriptor.Dispose();
        _cts.Dispose();
    }
}
