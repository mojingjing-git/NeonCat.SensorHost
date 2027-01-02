using System.Diagnostics;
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
public sealed class HardenedSensorPipeServer : IAsyncDisposable
{
    public const int MaxObservedClients = 64;
    public const int MaxConcurrentSessionsPerClientPid = 4;
    public const long DefaultRescanCooldownMs = 5_000;

    private readonly SensorHostConfiguration _config;
    private readonly LhmSensorProvider _lhmProvider;
    private readonly PresentMonFpsProvider _fpsProvider;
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
    private readonly object _auditLock = new();
    private readonly object _rescanLock = new();
    private readonly object _policyLock = new();
    private readonly object _sampleCacheLock = new();
    private readonly object _idleTransitionLock = new();
    private const int MaxIdleSampleCacheEntries = 64;
    private readonly Queue<ClientPipeIdentity> _observedClients = new(MaxObservedClients);
    private readonly Dictionary<uint, int> _activePidSessionCounts = new();
    private readonly Dictionary<long, ActiveSessionPolicyState> _activeSessionPolicies = new();
    private string? _activePolicyOwnerSid;
    private long _policySubmitOrder;
    private readonly Dictionary<SampleCacheKey, SampleCacheSlot> _sampleCache = new();
    private readonly long _rescanCooldownMs;
    [ThreadStatic]
    private static System.Buffers.ArrayBufferWriter<byte>? t_subscribeMeasureBuffer;

    private static readonly Lazy<bool> s_isSessionZero = new(static () =>
        Win32PipeInterop.ProcessIdToSessionId((uint)Environment.ProcessId, out uint sessionId) && sessionId == 0);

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
    public PresentMonFpsProvider FpsProvider => _fpsProvider;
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
        PresentMonFpsProvider? fpsProvider = null,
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
        _fpsProvider = fpsProvider ?? new PresentMonFpsProvider(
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

    private (bool Allowed, string? RejectErrorCode, ClientPipeIdentity? Identity) VerifyClientIdentityAndIsolation(
        SafePipeHandle serverPipeHandle,
        long sessionId)
    {
        ClientPipeIdentity identity;
        try
        {
            identity = SecurePipeFactory.InspectConnectedClient(serverPipeHandle);
        }
        catch
        {
            Interlocked.Increment(ref _clientIsolationRejections);
            return (false, "CLIENT_IDENTITY_INSPECTION_FAILED", null);
        }

        // Enforce SQOS anti-impersonation (SecurityAnonymous=0 or SecurityIdentification=1)
        if (_config.RequireIdentificationSqos &&
            identity.TokenImpersonationLevel > Win32PipeInterop.SecurityImpersonationLevelIdentification)
        {
            Interlocked.Increment(ref _sqosRejections);
            return (false, "CLIENT_SQOS_IMPERSONATION_REJECTED", null);
        }

        // Enforce Client SID isolation if configured
        if (_allowedClientSidStrings is not null &&
            !_allowedClientSidStrings.Contains(identity.ClientUserSid))
        {
            Interlocked.Increment(ref _clientIsolationRejections);
            return (false, "CLIENT_SID_NOT_AUTHORIZED", null);
        }

        // Enforce Client Session isolation if configured
        if (_config.AllowedClientSessionId.HasValue &&
            identity.ClientSessionId != _config.AllowedClientSessionId.Value)
        {
            Interlocked.Increment(ref _clientIsolationRejections);
            return (false, "CLIENT_SESSION_NOT_AUTHORIZED", null);
        }

        if (_config.EnforceInteractiveClientSession && identity.ClientSessionId == 0)
        {
            Interlocked.Increment(ref _clientIsolationRejections);
            return (false, "CLIENT_NON_INTERACTIVE_SESSION_REJECTED", null);
        }

        lock (_auditLock)
        {
            int activeForPid = _activePidSessionCounts.TryGetValue(identity.ClientProcessId, out int curCount) ? curCount : 0;
            if (activeForPid >= MaxConcurrentSessionsPerClientPid)
            {
                Interlocked.Increment(ref _clientIsolationRejections);
                return (false, "CLIENT_PID_SESSION_LIMIT_EXCEEDED", null);
            }

            _activePidSessionCounts[identity.ClientProcessId] = activeForPid + 1;
            while (_observedClients.Count >= MaxObservedClients)
            {
                _observedClients.Dequeue();
            }
            _observedClients.Enqueue(identity);
        }

        lock (_policyLock)
        {
            RegisterPolicySessionLocked(sessionId, identity.ClientUserSid);
        }

        return (true, null, identity);
    }

    internal string? ActivePolicyOwnerSid
    {
        get
        {
            lock (_policyLock)
            {
                return _activePolicyOwnerSid;
            }
        }
    }

    internal void RegisterPolicySessionForTest(long sessionId, string clientUserSid)
    {
        lock (_policyLock)
        {
            RegisterPolicySessionLocked(sessionId, clientUserSid);
        }
    }

    internal void ReleasePolicySessionForTest(long sessionId, string clientUserSid)
    {
        lock (_policyLock)
        {
            ReleasePolicySessionLocked(sessionId, clientUserSid);
        }
    }

    private void RegisterPolicySessionLocked(long sessionId, string clientUserSid)
    {
        _activeSessionPolicies[sessionId] = new ActiveSessionPolicyState(clientUserSid);
        _activePolicyOwnerSid ??= clientUserSid;
    }

    private void ReleaseTrackedClientSession(long sessionId, ClientPipeIdentity identity)
    {
        lock (_auditLock)
        {
            if (_activePidSessionCounts.TryGetValue(identity.ClientProcessId, out int cur))
            {
                if (cur <= 1)
                {
                    _activePidSessionCounts.Remove(identity.ClientProcessId);
                }
                else
                {
                    _activePidSessionCounts[identity.ClientProcessId] = cur - 1;
                }
            }
        }

        lock (_policyLock)
        {
            ReleasePolicySessionLocked(sessionId, identity.ClientUserSid);
        }
    }

    private void ReleasePolicySessionLocked(long sessionId, string clientUserSid)
    {
        _activeSessionPolicies.Remove(sessionId);
        if (_activeSessionPolicies.Count == 0)
        {
            _activePolicyOwnerSid = null;
            return;
        }

        if (!string.Equals(_activePolicyOwnerSid, clientUserSid, StringComparison.Ordinal))
        {
            return;
        }

        ActiveSessionPolicyState? bestCandidate = null;
        foreach (ActiveSessionPolicyState remaining in _activeSessionPolicies.Values)
        {
            if (string.Equals(remaining.ClientUserSid, clientUserSid, StringComparison.Ordinal))
            {
                // Same owner SID still has another active session; retain ownership.
                return;
            }

            if (remaining.LastPolicy is not null &&
                (bestCandidate is null || remaining.SubmitOrder > bestCandidate.SubmitOrder))
            {
                bestCandidate = remaining;
            }
        }

        if (bestCandidate is not null && bestCandidate.LastPolicy is not null)
        {
            _activePolicyOwnerSid = bestCandidate.ClientUserSid;
            if (IsCapabilityAuthorized(SensorCapabilityKind.AdvancedHardwareSensors) &&
                _lhmProvider.ApplyProbePolicy(bestCandidate.LastPolicy))
            {
                Interlocked.Increment(ref _policyGeneration);
            }
        }
        else
        {
            _activePolicyOwnerSid = null;
        }
    }

    internal void ApplyProbePolicyUnified(SensorProbePolicyDto? policy, string? clientSid = null, long sessionId = 0)
    {
        if (policy is null || !IsCapabilityAuthorized(SensorCapabilityKind.AdvancedHardwareSensors))
        {
            return;
        }

        lock (_policyLock)
        {
            if (sessionId != 0 &&
                _activeSessionPolicies.TryGetValue(sessionId, out ActiveSessionPolicyState? sessionState))
            {
                sessionState.LastPolicy = policy;
                sessionState.SubmitOrder = ++_policySubmitOrder;
            }

            if (!string.IsNullOrEmpty(clientSid))
            {
                if (!string.IsNullOrEmpty(_activePolicyOwnerSid) &&
                    !string.Equals(_activePolicyOwnerSid, clientSid, StringComparison.Ordinal))
                {
                    return;
                }

                _activePolicyOwnerSid ??= clientSid;
            }

            if (_lhmProvider.ApplyProbePolicy(policy))
            {
                Interlocked.Increment(ref _policyGeneration);
            }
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

    private ValueTask<SensorPipeResponse> ProcessRequestAsync(
        SensorPipeRequest request,
        long sessionId,
        string? clientSid,
        Func<bool> tryMarkSubscribed,
        Func<bool> tryMarkUnsubscribed,
        CancellationToken sessionCt) =>
        ProcessRequestAsync(request, sessionId, clientSid, new SessionSubscriptionCache(), tryMarkSubscribed, tryMarkUnsubscribed, static () => false, static () => false, sessionCt);

    private async ValueTask<SensorPipeResponse> ProcessRequestAsync(
        SensorPipeRequest request,
        long sessionId,
        string? clientSid,
        SessionSubscriptionCache subscriptionCache,
        Func<bool> tryMarkSubscribed,
        Func<bool> tryMarkUnsubscribed,
        Func<bool> tryMarkNetworkExclusionActive,
        Func<bool> tryClearNetworkExclusionActive,
        CancellationToken sessionCt)
    {
        // Authoritative NeonCat.Protocol validator (protocol major, requestId, Enum.IsDefined, metric quota, interval, network exclusion)
        if (!SensorProtocolValidator.TryValidateRequest(request, out string? validationError))
        {
            if (string.Equals(validationError, "OPERATION_NOT_ALLOWED", StringComparison.Ordinal))
            {
                Interlocked.Increment(ref _invalidOperationRejections);
            }

            return BuildErrorResponse(request.RequestId ?? string.Empty, validationError ?? "INVALID_REQUEST");
        }

        // Defensive explicit Enum.IsDefined + strict protocol whitelist dispatch
        if (!Enum.IsDefined(request.Operation))
        {
            Interlocked.Increment(ref _invalidOperationRejections);
            return BuildErrorResponse(request.RequestId, "OPERATION_NOT_ALLOWED");
        }

        return request.Operation switch
        {
            SensorPipeOperation.Hello => HandleHello(request, sessionId, clientSid),
            SensorPipeOperation.GetCapabilities => HandleGetCapabilities(request),
            SensorPipeOperation.Subscribe => await HandleSubscribeAsync(request, sessionId, clientSid, subscriptionCache, tryMarkSubscribed, sessionCt).ConfigureAwait(false),
            SensorPipeOperation.GetDiagnostics => HandleGetDiagnostics(request),
            SensorPipeOperation.Unsubscribe => HandleUnsubscribe(request, tryMarkUnsubscribed),
            SensorPipeOperation.GetCatalogPage => HandleGetCatalogPage(request, sessionId, clientSid),
            SensorPipeOperation.RequestRescan => HandleRequestRescan(request, sessionId, clientSid),
            SensorPipeOperation.ConfigureNetworkExclusion => HandleConfigureNetworkExclusion(request, sessionId, tryMarkNetworkExclusionActive, tryClearNetworkExclusionActive),
            _ => RejectUnknownOperation(request)
        };
    }

    private SensorPipeResponse RejectUnknownOperation(SensorPipeRequest request)
    {
        Interlocked.Increment(ref _invalidOperationRejections);
        return BuildErrorResponse(request.RequestId, "OPERATION_NOT_ALLOWED");
    }

    private SensorPipeResponse HandleHello(SensorPipeRequest request, long sessionId, string? clientSid)
    {
        ApplyProbePolicyUnified(request.ProbePolicy, clientSid, sessionId);

        return new SensorPipeResponse(
            ProtocolMajor: SensorProtocolConstants.ProtocolMajor,
            ProtocolMinor: SensorProtocolConstants.ProtocolMinor,
            RequestId: request.RequestId,
            Ok: true,
            ErrorCode: null,
            Diagnostics: BuildRedactedDiagnostics());
    }

    private SensorPipeResponse HandleGetCapabilities(SensorPipeRequest request)
    {
        _ = _lhmProvider.RefreshDriverStatus();
        List<SensorCapabilityDescriptor> descriptors = [];

        foreach (SensorCapabilityKind kind in Enum.GetValues<SensorCapabilityKind>())
        {
            bool authorized = IsCapabilityAuthorized(kind);
            bool available;
            string statusCode;
            IReadOnlyList<string> providedMetrics;

            switch (kind)
            {
                case SensorCapabilityKind.BaselineUserMode:
                    // Baseline user-mode metrics are collected directly by NeonCat.Desktop.
                    available = false;
                    statusCode = authorized ? "BASELINE_COLLECTED_IN_DESKTOP" : "CAPABILITY_NOT_AUTHORIZED";
                    providedMetrics = Array.Empty<string>();
                    break;
                case SensorCapabilityKind.AdvancedHardwareSensors:
                    available = authorized && _lhmProvider.IsAvailable;
                    statusCode = !authorized ? "CAPABILITY_NOT_AUTHORIZED" : _lhmProvider.StatusCode;
                    providedMetrics = SensorMetricCatalog.GetMetricsForCapability(kind);
                    break;
                case SensorCapabilityKind.GameFpsEtw:
                    available = authorized && _fpsProvider.IsAvailable;
                    statusCode = !authorized ? "CAPABILITY_NOT_AUTHORIZED" : _fpsProvider.StatusCode;
                    providedMetrics = SensorMetricCatalog.GetMetricsForCapability(kind);
                    break;
                case SensorCapabilityKind.NetworkTrafficEtw:
                    available = authorized && _networkExclusionProvider.IsAvailable;
                    statusCode = !authorized ? "CAPABILITY_NOT_AUTHORIZED" : _networkExclusionProvider.StatusCode;
                    providedMetrics = SensorMetricCatalog.GetMetricsForCapability(kind);
                    break;
                default:
                    available = false;
                    statusCode = "UNSUPPORTED";
                    providedMetrics = Array.Empty<string>();
                    break;
            }

            descriptors.Add(new SensorCapabilityDescriptor(
                Kind: kind,
                AuthorizedByHost: authorized,
                Available: available,
                StatusCode: DiagnosticRedactor.Redact(statusCode),
                ProvidedMetricIds: providedMetrics));
        }

        return new SensorPipeResponse(
            ProtocolMajor: SensorProtocolConstants.ProtocolMajor,
            ProtocolMinor: SensorProtocolConstants.ProtocolMinor,
            RequestId: request.RequestId,
            Ok: true,
            ErrorCode: null,
            Capabilities: descriptors,
            SupportsNetworkExclusionToken: true);
    }

    private async ValueTask<SensorPipeResponse> HandleSubscribeAsync(
        SensorPipeRequest request,
        long sessionId,
        string? clientSid,
        SessionSubscriptionCache subscriptionCache,
        Func<bool> tryMarkSubscribed,
        CancellationToken sessionCt)
    {
        IReadOnlyList<string>? metricIds = request.MetricIds;
        if (metricIds is null || metricIds.Count == 0)
        {
            return BuildErrorResponse(request.RequestId, "EMPTY_METRIC_LIST");
        }

        if (metricIds.Count > SensorProtocolConstants.MaxSubscribedMetrics)
        {
            return BuildErrorResponse(request.RequestId, "METRIC_QUOTA_EXCEEDED");
        }

        List<string> baselineMetrics;
        List<string> lhmMetrics;
        List<string> fpsMetrics;
        string[] normalizedLhm;
        string[] normalizedFps;
        string canonicalKey;

        // Atomic Authorized Capability Gate: ALWAYS validate EVERY required capability on every poll BEFORE activating any provider or ETW session.
        if (subscriptionCache.TryMatch(metricIds))
        {
            SensorCapabilityKind[] requiredCaps = subscriptionCache.RequiredCapabilities;
            for (int i = 0; i < requiredCaps.Length; i++)
            {
                if (!IsCapabilityAuthorized(requiredCaps[i]))
                {
                    Interlocked.Increment(ref _unauthorizedCapabilityRejections);
                    return BuildErrorResponse(request.RequestId, "CAPABILITY_NOT_AUTHORIZED");
                }
            }

            baselineMetrics = subscriptionCache.BaselineMetrics;
            lhmMetrics = subscriptionCache.LhmMetrics;
            fpsMetrics = subscriptionCache.FpsMetrics;
            normalizedLhm = subscriptionCache.NormalizedLhm;
            normalizedFps = subscriptionCache.NormalizedFps;
            canonicalKey = subscriptionCache.CanonicalKey;
        }
        else
        {
            baselineMetrics = [];
            lhmMetrics = [];
            fpsMetrics = [];
            List<SensorCapabilityKind> requiredCaps = [];

            foreach (string metricId in metricIds)
            {
                if (!SensorMetricCatalog.MetricCapabilityMap.TryGetValue(metricId, out SensorCapabilityKind requiredCapability))
                {
                    return BuildErrorResponse(request.RequestId, "UNKNOWN_METRIC");
                }

                if (!IsCapabilityAuthorized(requiredCapability))
                {
                    Interlocked.Increment(ref _unauthorizedCapabilityRejections);
                    return BuildErrorResponse(request.RequestId, "CAPABILITY_NOT_AUTHORIZED");
                }

                if (!requiredCaps.Contains(requiredCapability))
                {
                    requiredCaps.Add(requiredCapability);
                }

                switch (requiredCapability)
                {
                    case SensorCapabilityKind.BaselineUserMode:
                        baselineMetrics.Add(metricId);
                        break;
                    case SensorCapabilityKind.AdvancedHardwareSensors:
                        lhmMetrics.Add(metricId);
                        break;
                    case SensorCapabilityKind.GameFpsEtw:
                        fpsMetrics.Add(metricId);
                        break;
                }
            }

            normalizedLhm = NormalizeMetricIds(lhmMetrics);
            normalizedFps = NormalizeMetricIds(fpsMetrics);
            canonicalKey = BuildCanonicalMetricsKey(normalizedLhm, normalizedFps);
            subscriptionCache.Update(
                metricIds,
                requiredCaps.ToArray(),
                baselineMetrics,
                lhmMetrics,
                fpsMetrics,
                normalizedLhm,
                normalizedFps,
                canonicalKey);
        }

        ApplyProbePolicyUnified(request.ProbePolicy, clientSid, sessionId);

        // Wake from idle sleep if needed and register active subscriber (never reactivating hardware during system suspension)
        if (tryMarkSubscribed())
        {
            lock (_idleTransitionLock)
            {
                bool woke = _idleController.OnSubscriberAdded();
                if (woke && !_systemSuspended)
                {
                    _lhmProvider.WakeFromIdle();
                    _fpsProvider.WakeFromIdle();
                    _networkExclusionProvider.WakeFromIdle();
                    BumpProviderGeneration();
                }
            }
        }

        int clampedIntervalMs = Math.Clamp(
            request.RequestedIntervalMs ?? 1000,
            SensorProtocolConstants.MinSubscribeIntervalMs,
            SensorProtocolConstants.MaxSubscribeIntervalMs);
        long cacheTtlMs = Math.Min(Math.Max(0, _config.MinSampleCacheMs), clampedIntervalMs / 2);

        long nowMs = _monotonicClockMs();
        long seq = Interlocked.Increment(ref _sequenceId);

        List<DeviceDescriptor> devices = [];
        List<MetricSample> samples = [];

        if (baselineMetrics.Count > 0)
        {
            devices.Add(new DeviceDescriptor(
                DeviceId: "host:cpu",
                Kind: "cpu",
                Name: "Host Logical Processor Pool",
                Vendor: "Windows",
                VendorId: 0,
                DeviceIdHex: 0,
                AdapterLuid: null,
                PciBus: null,
                PciDevice: null,
                PciFunction: null,
                IsDiscrete: false,
                DedicatedVramMiB: null,
                PowerState: "D0"));

            foreach (string m in baselineMetrics)
            {
                samples.Add(new MetricSample(
                    MetricId: m,
                    DeviceId: "host:cpu",
                    Source: "NeonCat.SensorHost.Baseline",
                    Value: null,
                    Unit: "%",
                    Quality: SampleQuality.Missing,
                    Availability: MetricAvailability.Unavailable,
                    Reason: "BASELINE_COLLECTED_IN_DESKTOP",
                    MonotonicTimestampMs: nowMs));
            }
        }

        if (normalizedLhm.Length > 0 || normalizedFps.Length > 0)
        {
            CachedProviderSample sampled = await SampleProvidersSingleFlightAsync(
                normalizedLhm,
                normalizedFps,
                canonicalKey,
                cacheTtlMs,
                sessionCt).ConfigureAwait(false);
            MergeUniqueDevices(devices, sampled.Snapshot.Devices);
            samples.AddRange(sampled.Snapshot.Samples);
            nowMs = sampled.TimestampMs;
        }
        else if (samples.Count > 0)
        {
            Interlocked.Exchange(ref _lastBatchTimestampMs, nowMs);
            Interlocked.Increment(ref _progressSeq);
        }

        TelemetryBatch batch = new(
            SequenceId: seq,
            MonotonicTimestampMs: nowMs,
            Devices: devices,
            Samples: samples);

        return BuildSubscribeResponseWithSafeDiagnostics(request.RequestId, batch);
    }

    private SensorPipeResponse BuildSubscribeResponseWithSafeDiagnostics(string requestId, TelemetryBatch batch)
    {
        const int subscribeDiagnosticsBudgetBytes = 60 * 1024;
        SensorPipeResponse withDiagnostics = new(
            ProtocolMajor: SensorProtocolConstants.ProtocolMajor,
            ProtocolMinor: SensorProtocolConstants.ProtocolMinor,
            RequestId: requestId,
            Ok: true,
            ErrorCode: null,
            Batch: batch,
            Diagnostics: BuildRedactedDiagnostics());

        if (MeasureSerializedResponseUtf8Bytes(withDiagnostics) < subscribeDiagnosticsBudgetBytes)
        {
            return withDiagnostics;
        }

        return withDiagnostics with { Diagnostics = null };
    }

    private static int MeasureSerializedResponseUtf8Bytes(SensorPipeResponse response)
    {
        System.Buffers.ArrayBufferWriter<byte> buf = t_subscribeMeasureBuffer ??= new System.Buffers.ArrayBufferWriter<byte>(4096);
        buf.Clear();
        using var writer = new Utf8JsonWriter(buf);
        JsonSerializer.Serialize(writer, response, SensorProtocolJsonContext.Default.SensorPipeResponse);
        writer.Flush();
        return buf.WrittenCount;
    }

    private async ValueTask<CachedProviderSample> SampleProvidersSingleFlightAsync(
        string[] normalizedLhm,
        string[] normalizedFps,
        string canonicalKey,
        long cacheTtlMs,
        CancellationToken sessionCt)
    {
        int authScopeMask = (IsCapabilityAuthorized(SensorCapabilityKind.AdvancedHardwareSensors) ? 1 : 0) |
                            (IsCapabilityAuthorized(SensorCapabilityKind.GameFpsEtw) ? 2 : 0);

        for (int attempt = 0; attempt < 3; attempt++)
        {
            if (_systemSuspended)
            {
                return BuildUnavailableCachedSample(normalizedLhm, normalizedFps, _monotonicClockMs(), "SYSTEM_POWER_SUSPENDED");
            }

            long policyGen = Volatile.Read(ref _policyGeneration);
            long providerGen = ReadCurrentProviderGeneration();
            long nowMs = _monotonicClockMs();
            var key = new SampleCacheKey(policyGen, providerGen, authScopeMask, canonicalKey);

            Task<CachedProviderSample>? inFlightTask = null;
            TaskCompletionSource<CachedProviderSample>? ownedTcs = null;

            lock (_sampleCacheLock)
            {
                if (_sampleCache.TryGetValue(key, out SampleCacheSlot? slot))
                {
                    if (slot.Completed is not null &&
                        cacheTtlMs > 0 &&
                        (nowMs - slot.Completed.TimestampMs) < cacheTtlMs &&
                        nowMs >= slot.Completed.TimestampMs)
                    {
                        return slot.Completed;
                    }

                    if (slot.InFlight is not null)
                    {
                        inFlightTask = slot.InFlight.Task;
                    }
                    else
                    {
                        ownedTcs = new TaskCompletionSource<CachedProviderSample>(TaskCreationOptions.RunContinuationsAsynchronously);
                        slot.InFlight = ownedTcs;
                    }
                }
                else
                {
                    PruneIdleSampleCacheLocked();
                    ownedTcs = new TaskCompletionSource<CachedProviderSample>(TaskCreationOptions.RunContinuationsAsynchronously);
                    _sampleCache[key] = new SampleCacheSlot { InFlight = ownedTcs };
                }
            }

            if (inFlightTask is not null)
            {
                CachedProviderSample shared = await inFlightTask.WaitAsync(sessionCt).ConfigureAwait(false);
                if (!_systemSuspended &&
                    Volatile.Read(ref _policyGeneration) == policyGen &&
                    ReadCurrentProviderGeneration() == providerGen)
                {
                    return shared;
                }

                // Generations changed or system suspended while awaiting shared sample; retry or fail consistently.
                continue;
            }

            try
            {
                long sampleStartTimestamp = Stopwatch.GetTimestamp();
                long sampleNowMs = _monotonicClockMs();
                List<DeviceDescriptor> devs = [];
                List<MetricSample> samps = [];

                if (!_systemSuspended)
                {
                    if (normalizedLhm.Length > 0)
                    {
                        ProviderSampleSnapshot lhmSnap = _lhmProvider.ReadSamples(normalizedLhm, sampleNowMs);
                        MergeUniqueDevices(devs, lhmSnap.Devices);
                        samps.AddRange(lhmSnap.Samples);
                    }

                    if (normalizedFps.Length > 0)
                    {
                        _fpsProvider.TryEnsureCaptureStarted();
                        ProviderSampleSnapshot fpsSnap = _fpsProvider.ReadSamples(normalizedFps, sampleNowMs);
                        MergeUniqueDevices(devs, fpsSnap.Devices);
                        samps.AddRange(fpsSnap.Samples);
                    }
                }

                long elapsedMs = Math.Max(0, (long)Stopwatch.GetElapsedTime(sampleStartTimestamp).TotalMilliseconds);
                Interlocked.Exchange(ref _lastSamplingDurationMs, elapsedMs);
                Interlocked.Exchange(ref _lastBatchTimestampMs, sampleNowMs);
                if (samps.Count > 0)
                {
                    Interlocked.Increment(ref _progressSeq);
                }

                var result = new CachedProviderSample(
                    new ProviderSampleSnapshot(devs, samps),
                    sampleNowMs);

                bool stillValid = !_systemSuspended &&
                                  Volatile.Read(ref _policyGeneration) == policyGen &&
                                  ReadCurrentProviderGeneration() == providerGen;

                lock (_sampleCacheLock)
                {
                    if (_sampleCache.TryGetValue(key, out SampleCacheSlot? slot))
                    {
                        bool ownsSlot = ReferenceEquals(slot.InFlight, ownedTcs);
                        if (ownsSlot)
                        {
                            slot.InFlight = null;
                            if (stillValid && cacheTtlMs > 0)
                            {
                                slot.Completed = result;
                            }
                            else if (!stillValid)
                            {
                                _sampleCache.Remove(key);
                            }
                        }
                    }
                }

                ownedTcs!.TrySetResult(result);

                if (stillValid)
                {
                    return result;
                }
            }
            catch (Exception ex)
            {
                lock (_sampleCacheLock)
                {
                    if (_sampleCache.TryGetValue(key, out SampleCacheSlot? slot) && ReferenceEquals(slot.InFlight, ownedTcs))
                    {
                        slot.InFlight = null;
                        _sampleCache.Remove(key);
                    }
                }

                ownedTcs!.TrySetException(ex);
                throw;
            }
        }

        string exhaustedReason = _systemSuspended ? "SYSTEM_POWER_SUSPENDED" : "SAMPLE_GENERATION_CONFLICT";
        return BuildUnavailableCachedSample(normalizedLhm, normalizedFps, _monotonicClockMs(), exhaustedReason);
    }

    private void PruneIdleSampleCacheLocked()
    {
        if (_sampleCache.Count < MaxIdleSampleCacheEntries)
        {
            return;
        }

        SampleCacheKey? oldestIdleKey = null;
        long oldestTimestamp = long.MaxValue;
        List<SampleCacheKey> idleWithoutSample = [];

        foreach (KeyValuePair<SampleCacheKey, SampleCacheSlot> kv in _sampleCache)
        {
            if (kv.Value.InFlight is not null)
            {
                continue;
            }

            if (kv.Value.Completed is null)
            {
                idleWithoutSample.Add(kv.Key);
            }
            else if (kv.Value.Completed.TimestampMs < oldestTimestamp)
            {
                oldestTimestamp = kv.Value.Completed.TimestampMs;
                oldestIdleKey = kv.Key;
            }
        }

        if (idleWithoutSample.Count > 0)
        {
            foreach (SampleCacheKey k in idleWithoutSample)
            {
                _sampleCache.Remove(k);
            }
            return;
        }

        if (oldestIdleKey.HasValue)
        {
            _sampleCache.Remove(oldestIdleKey.Value);
        }
    }

    private static CachedProviderSample BuildUnavailableCachedSample(
        string[] lhmMetrics,
        string[] fpsMetrics,
        long timestampMs,
        string reason)
    {
        int total = lhmMetrics.Length + fpsMetrics.Length;
        if (total == 0)
        {
            return new CachedProviderSample(new ProviderSampleSnapshot([], []), timestampMs);
        }

        var samples = new List<MetricSample>(total);
        foreach (string metricId in lhmMetrics)
        {
            samples.Add(new MetricSample(
                MetricId: metricId,
                DeviceId: "host:sensor",
                Source: "NeonCat.SensorHost",
                Value: null,
                Unit: null,
                Quality: SampleQuality.Missing,
                Availability: MetricAvailability.Unavailable,
                Reason: reason,
                MonotonicTimestampMs: timestampMs));
        }

        foreach (string metricId in fpsMetrics)
        {
            samples.Add(new MetricSample(
                MetricId: metricId,
                DeviceId: "game:foreground",
                Source: "NeonCat.SensorHost",
                Value: null,
                Unit: metricId == SensorMetricCatalog.GameFps ? "fps" : "ms",
                Quality: SampleQuality.Missing,
                Availability: MetricAvailability.Unavailable,
                Reason: reason,
                MonotonicTimestampMs: timestampMs));
        }

        return new CachedProviderSample(new ProviderSampleSnapshot([], samples), timestampMs);
    }

    private static string[] NormalizeMetricIds(IReadOnlyList<string> metricIds)
    {
        if (metricIds.Count == 0)
        {
            return [];
        }

        if (metricIds.Count == 1)
        {
            return [metricIds[0]];
        }

        return metricIds.Distinct(StringComparer.Ordinal).OrderBy(static m => m, StringComparer.Ordinal).ToArray();
    }

    private static string BuildCanonicalMetricsKey(string[] lhmMetrics, string[] fpsMetrics)
    {
        if (lhmMetrics.Length + fpsMetrics.Length == 1)
        {
            return lhmMetrics.Length == 1 ? lhmMetrics[0] : fpsMetrics[0];
        }

        string lhmPart = lhmMetrics.Length > 0 ? string.Join(',', lhmMetrics) : string.Empty;
        string fpsPart = fpsMetrics.Length > 0 ? string.Join(',', fpsMetrics) : string.Empty;
        return $"{lhmPart}|{fpsPart}";
    }

    private readonly record struct SampleCacheKey(
        long PolicyGeneration,
        long ProviderGeneration,
        int AuthorizedScopeMask,
        string CanonicalMetricsKey);

    private sealed record CachedProviderSample(ProviderSampleSnapshot Snapshot, long TimestampMs);

    private sealed class SampleCacheSlot
    {
        public CachedProviderSample? Completed;
        public TaskCompletionSource<CachedProviderSample>? InFlight;
    }

    private SensorPipeResponse HandleGetDiagnostics(SensorPipeRequest request) =>
        new(
            ProtocolMajor: SensorProtocolConstants.ProtocolMajor,
            ProtocolMinor: SensorProtocolConstants.ProtocolMinor,
            RequestId: request.RequestId,
            Ok: true,
            ErrorCode: null,
            Diagnostics: BuildRedactedDiagnostics());

    private SensorPipeResponse HandleUnsubscribe(SensorPipeRequest request, Func<bool> tryMarkUnsubscribed)
    {
        if (tryMarkUnsubscribed())
        {
            _idleController.OnSubscriberRemoved();
        }

        return new SensorPipeResponse(
            ProtocolMajor: SensorProtocolConstants.ProtocolMajor,
            ProtocolMinor: SensorProtocolConstants.ProtocolMinor,
            RequestId: request.RequestId,
            Ok: true,
            ErrorCode: null);
    }

    private SensorPipeResponse HandleGetCatalogPage(SensorPipeRequest request, long sessionId, string? clientSid)
    {
        if (!IsCapabilityAuthorized(SensorCapabilityKind.AdvancedHardwareSensors))
        {
            Interlocked.Increment(ref _unauthorizedCapabilityRejections);
            return BuildErrorResponse(request.RequestId, "CAPABILITY_NOT_AUTHORIZED");
        }

        ApplyProbePolicyUnified(request.ProbePolicy, clientSid, sessionId);

        int offset = Math.Max(0, request.CatalogPageOffset ?? 0);
        int limit = Math.Clamp(
            request.CatalogPageLimit ?? SensorProtocolConstants.MaxCatalogPageEntries,
            1,
            SensorProtocolConstants.MaxCatalogPageEntries);

        (long catalogVersion, RedactedSensorCatalog redactedCatalog) =
            _lhmProvider.GetRedactedCatalogSnapshot(_monotonicClockMs());

        return BuildCatalogPageResponse(request.RequestId, catalogVersion, redactedCatalog, offset, limit);
    }

    internal static SensorPipeResponse BuildCatalogPageResponse(
        string requestId,
        long catalogVersion,
        RedactedSensorCatalog redactedCatalog,
        int offset,
        int limit) =>
        BuildCatalogPageResponseCore(requestId, catalogVersion, redactedCatalog.Entries, offset, limit, alreadyRedacted: true);

    internal static SensorPipeResponse BuildCatalogPageResponse(
        string requestId,
        long catalogVersion,
        IReadOnlyList<SensorCatalogEntry> allEntries,
        int offset,
        int limit) =>
        BuildCatalogPageResponseCore(requestId, catalogVersion, allEntries, offset, limit, alreadyRedacted: false);

    private static SensorPipeResponse BuildCatalogPageResponseCore(
        string requestId,
        long catalogVersion,
        IReadOnlyList<SensorCatalogEntry> allEntries,
        int offset,
        int limit,
        bool alreadyRedacted)
    {
        int totalEntries = allEntries.Count;
        int safeOffset = Math.Max(0, offset);
        int safeLimit = Math.Clamp(limit, 1, SensorProtocolConstants.MaxCatalogPageEntries);

        if (safeOffset >= totalEntries)
        {
            return new SensorPipeResponse(
                ProtocolMajor: SensorProtocolConstants.ProtocolMajor,
                ProtocolMinor: SensorProtocolConstants.ProtocolMinor,
                RequestId: requestId,
                Ok: true,
                ErrorCode: null,
                CatalogPage: new SensorCatalogPage(
                    CatalogVersion: catalogVersion,
                    Offset: safeOffset,
                    TotalEntries: totalEntries,
                    HasMore: false,
                    Entries: Array.Empty<SensorCatalogEntry>()));
        }

        // Measure each entry once using a reusable buffer writer instead of O(k^2) repeated envelope serialization.
        const int envelopeReserveBytes = 512;
        int entryByteBudget = Math.Max(1024, SensorProtocolConstants.MaxCatalogPageBytes - envelopeReserveBytes);
        int accumulatedBytes = 0;

        var measureBuf = new System.Buffers.ArrayBufferWriter<byte>(512);
        List<SensorCatalogEntry> pageEntries = new(Math.Min(safeLimit, totalEntries - safeOffset));
        for (int i = safeOffset; i < totalEntries && pageEntries.Count < safeLimit; i++)
        {
            SensorCatalogEntry entry = alreadyRedacted ? allEntries[i] : RedactCatalogEntry(allEntries[i]);
            measureBuf.Clear();
            using (var writer = new Utf8JsonWriter(measureBuf))
            {
                JsonSerializer.Serialize(writer, entry, SensorProtocolJsonContext.Default.SensorCatalogEntry);
            }
            int entrySize = measureBuf.WrittenCount + 1;

            if (pageEntries.Count > 0 && accumulatedBytes + entrySize > entryByteBudget)
            {
                break;
            }

            pageEntries.Add(entry);
            accumulatedBytes += entrySize;
        }

        SensorPipeResponse response = CreateCatalogPageResponse(requestId, catalogVersion, safeOffset, totalEntries, pageEntries);

        // Final exact UTF-8 payload verification against MaxCatalogPageBytes (48 KiB).
        while (pageEntries.Count > 1)
        {
            measureBuf.Clear();
            using (var writer = new Utf8JsonWriter(measureBuf))
            {
                JsonSerializer.Serialize(writer, response, SensorProtocolJsonContext.Default.SensorPipeResponse);
            }

            if (measureBuf.WrittenCount <= SensorProtocolConstants.MaxCatalogPageBytes)
            {
                break;
            }

            pageEntries.RemoveAt(pageEntries.Count - 1);
            response = CreateCatalogPageResponse(requestId, catalogVersion, safeOffset, totalEntries, pageEntries);
        }

        return response;
    }

    private static SensorPipeResponse CreateCatalogPageResponse(
        string requestId,
        long catalogVersion,
        int offset,
        int totalEntries,
        List<SensorCatalogEntry> pageEntries)
    {
        bool hasMore = offset + pageEntries.Count < totalEntries;
        return new SensorPipeResponse(
            ProtocolMajor: SensorProtocolConstants.ProtocolMajor,
            ProtocolMinor: SensorProtocolConstants.ProtocolMinor,
            RequestId: requestId,
            Ok: true,
            ErrorCode: null,
            CatalogPage: new SensorCatalogPage(
                CatalogVersion: catalogVersion,
                Offset: offset,
                TotalEntries: totalEntries,
                HasMore: hasMore,
                Entries: pageEntries.ToArray()));
    }

    private static SensorCatalogEntry RedactCatalogEntry(SensorCatalogEntry entry) =>
        entry with
        {
            HardwareId = DiagnosticRedactor.Redact(entry.HardwareId),
            ParentHardwareId = entry.ParentHardwareId is null ? null : DiagnosticRedactor.Redact(entry.ParentHardwareId),
            HardwareName = DiagnosticRedactor.Redact(entry.HardwareName),
            HardwareType = DiagnosticRedactor.Redact(entry.HardwareType),
            SensorId = DiagnosticRedactor.Redact(entry.SensorId),
            SensorName = DiagnosticRedactor.Redact(entry.SensorName),
            SensorType = DiagnosticRedactor.Redact(entry.SensorType),
            Unit = DiagnosticRedactor.Redact(entry.Unit)
        };

    private SensorPipeResponse HandleRequestRescan(SensorPipeRequest request, long sessionId, string? clientSid)
    {
        if (!IsCapabilityAuthorized(SensorCapabilityKind.AdvancedHardwareSensors))
        {
            Interlocked.Increment(ref _unauthorizedCapabilityRejections);
            return BuildErrorResponse(request.RequestId, "CAPABILITY_NOT_AUTHORIZED");
        }

        ApplyProbePolicyUnified(request.ProbePolicy, clientSid, sessionId);

        bool accepted;
        long nowMs = _monotonicClockMs();
        lock (_rescanLock)
        {
            if (_lastRescanAcceptedMs != long.MinValue && nowMs - _lastRescanAcceptedMs < _rescanCooldownMs)
            {
                accepted = false;
            }
            else
            {
                _lastRescanAcceptedMs = nowMs;
                accepted = true;
            }
        }

        if (accepted)
        {
            _lhmProvider.RequestRescan(nowMs);
            BumpProviderGeneration();
        }

        return new SensorPipeResponse(
            ProtocolMajor: SensorProtocolConstants.ProtocolMajor,
            ProtocolMinor: SensorProtocolConstants.ProtocolMinor,
            RequestId: request.RequestId,
            Ok: true,
            ErrorCode: null,
            Diagnostics: BuildRedactedDiagnostics(),
            RescanAccepted: accepted);
    }

    private SensorPipeResponse HandleConfigureNetworkExclusion(
        SensorPipeRequest request,
        long sessionId,
        Func<bool> tryMarkNetworkExclusionActive,
        Func<bool> tryClearNetworkExclusionActive)
    {
        if (!IsCapabilityAuthorized(SensorCapabilityKind.NetworkTrafficEtw))
        {
            Interlocked.Increment(ref _unauthorizedCapabilityRejections);
            return BuildErrorResponse(request.RequestId, "CAPABILITY_NOT_AUTHORIZED");
        }

        if (!SensorProtocolValidator.TryValidateNetworkExclusionConfig(request.NetworkExclusionConfig, out string? configErr))
        {
            return BuildErrorResponse(request.RequestId, configErr ?? "INVALID_NETWORK_EXCLUSION_CONFIG");
        }

        NetworkExclusionConfigDto cfg = request.NetworkExclusionConfig!;
        bool wantsActive = cfg.Enabled && cfg.Rules is { Count: > 0 };
        if (wantsActive && tryMarkNetworkExclusionActive())
        {
            lock (_idleTransitionLock)
            {
                bool woke = _idleController.OnSubscriberAdded();
                if (woke && !_systemSuspended)
                {
                    _lhmProvider.WakeFromIdle();
                    _fpsProvider.WakeFromIdle();
                    _networkExclusionProvider.WakeFromIdle();
                    BumpProviderGeneration();
                }
            }
        }

        (NetworkExclusionStatusDto status, string? errorCode) =
            _networkExclusionProvider.ConfigureForSession(sessionId, cfg);
        if (!string.IsNullOrEmpty(errorCode))
        {
            if (tryClearNetworkExclusionActive())
            {
                lock (_idleTransitionLock)
                {
                    _idleController.OnSubscriberRemoved();
                }
            }

            return new SensorPipeResponse(
                ProtocolMajor: SensorProtocolConstants.ProtocolMajor,
                ProtocolMinor: SensorProtocolConstants.ProtocolMinor,
                RequestId: request.RequestId,
                Ok: false,
                ErrorCode: errorCode,
                NetworkExclusionStatus: status);
        }

        if (!wantsActive && tryClearNetworkExclusionActive())
        {
            lock (_idleTransitionLock)
            {
                _idleController.OnSubscriberRemoved();
            }
        }

        return new SensorPipeResponse(
            ProtocolMajor: SensorProtocolConstants.ProtocolMajor,
            ProtocolMinor: SensorProtocolConstants.ProtocolMinor,
            RequestId: request.RequestId,
            Ok: true,
            ErrorCode: null,
            NetworkExclusionStatus: status);
    }

    private bool IsCapabilityAuthorized(SensorCapabilityKind kind)
    {
        if (kind == SensorCapabilityKind.GameFpsEtw)
        {
            return _authorizedCapabilities.Contains(kind) && _fpsProvider.EtwFpsAuthorized;
        }

        if (kind == SensorCapabilityKind.NetworkTrafficEtw)
        {
            return _authorizedCapabilities.Contains(kind) && _networkExclusionProvider.IsAuthorized;
        }

        return _authorizedCapabilities.Contains(kind);
    }

    public SensorHostDiagnosticSummary BuildRedactedDiagnostics()
    {
        long nowMs = _monotonicClockMs();
        long uptimeSeconds = Math.Max(0, (nowMs - _startedTickMs) / 1000);
        PawnIoDetectionResult pawnIo = _lhmProvider.LatestPawnIoStatus;
        string? pawnIoVersion = string.IsNullOrWhiteSpace(pawnIo.DriverVersion)
            ? null
            : DiagnosticRedactor.Redact(pawnIo.DriverVersion);

        long lastBatchMs = Volatile.Read(ref _lastBatchTimestampMs);
        long maxSampleAgeMs = lastBatchMs == long.MinValue
            ? 0
            : Math.Max(_lhmProvider.LastMaxSampleAgeMs, Math.Max(0, nowMs - lastBatchMs));

        return new SensorHostDiagnosticSummary(
            ServiceVersion: DiagnosticRedactor.Redact(_config.ServiceVersion),
            HostIdentityMode: DiagnosticRedactor.Redact(_config.HostIdentityMode),
            DriverPresent: _lhmProvider.IsAvailable,
            EtwFpsAuthorized: IsCapabilityAuthorized(SensorCapabilityKind.GameFpsEtw),
            ActiveSubscribers: _idleController.ActiveSubscribers,
            IdleSleeping: _idleController.IsIdleSleeping,
            UptimeSeconds: uptimeSeconds,
            ProgressSeq: Volatile.Read(ref _progressSeq),
            SamplingDurationMs: Volatile.Read(ref _lastSamplingDurationMs),
            MaxSampleAgeMs: maxSampleAgeMs,
            PawnIoVersion: pawnIoVersion,
            PawnIoVersionSupported: pawnIo.VersionSupported,
            FpsBackend: ResolveFpsBackendName(),
            CatalogVersion: _lhmProvider.CatalogVersion);
    }

    private string ResolveFpsBackendName()
    {
        if (!IsCapabilityAuthorized(SensorCapabilityKind.GameFpsEtw))
        {
            return "Disabled";
        }

        if (_fpsProvider.UsingNativeFallback)
        {
            return "NativeEtw";
        }

        if (_fpsProvider.IsCaptureActive)
        {
            return "PresentMon";
        }

        if (_fpsProvider.StatusCode.Contains("NATIVE", StringComparison.OrdinalIgnoreCase))
        {
            return "NativeEtw";
        }

        return _fpsProvider.IsAvailable ? "PresentMon" : "Unavailable";
    }

    private static SensorPipeResponse BuildErrorResponse(string requestId, string errorCode) =>
        new(
            ProtocolMajor: SensorProtocolConstants.ProtocolMajor,
            ProtocolMinor: SensorProtocolConstants.ProtocolMinor,
            RequestId: requestId,
            Ok: false,
            ErrorCode: DiagnosticRedactor.Redact(errorCode));

    internal static uint? TryGetForegroundProcessId()
    {
        if (s_isSessionZero.Value)
        {
            return null;
        }

        try
        {
            nint hwnd = Win32PipeInterop.GetForegroundWindow();
            if (hwnd == nint.Zero)
            {
                return null;
            }

            _ = Win32PipeInterop.GetWindowThreadProcessId(hwnd, out uint pid);
            return pid == 0 ? null : pid;
        }
        catch
        {
            return null;
        }
    }

    private sealed class ActiveSessionPolicyState(string clientUserSid)
    {
        public string ClientUserSid { get; } = clientUserSid;
        public SensorProbePolicyDto? LastPolicy { get; set; }
        public long SubmitOrder { get; set; }
    }

    private sealed class SessionSubscriptionCache
    {
        private string[]? _lastRawMetricIds;
        public SensorCapabilityKind[] RequiredCapabilities { get; private set; } = [];
        public List<string> BaselineMetrics { get; private set; } = [];
        public List<string> LhmMetrics { get; private set; } = [];
        public List<string> FpsMetrics { get; private set; } = [];
        public string[] NormalizedLhm { get; private set; } = [];
        public string[] NormalizedFps { get; private set; } = [];
        public string CanonicalKey { get; private set; } = string.Empty;

        public bool TryMatch(IReadOnlyList<string> incoming)
        {
            if (_lastRawMetricIds is null || _lastRawMetricIds.Length != incoming.Count)
            {
                return false;
            }

            for (int i = 0; i < _lastRawMetricIds.Length; i++)
            {
                if (!string.Equals(_lastRawMetricIds[i], incoming[i], StringComparison.Ordinal))
                {
                    return false;
                }
            }

            return true;
        }

        public void Update(
            IReadOnlyList<string> rawMetricIds,
            SensorCapabilityKind[] requiredCapabilities,
            List<string> baselineMetrics,
            List<string> lhmMetrics,
            List<string> fpsMetrics,
            string[] normalizedLhm,
            string[] normalizedFps,
            string canonicalKey)
        {
            string[] copy = new string[rawMetricIds.Count];
            for (int i = 0; i < rawMetricIds.Count; i++)
            {
                copy[i] = rawMetricIds[i];
            }

            _lastRawMetricIds = copy;
            RequiredCapabilities = requiredCapabilities;
            BaselineMetrics = baselineMetrics;
            LhmMetrics = lhmMetrics;
            FpsMetrics = fpsMetrics;
            NormalizedLhm = normalizedLhm;
            NormalizedFps = normalizedFps;
            CanonicalKey = canonicalKey;
        }
    }

    private static void MergeUniqueDevices(List<DeviceDescriptor> target, IReadOnlyList<DeviceDescriptor> incoming)
    {
        if (incoming.Count == 0)
        {
            return;
        }

        if (target.Count == 0 && incoming.Count == 1)
        {
            target.Add(incoming[0]);
            return;
        }

        if (target.Count + incoming.Count <= 16)
        {
            for (int i = 0; i < incoming.Count; i++)
            {
                DeviceDescriptor dev = incoming[i];
                bool exists = false;
                for (int j = 0; j < target.Count; j++)
                {
                    if (string.Equals(target[j].DeviceId, dev.DeviceId, StringComparison.Ordinal))
                    {
                        exists = true;
                        break;
                    }
                }

                if (!exists)
                {
                    target.Add(dev);
                }
            }

            return;
        }

        var seen = new HashSet<string>(target.Count + incoming.Count, StringComparer.Ordinal);
        for (int i = 0; i < target.Count; i++)
        {
            seen.Add(target[i].DeviceId);
        }

        for (int i = 0; i < incoming.Count; i++)
        {
            DeviceDescriptor dev = incoming[i];
            if (seen.Add(dev.DeviceId))
            {
                target.Add(dev);
            }
        }
    }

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
