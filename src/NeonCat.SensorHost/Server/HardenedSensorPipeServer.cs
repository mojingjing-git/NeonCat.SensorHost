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
/// - SensorProtocolValidator 5-op whitelist + Enum.IsDefined + 64 KiB frame limit + depth-8 JSON limit
/// - Atomic Authorized Capability Gate (never activating ETW or hardware providers when unauthorized)
/// - Bounded per-connection send queue (DropOldest backpressure)
/// - 15s idle zero-poll sleep state machine and redacted diagnostics
/// </summary>
public sealed class HardenedSensorPipeServer : IAsyncDisposable
{
    public const int MaxObservedClients = 64;

    private readonly SensorHostConfiguration _config;
    private readonly LhmSensorProvider _lhmProvider;
    private readonly PresentMonFpsProvider _fpsProvider;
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
    private readonly Queue<ClientPipeIdentity> _observedClients = new(MaxObservedClients);

    private Task? _idleLoopTask;
    private long _sequenceId;
    private int _oversizedFrameRejections;
    private int _deepJsonRejections;
    private int _invalidOperationRejections;
    private int _unauthorizedCapabilityRejections;
    private int _clientIsolationRejections;
    private int _sqosRejections;
    private int _droppedOutboundFrames;
    private bool _disposed;

    public string PipeName => _config.PipeName;
    public SafePipeHandle PrimaryPipeHandle => _primaryPipeHandle;
    public IdleSleepController IdleController => _idleController;
    public LhmSensorProvider LhmProvider => _lhmProvider;
    public PresentMonFpsProvider FpsProvider => _fpsProvider;

    public int EtwActivationCount => _fpsProvider.ActivationCount;
    public int OversizedFrameRejections => Volatile.Read(ref _oversizedFrameRejections);
    public int DeepJsonRejections => Volatile.Read(ref _deepJsonRejections);
    public int InvalidOperationRejections => Volatile.Read(ref _invalidOperationRejections);
    public int UnauthorizedCapabilityRejections => Volatile.Read(ref _unauthorizedCapabilityRejections);
    public int ClientIsolationRejections => Volatile.Read(ref _clientIsolationRejections);
    public int SqosRejections => Volatile.Read(ref _sqosRejections);
    public int DroppedOutboundFrames => Volatile.Read(ref _droppedOutboundFrames);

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
        Func<long>? monotonicClockMs = null)
    {
        _config = config ?? throw new ArgumentNullException(nameof(config));
        _monotonicClockMs = monotonicClockMs ?? (() => Environment.TickCount64);
        _startedTickMs = _monotonicClockMs();

        _authorizedCapabilities = new HashSet<SensorCapabilityKind>(_config.AuthorizedCapabilities);
        _lhmProvider = lhmProvider ?? new LhmSensorProvider();
        _fpsProvider = fpsProvider ?? new PresentMonFpsProvider(
            etwFpsAuthorized: _authorizedCapabilities.Contains(SensorCapabilityKind.GameFpsEtw),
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

        _securityDescriptor = PipeDaclBuilder.BuildSensorHostPipeDescriptor(ownerSid, clientSid);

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
        ObjectDisposedException.ThrowIf(_disposed, this);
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
        if (_idleController.EvaluateIdleTransition())
        {
            _lhmProvider.EnterIdleSleep();
            _fpsProvider.EnterIdleSleep();
            return true;
        }

        return false;
    }

    /// <summary>
    /// Instant one-click ETW FPS disable for anti-cheat compatibility.
    /// </summary>
    public void DisableEtwFpsImmediately()
    {
        _fpsProvider.DisableImmediately();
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
                continue;
            }

            try
            {
                await HandleClientSessionAsync(serverPipeHandle, pipeStream, ct).ConfigureAwait(false);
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
        bool identityChecked = false;
        bool hasSubscribedInSession = false;

        int queueCapacity = Math.Clamp(_config.OutboundSendQueueCapacity, 1, 256);
        Channel<SensorPipeResponse> outboundQueue = Channel.CreateBounded<SensorPipeResponse>(
            new BoundedChannelOptions(queueCapacity)
            {
                FullMode = BoundedChannelFullMode.DropOldest,
                SingleReader = true,
                SingleWriter = false
            });

        using CancellationTokenSource sessionCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Task writerTask = RunBoundedWriterAsync(pipeStream, outboundQueue.Reader, sessionCts.Token);

        try
        {
            while (!sessionCts.IsCancellationRequested && pipeStream.IsConnected)
            {
                SensorPipeRequest? request;
                try
                {
                    request = await LengthPrefixedFrameCodec.ReadFrameAsync(
                        pipeStream,
                        SensorProtocolJsonContext.Default.SensorPipeRequest,
                        sessionCts.Token).ConfigureAwait(false);
                }
                catch (InvalidDataException)
                {
                    // Oversized (> 64 KiB) or non-positive frame header: terminate immediately.
                    Interlocked.Increment(ref _oversizedFrameRejections);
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
                    await EnqueueResponseAsync(
                        outboundQueue,
                        BuildErrorResponse(string.Empty, errorCode),
                        sessionCts.Token).ConfigureAwait(false);
                    break;
                }
                catch (EndOfStreamException)
                {
                    return;
                }
                catch (IOException)
                {
                    return;
                }

                if (request is null)
                {
                    return;
                }

                // First-frame security inspection: SQOS + client SID + client session isolation
                if (!identityChecked)
                {
                    identityChecked = true;
                    (bool allowed, string? rejectCode) = VerifyClientIdentityAndIsolation(serverPipeHandle);
                    if (!allowed)
                    {
                        await EnqueueResponseAsync(
                            outboundQueue,
                            BuildErrorResponse(request.RequestId ?? string.Empty, rejectCode ?? "CLIENT_ISOLATION_DENIED"),
                            sessionCts.Token).ConfigureAwait(false);
                        break;
                    }
                }

                SensorPipeResponse response = ProcessRequest(request, ref hasSubscribedInSession);
                await EnqueueResponseAsync(outboundQueue, response, sessionCts.Token).ConfigureAwait(false);
            }
        }
        finally
        {
            if (hasSubscribedInSession)
            {
                _idleController.OnSubscriberRemoved();
            }

            outboundQueue.Writer.TryComplete();
            try
            {
                await writerTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (IOException)
            {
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

    private ValueTask EnqueueResponseAsync(
        Channel<SensorPipeResponse> outboundQueue,
        SensorPipeResponse response,
        CancellationToken ct)
    {
        int capacity = Math.Clamp(_config.OutboundSendQueueCapacity, 1, 256);
        if (outboundQueue.Reader.Count >= capacity)
        {
            Interlocked.Increment(ref _droppedOutboundFrames);
        }

        return outboundQueue.Writer.WriteAsync(response, ct);
    }

    private static async Task RunBoundedWriterAsync(
        NamedPipeServerStream pipeStream,
        ChannelReader<SensorPipeResponse> reader,
        CancellationToken ct)
    {
        await foreach (SensorPipeResponse response in reader.ReadAllAsync(ct).ConfigureAwait(false))
        {
            if (!pipeStream.IsConnected)
            {
                break;
            }

            await LengthPrefixedFrameCodec.WriteFrameAsync(
                pipeStream,
                response,
                SensorProtocolJsonContext.Default.SensorPipeResponse,
                ct).ConfigureAwait(false);
        }
    }

    private (bool Allowed, string? RejectErrorCode) VerifyClientIdentityAndIsolation(SafePipeHandle serverPipeHandle)
    {
        ClientPipeIdentity identity;
        try
        {
            identity = SecurePipeFactory.InspectConnectedClient(serverPipeHandle);
        }
        catch
        {
            Interlocked.Increment(ref _clientIsolationRejections);
            return (false, "CLIENT_IDENTITY_INSPECTION_FAILED");
        }

        lock (_auditLock)
        {
            while (_observedClients.Count >= MaxObservedClients)
            {
                _observedClients.Dequeue();
            }
            _observedClients.Enqueue(identity);
        }

        // Enforce SQOS anti-impersonation (SecurityAnonymous=0 or SecurityIdentification=1)
        if (_config.RequireIdentificationSqos &&
            identity.TokenImpersonationLevel > Win32PipeInterop.SecurityImpersonationLevelIdentification)
        {
            Interlocked.Increment(ref _sqosRejections);
            return (false, "CLIENT_SQOS_IMPERSONATION_REJECTED");
        }

        // Enforce Client SID isolation if configured
        if (_allowedClientSidStrings is not null &&
            !_allowedClientSidStrings.Contains(identity.ClientUserSid))
        {
            Interlocked.Increment(ref _clientIsolationRejections);
            return (false, "CLIENT_SID_NOT_AUTHORIZED");
        }

        // Enforce Client Session isolation if configured
        if (_config.AllowedClientSessionId.HasValue &&
            identity.ClientSessionId != _config.AllowedClientSessionId.Value)
        {
            Interlocked.Increment(ref _clientIsolationRejections);
            return (false, "CLIENT_SESSION_NOT_AUTHORIZED");
        }

        if (_config.EnforceInteractiveClientSession && identity.ClientSessionId == 0)
        {
            Interlocked.Increment(ref _clientIsolationRejections);
            return (false, "CLIENT_NON_INTERACTIVE_SESSION_REJECTED");
        }

        return (true, null);
    }

    private SensorPipeResponse ProcessRequest(SensorPipeRequest request, ref bool hasSubscribedInSession)
    {
        // Authoritative NeonCat.Protocol validator (protocol major, requestId, Enum.IsDefined, metric quota)
        if (!SensorProtocolValidator.TryValidateRequest(request, out string? validationError))
        {
            if (string.Equals(validationError, "OPERATION_NOT_ALLOWED", StringComparison.Ordinal))
            {
                Interlocked.Increment(ref _invalidOperationRejections);
            }

            return BuildErrorResponse(request.RequestId ?? string.Empty, validationError ?? "INVALID_REQUEST");
        }

        // Defensive explicit Enum.IsDefined + strict 5-op whitelist dispatch
        if (!Enum.IsDefined(request.Operation))
        {
            Interlocked.Increment(ref _invalidOperationRejections);
            return BuildErrorResponse(request.RequestId, "OPERATION_NOT_ALLOWED");
        }

        return request.Operation switch
        {
            SensorPipeOperation.Hello => HandleHello(request),
            SensorPipeOperation.GetCapabilities => HandleGetCapabilities(request),
            SensorPipeOperation.Subscribe => HandleSubscribe(request, ref hasSubscribedInSession),
            SensorPipeOperation.GetDiagnostics => HandleGetDiagnostics(request),
            SensorPipeOperation.Unsubscribe => HandleUnsubscribe(request, ref hasSubscribedInSession),
            _ => RejectUnknownOperation(request)
        };
    }

    private SensorPipeResponse RejectUnknownOperation(SensorPipeRequest request)
    {
        Interlocked.Increment(ref _invalidOperationRejections);
        return BuildErrorResponse(request.RequestId, "OPERATION_NOT_ALLOWED");
    }

    private SensorPipeResponse HandleHello(SensorPipeRequest request) =>
        new(
            ProtocolMajor: SensorProtocolConstants.ProtocolMajor,
            ProtocolMinor: SensorProtocolConstants.ProtocolMinor,
            RequestId: request.RequestId,
            Ok: true,
            ErrorCode: null,
            Diagnostics: BuildRedactedDiagnostics());

    private SensorPipeResponse HandleGetCapabilities(SensorPipeRequest request)
    {
        List<SensorCapabilityDescriptor> descriptors = [];

        foreach (SensorCapabilityKind kind in Enum.GetValues<SensorCapabilityKind>())
        {
            bool authorized = IsCapabilityAuthorized(kind);
            bool available;
            string statusCode;

            switch (kind)
            {
                case SensorCapabilityKind.BaselineUserMode:
                    available = authorized;
                    statusCode = authorized ? "OK" : "CAPABILITY_NOT_AUTHORIZED";
                    break;
                case SensorCapabilityKind.AdvancedHardwareSensors:
                    available = authorized && _lhmProvider.IsAvailable;
                    statusCode = !authorized ? "CAPABILITY_NOT_AUTHORIZED" : _lhmProvider.StatusCode;
                    break;
                case SensorCapabilityKind.GameFpsEtw:
                    available = authorized && _fpsProvider.IsAvailable;
                    statusCode = !authorized ? "CAPABILITY_NOT_AUTHORIZED" : _fpsProvider.StatusCode;
                    break;
                default:
                    available = false;
                    statusCode = "UNSUPPORTED";
                    break;
            }

            descriptors.Add(new SensorCapabilityDescriptor(
                Kind: kind,
                AuthorizedByHost: authorized,
                Available: available,
                StatusCode: DiagnosticRedactor.Redact(statusCode),
                ProvidedMetricIds: SensorMetricCatalog.GetMetricsForCapability(kind)));
        }

        return new SensorPipeResponse(
            ProtocolMajor: SensorProtocolConstants.ProtocolMajor,
            ProtocolMinor: SensorProtocolConstants.ProtocolMinor,
            RequestId: request.RequestId,
            Ok: true,
            ErrorCode: null,
            Capabilities: descriptors);
    }

    private SensorPipeResponse HandleSubscribe(SensorPipeRequest request, ref bool hasSubscribedInSession)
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

        // Atomic Authorized Capability Gate: validate EVERY metric BEFORE activating any provider or ETW session.
        List<string> baselineMetrics = [];
        List<string> lhmMetrics = [];
        List<string> fpsMetrics = [];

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

        // Wake from idle sleep if needed and register active subscriber
        if (!hasSubscribedInSession)
        {
            hasSubscribedInSession = true;
            if (_idleController.OnSubscriberAdded())
            {
                _lhmProvider.WakeFromIdle();
                _fpsProvider.WakeFromIdle();
            }
        }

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

        if (lhmMetrics.Count > 0)
        {
            ProviderSampleSnapshot lhmSnap = _lhmProvider.ReadSamples(lhmMetrics, nowMs);
            MergeUniqueDevices(devices, lhmSnap.Devices);
            samples.AddRange(lhmSnap.Samples);
        }

        if (fpsMetrics.Count > 0)
        {
            // Safe: GameFpsEtw authorization already passed atomically above.
            _fpsProvider.TryEnsureCaptureStarted();
            ProviderSampleSnapshot fpsSnap = _fpsProvider.ReadSamples(fpsMetrics, nowMs);
            MergeUniqueDevices(devices, fpsSnap.Devices);
            samples.AddRange(fpsSnap.Samples);
        }

        TelemetryBatch batch = new(
            SequenceId: seq,
            MonotonicTimestampMs: nowMs,
            Devices: devices,
            Samples: samples);

        return new SensorPipeResponse(
            ProtocolMajor: SensorProtocolConstants.ProtocolMajor,
            ProtocolMinor: SensorProtocolConstants.ProtocolMinor,
            RequestId: request.RequestId,
            Ok: true,
            ErrorCode: null,
            Batch: batch);
    }

    private SensorPipeResponse HandleGetDiagnostics(SensorPipeRequest request) =>
        new(
            ProtocolMajor: SensorProtocolConstants.ProtocolMajor,
            ProtocolMinor: SensorProtocolConstants.ProtocolMinor,
            RequestId: request.RequestId,
            Ok: true,
            ErrorCode: null,
            Diagnostics: BuildRedactedDiagnostics());

    private SensorPipeResponse HandleUnsubscribe(SensorPipeRequest request, ref bool hasSubscribedInSession)
    {
        if (hasSubscribedInSession)
        {
            hasSubscribedInSession = false;
            _idleController.OnSubscriberRemoved();
        }

        return new SensorPipeResponse(
            ProtocolMajor: SensorProtocolConstants.ProtocolMajor,
            ProtocolMinor: SensorProtocolConstants.ProtocolMinor,
            RequestId: request.RequestId,
            Ok: true,
            ErrorCode: null);
    }

    private bool IsCapabilityAuthorized(SensorCapabilityKind kind)
    {
        if (kind == SensorCapabilityKind.GameFpsEtw)
        {
            return _authorizedCapabilities.Contains(kind) && _fpsProvider.EtwFpsAuthorized;
        }

        return _authorizedCapabilities.Contains(kind);
    }

    public SensorHostDiagnosticSummary BuildRedactedDiagnostics()
    {
        long uptimeSeconds = Math.Max(0, (_monotonicClockMs() - _startedTickMs) / 1000);
        return new SensorHostDiagnosticSummary(
            ServiceVersion: DiagnosticRedactor.Redact(_config.ServiceVersion),
            HostIdentityMode: DiagnosticRedactor.Redact(_config.HostIdentityMode),
            DriverPresent: _lhmProvider.IsAvailable,
            EtwFpsAuthorized: IsCapabilityAuthorized(SensorCapabilityKind.GameFpsEtw),
            ActiveSubscribers: _idleController.ActiveSubscribers,
            IdleSleeping: _idleController.IsIdleSleeping,
            UptimeSeconds: uptimeSeconds);
    }

    private static SensorPipeResponse BuildErrorResponse(string requestId, string errorCode) =>
        new(
            ProtocolMajor: SensorProtocolConstants.ProtocolMajor,
            ProtocolMinor: SensorProtocolConstants.ProtocolMinor,
            RequestId: requestId,
            Ok: false,
            ErrorCode: DiagnosticRedactor.Redact(errorCode));

    private static void MergeUniqueDevices(List<DeviceDescriptor> target, IReadOnlyList<DeviceDescriptor> incoming)
    {
        foreach (DeviceDescriptor dev in incoming)
        {
            if (!target.Any(existing => string.Equals(existing.DeviceId, dev.DeviceId, StringComparison.Ordinal)))
            {
                target.Add(dev);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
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

        _fpsProvider.Dispose();
        _lhmProvider.Dispose();
        _securityDescriptor.Dispose();
        _cts.Dispose();
    }
}
