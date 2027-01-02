using System.Text.Json;
using NeonCat.Contracts;
using NeonCat.Protocol;
using NeonCat.SensorHost.Providers;
using NeonCat.SensorHost.Security;

namespace NeonCat.SensorHost.Server;

public sealed partial class HardenedSensorPipeServer
{
    private static readonly Lazy<bool> s_isSessionZero = new(static () =>
        Win32PipeInterop.ProcessIdToSessionId((uint)Environment.ProcessId, out uint sessionId) && sessionId == 0);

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

        return _fpsProvider.IsAvailable ? "NativeEtw" : "Unavailable";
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
}
