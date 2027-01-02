using System.Diagnostics;
using System.Text.Json;
using NeonCat.Contracts;
using NeonCat.Protocol;
using NeonCat.SensorHost.Providers;

namespace NeonCat.SensorHost.Server;

public sealed partial class HardenedSensorPipeServer
{
    private const int MaxIdleSampleCacheEntries = 64;

    [ThreadStatic]
    private static System.Buffers.ArrayBufferWriter<byte>? t_subscribeMeasureBuffer;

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

                // Leader completes ownedTcs OUTSIDE _sampleCacheLock.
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

                // Leader completes ownedTcs OUTSIDE _sampleCacheLock.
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
}
