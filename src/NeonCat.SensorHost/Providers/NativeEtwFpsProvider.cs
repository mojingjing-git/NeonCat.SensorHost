using System.Diagnostics;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using NeonCat.Contracts;
using NeonCat.SensorHost.Security;

namespace NeonCat.SensorHost.Providers;

/// <summary>
/// Computed FPS and frame-time summary for the selected interactive foreground render process.
/// </summary>
public sealed record AggregatedFpsMetrics(
    uint SelectedProcessId,
    double Fps,
    double AverageFrameTimeMs,
    double P99FrameTimeMs,
    int SampleCount,
    bool UsedTrimmedMean);

/// <summary>
/// Per-PID frame-time aggregator implementing:
/// - Independent per-PID buckets (never mixing two processes' frame intervals)
/// - Anti-PID-reuse verification via process creation timestamp
/// - 2-second rolling window pruning
/// - Sticky focus PID arbitration (1.1x foreground/stale, 1.2x warmup, 2.0x steady-locked)
/// - 6-sample trimmed mean (dropping 1 min + 1 max when sample count >= 6; direct mean when < 6) + P99 frame time
/// </summary>
public sealed class EtwFpsFrameAggregator
{
    public const long DefaultWindowMs = 2000;
    public const int DefaultPerPidCapacity = 2048;
    public const int MaxPerPidCapacity = 4096;
    public const int MaxTrackedPids = 64;
    public const int TrimmedMeanThreshold = 6;
    public const long FocusStaleThresholdMs = 800;
    public const long FocusSteadyLockMs = 3000;
    public const int FocusSteadyMinSamples = 20;
    public const double ForegroundSwitchRatio = 1.1;
    public const double WarmupSwitchRatio = 1.2;
    public const double SteadyLockSwitchRatio = 2.0;
    private const long ProcessMetadataRevalidateIntervalMs = 1000;
    private const long PruneThrottleIntervalMs = 250;

    private readonly long _windowMs;
    private readonly int _perPidCapacity;
    private readonly Func<uint, ulong>? _processStartKeyResolver;
    private readonly Func<uint?>? _foregroundPidResolver;
    private readonly Dictionary<uint, PidBucket> _buckets = [];

    private double[] _sortScratch = [];
    private long _lastFullPruneMs = long.MinValue;
    private uint _focusPid;
    private long _focusLockedAtMs;

    public uint CurrentFocusPid => _focusPid;

    public EtwFpsFrameAggregator(
        long windowMs = DefaultWindowMs,
        int perPidCapacity = DefaultPerPidCapacity,
        Func<uint, ulong>? processStartKeyResolver = null,
        Func<uint?>? foregroundPidResolver = null)
    {
        _windowMs = Math.Max(250, windowMs);
        _perPidCapacity = Math.Clamp(perPidCapacity, 16, MaxPerPidCapacity);
        _processStartKeyResolver = processStartKeyResolver;
        _foregroundPidResolver = foregroundPidResolver;
    }

    public void Clear()
    {
        _buckets.Clear();
        _focusPid = 0;
        _focusLockedAtMs = 0;
        _lastFullPruneMs = long.MinValue;
    }

    /// <summary>
    /// Resets LastPresentTicks and invalidates all per-PID 2-second frame-delta windows after ETW event loss
    /// so delayed-discovery dropped gaps never poison average or P99 frame times.
    /// </summary>
    public void InvalidateWindowsOnEventsLost()
    {
        foreach (PidBucket bucket in _buckets.Values)
        {
            bucket.Frames.Clear();
            bucket.HasLastPresentTicks = false;
            bucket.LastPresentTicks = 0;
        }

        _focusPid = 0;
        _focusLockedAtMs = 0;
    }

    /// <summary>
    /// Records an already-measured inter-present frame interval (in milliseconds) for a process.
    /// </summary>
    public void RecordFrameTime(uint processId, double frameTimeMs, long monotonicTimestampMs)
    {
        if (processId == 0 ||
            double.IsNaN(frameTimeMs) ||
            double.IsInfinity(frameTimeMs) ||
            frameTimeMs <= 0.0 ||
            frameTimeMs > 10_000.0)
        {
            return;
        }

        PidBucket bucket = GetOrCreateBucket(processId, monotonicTimestampMs);
        EnqueueFrame(bucket, frameTimeMs, monotonicTimestampMs);
        if (_lastFullPruneMs == long.MinValue || monotonicTimestampMs - _lastFullPruneMs >= PruneThrottleIntervalMs)
        {
            PruneStaleBuckets(monotonicTimestampMs);
        }
    }

    /// <summary>
    /// Records a raw present timestamp (QPC ticks) for a process and derives frame time from consecutive presents.
    /// </summary>
    public void RecordPresentTimestampTicks(
        uint processId,
        long presentQpcTicks,
        long qpcFrequency,
        long monotonicTimestampMs)
    {
        if (processId == 0 || qpcFrequency <= 0)
        {
            return;
        }

        PidBucket bucket = GetOrCreateBucket(processId, monotonicTimestampMs);
        if (bucket.HasLastPresentTicks)
        {
            if (presentQpcTicks <= bucket.LastPresentTicks)
            {
                bucket.LastEventMonotonicMs = monotonicTimestampMs;
                if (_lastFullPruneMs == long.MinValue || monotonicTimestampMs - _lastFullPruneMs >= PruneThrottleIntervalMs)
                {
                    PruneStaleBuckets(monotonicTimestampMs);
                }
                return;
            }

            long deltaTicks = presentQpcTicks - bucket.LastPresentTicks;
            double frameTimeMs = deltaTicks * 1000.0 / qpcFrequency;
            if (frameTimeMs > 0.05 && frameTimeMs <= 10_000.0)
            {
                EnqueueFrame(bucket, frameTimeMs, monotonicTimestampMs);
            }
        }

        bucket.LastPresentTicks = presentQpcTicks;
        bucket.HasLastPresentTicks = true;
        bucket.LastEventMonotonicMs = monotonicTimestampMs;
        if (_lastFullPruneMs == long.MinValue || monotonicTimestampMs - _lastFullPruneMs >= PruneThrottleIntervalMs)
        {
            PruneStaleBuckets(monotonicTimestampMs);
        }
    }

    public AggregatedFpsMetrics? TryComputeMetrics(long monotonicTimestampMs)
    {
        PruneStaleBuckets(monotonicTimestampMs);

        if (_buckets.Count == 0)
        {
            _focusPid = 0;
            _focusLockedAtMs = 0;
            return null;
        }

        uint selectedPid = SelectFocusPid(monotonicTimestampMs);
        if (selectedPid == 0 || !_buckets.TryGetValue(selectedPid, out PidBucket? selected) || selected.Frames.Count == 0)
        {
            return null;
        }

        int frameCount = selected.Frames.Count;
        if (_sortScratch.Length < frameCount)
        {
            _sortScratch = new double[Math.Max(frameCount, Math.Max(64, _sortScratch.Length * 2))];
        }

        int idx = 0;
        foreach (FrameEntry f in selected.Frames)
        {
            _sortScratch[idx++] = f.FrameTimeMs;
        }

        Array.Sort(_sortScratch, 0, frameCount);

        bool usedTrimmedMean = frameCount >= TrimmedMeanThreshold;
        double avgFrameTime;
        if (usedTrimmedMean)
        {
            double sum = 0.0;
            int innerCount = frameCount - 2;
            for (int i = 1; i < frameCount - 1; i++)
            {
                sum += _sortScratch[i];
            }
            avgFrameTime = sum / innerCount;
        }
        else
        {
            double sum = 0.0;
            for (int i = 0; i < frameCount; i++)
            {
                sum += _sortScratch[i];
            }
            avgFrameTime = sum / frameCount;
        }

        double fps = avgFrameTime > 0.001 ? 1000.0 / avgFrameTime : 0.0;
        int p99Index = Math.Clamp((int)Math.Ceiling(frameCount * 0.99) - 1, 0, frameCount - 1);
        double p99FrameTime = _sortScratch[p99Index];

        return new AggregatedFpsMetrics(
            SelectedProcessId: selectedPid,
            Fps: fps,
            AverageFrameTimeMs: avgFrameTime,
            P99FrameTimeMs: p99FrameTime,
            SampleCount: frameCount,
            UsedTrimmedMean: usedTrimmedMean);
    }

    private PidBucket GetOrCreateBucket(uint processId, long monotonicTimestampMs)
    {
        if (_buckets.TryGetValue(processId, out PidBucket? bucket))
        {
            if (_processStartKeyResolver is not null &&
                monotonicTimestampMs - bucket.LastStartKeyCheckMs >= ProcessMetadataRevalidateIntervalMs)
            {
                bucket.LastStartKeyCheckMs = monotonicTimestampMs;
                ulong currentStartKey = _processStartKeyResolver(processId);
                if (currentStartKey != 0 && bucket.ProcessStartKey != 0 && currentStartKey != bucket.ProcessStartKey)
                {
                    // PID was reused by a different process; discard prior process's frame history immediately.
                    bucket.Frames.Clear();
                    bucket.HasLastPresentTicks = false;
                    bucket.LastPresentTicks = 0;
                    bucket.ProcessStartKey = currentStartKey;
                    if (_focusPid == processId)
                    {
                        _focusLockedAtMs = monotonicTimestampMs;
                    }
                }
                else if (bucket.ProcessStartKey == 0 && currentStartKey != 0)
                {
                    bucket.ProcessStartKey = currentStartKey;
                }
            }

            return bucket;
        }

        if (_buckets.Count >= MaxTrackedPids)
        {
            EvictStalestBucket();
        }

        ulong startKey = _processStartKeyResolver is not null ? _processStartKeyResolver(processId) : 0UL;
        bucket = new PidBucket(processId, startKey, monotonicTimestampMs);
        _buckets[processId] = bucket;
        return bucket;
    }

    private void EnqueueFrame(PidBucket bucket, double frameTimeMs, long monotonicTimestampMs)
    {
        bucket.Frames.Enqueue(new FrameEntry(frameTimeMs, monotonicTimestampMs));
        while (bucket.Frames.Count > _perPidCapacity)
        {
            bucket.Frames.Dequeue();
        }
        bucket.LastEventMonotonicMs = monotonicTimestampMs;
    }

    private void PruneStaleBuckets(long monotonicTimestampMs)
    {
        _lastFullPruneMs = monotonicTimestampMs;
        List<uint>? toRemove = null;
        foreach (KeyValuePair<uint, PidBucket> kv in _buckets)
        {
            PidBucket bucket = kv.Value;
            while (bucket.Frames.Count > 0 &&
                   monotonicTimestampMs - bucket.Frames.Peek().MonotonicTimestampMs > _windowMs)
            {
                bucket.Frames.Dequeue();
            }

            if (bucket.Frames.Count == 0 &&
                monotonicTimestampMs - bucket.LastEventMonotonicMs > _windowMs)
            {
                toRemove ??= [];
                toRemove.Add(kv.Key);
            }
        }

        if (toRemove is not null)
        {
            foreach (uint pid in toRemove)
            {
                _buckets.Remove(pid);
                if (_focusPid == pid)
                {
                    _focusPid = 0;
                    _focusLockedAtMs = 0;
                }
            }
        }
    }

    private uint SelectFocusPid(long monotonicTimestampMs)
    {
        uint? fgPid = _foregroundPidResolver?.Invoke();
        uint normalizedFgPid = fgPid.GetValueOrDefault();

        bool hasActiveFocus = _focusPid != 0 &&
            _buckets.TryGetValue(_focusPid, out PidBucket? focusBucket) &&
            focusBucket.Frames.Count > 0;

        if (!hasActiveFocus)
        {
            // No active focus yet: prefer active foreground window if present, otherwise highest frame count.
            if (normalizedFgPid != 0 &&
                _buckets.TryGetValue(normalizedFgPid, out PidBucket? fgBucket) &&
                fgBucket.Frames.Count > 0)
            {
                _focusPid = normalizedFgPid;
                _focusLockedAtMs = monotonicTimestampMs;
                return _focusPid;
            }

            uint bestPid = 0;
            int bestCount = 0;
            long bestLatest = long.MinValue;
            foreach (KeyValuePair<uint, PidBucket> kv in _buckets)
            {
                int count = kv.Value.Frames.Count;
                if (count == 0)
                {
                    continue;
                }

                if (count > bestCount || (count == bestCount && kv.Value.LastEventMonotonicMs > bestLatest))
                {
                    bestPid = kv.Key;
                    bestCount = count;
                    bestLatest = kv.Value.LastEventMonotonicMs;
                }
            }

            if (bestPid != 0)
            {
                _focusPid = bestPid;
                _focusLockedAtMs = monotonicTimestampMs;
            }

            return bestPid;
        }

        // Evaluate strongest challenger against sticky focus PID with 3-tier hysteresis (1.1x / 1.2x / 2.0x).
        PidBucket currentFocus = _buckets[_focusPid];
        int focusCount = currentFocus.Frames.Count;

        uint challengerPid = 0;
        int challengerCount = 0;
        foreach (KeyValuePair<uint, PidBucket> kv in _buckets)
        {
            if (kv.Key == _focusPid || kv.Value.Frames.Count == 0)
            {
                continue;
            }

            if (kv.Value.Frames.Count > challengerCount)
            {
                challengerPid = kv.Key;
                challengerCount = kv.Value.Frames.Count;
            }
        }

        if (challengerPid == 0)
        {
            return _focusPid;
        }

        bool focusIsStale = monotonicTimestampMs - currentFocus.LastEventMonotonicMs >= FocusStaleThresholdMs;
        bool challengerIsForeground = normalizedFgPid != 0 && challengerPid == normalizedFgPid;
        bool focusIsSteadyLocked = !focusIsStale &&
            focusCount >= FocusSteadyMinSamples &&
            monotonicTimestampMs - _focusLockedAtMs >= FocusSteadyLockMs;

        double requiredRatio;
        if (challengerIsForeground || focusIsStale)
        {
            requiredRatio = ForegroundSwitchRatio; // 1.1x
        }
        else if (focusIsSteadyLocked)
        {
            requiredRatio = SteadyLockSwitchRatio; // 2.0x
        }
        else
        {
            requiredRatio = WarmupSwitchRatio; // 1.2x
        }

        if (challengerCount >= focusCount * requiredRatio)
        {
            _focusPid = challengerPid;
            _focusLockedAtMs = monotonicTimestampMs;
        }

        return _focusPid;
    }

    private void EvictStalestBucket()
    {
        uint oldestPid = 0;
        long oldestTs = long.MaxValue;
        foreach (KeyValuePair<uint, PidBucket> kv in _buckets)
        {
            if (kv.Key == _focusPid)
            {
                continue;
            }

            if (kv.Value.LastEventMonotonicMs < oldestTs)
            {
                oldestTs = kv.Value.LastEventMonotonicMs;
                oldestPid = kv.Key;
            }
        }

        if (oldestPid != 0)
        {
            _buckets.Remove(oldestPid);
        }
    }

    private readonly record struct FrameEntry(double FrameTimeMs, long MonotonicTimestampMs);

    private sealed class PidBucket(uint processId, ulong processStartKey, long createdAtMs)
    {
        public uint ProcessId { get; } = processId;
        public ulong ProcessStartKey { get; set; } = processStartKey;
        public long LastStartKeyCheckMs { get; set; } = createdAtMs;
        public long LastEventMonotonicMs { get; set; } = createdAtMs;
        public long LastPresentTicks { get; set; }
        public bool HasLastPresentTicks { get; set; }
        public Queue<FrameEntry> Frames { get; } = new();
    }
}

public interface INativeEtwFpsBackend : ISensorProvider
{
    bool EtwFpsAuthorized { get; }
    bool IsCaptureActive { get; }
    int ActivationCount { get; }
    bool TryEnsureCaptureStarted();
    void StopCapture();
    void DisableImmediately();
    void SetSystemSuspended(bool suspended) { }
}

internal unsafe interface INativeFpsTraceApi
{
    uint StartTrace(out ulong traceHandle, string instanceName, nint properties);
    uint EnableProvider(ulong traceHandle, in Guid providerId, uint controlCode, byte level, ulong matchAnyKeyword);
    ulong OpenTrace(ref NativeEtwFpsProvider.EtwEventTraceLogfileW logfile, out int lastWin32Error);
    uint ProcessTrace(ulong consumerHandle);
    uint CloseTrace(ulong consumerHandle);
}

/// <summary>
/// Pure Win32 advapi32.dll real-time ETW FPS provider subscribing to Microsoft-Windows-DXGI and Microsoft-Windows-D3D9
/// Present_Start events using NativeAOT-compatible [UnmanagedCallersOnly] callbacks and GCHandle user context.
/// Zero external ETW library dependency, zero DLL injection, zero process path/command-line retention.
/// </summary>
public sealed unsafe partial class NativeEtwFpsProvider : INativeEtwFpsBackend
{
    public const string SessionNamePrefix = "NeonCatNativeFps_";
    private const string ProviderSource = "NeonCat.SensorHost.NativeEtw";

    public static readonly Guid MicrosoftWindowsDxgiProviderGuid =
        new("ca11c036-0102-4a2d-a6ad-f03cfed5d3c9");
    public static readonly Guid MicrosoftWindowsD3D9ProviderGuid =
        new("783aca0a-790e-4d7f-8451-aa850511c6b9");

    // DXGI Present_Start (42) and PresentMultiplaneOverlay_Start (55); D3D9 Present_Start (1)
    internal const ushort DxgiPresentStartEventId = 42;
    internal const ushort DxgiPresentMpoStartEventId = 55;
    internal const ushort D3D9PresentStartEventId = 1;

    private const uint EventTraceRealTimeMode = 0x00000100;
    private const uint ProcessTraceModeRealTime = 0x00000100;
    internal const uint ProcessTraceModeRawTimestamp = 0x00001000u;
    private const uint ProcessTraceModeEventRecord = 0x10000000;
    private const uint EventControlCodeEnableProvider = 1;
    private const byte TraceLevelInformation = 4;
    private const uint ErrorAlreadyExists = 183;
    private const ulong InvalidProcessTraceHandle = ulong.MaxValue;
    private const long FilterCacheTtlMs = 1000;
    private const int MaxFilterCacheEntries = 256;

    private static readonly string[] SupportedMetrics =
    [
        SensorMetricCatalog.GameFps,
        SensorMetricCatalog.GameFrameTimeMs,
        SensorMetricCatalog.GameFrameTimeP99Ms
    ];

    private readonly IEtwSessionController _etwController;
    private readonly IInteractiveSessionFilter _sessionFilter;
    private readonly Func<long> _monotonicClockMs;
    private readonly Func<uint, (ulong CreationTime, string? ExeBaseName)> _processInfoResolver;
    private readonly EtwFpsFrameAggregator _aggregator;
    private readonly INativeFpsTraceApi _traceApi;
    private readonly Func<ulong, string, bool>? _stopSessionByHandle;
    private readonly Func<ulong, string, (bool Ok, uint EventsLost)>? _queryEventsLost;
    private readonly int _stopJoinTimeoutMs;
    private readonly long _qpcFrequency;
    private readonly object _sync = new();
    private readonly object _aggregationSync = new();
    private readonly Dictionary<uint, CachedPidFilterEntry> _pidFilterCache = [];

    private volatile FpsTraceSessionContext? _activeSession;
    private Thread? _drainingThread;
    private bool _starting;
    private volatile bool _etwFpsAuthorized;
    private volatile bool _instantlyDisabled;
    private volatile bool _systemSuspended;
    private volatile bool _captureActive;
    private int _activationCount;
    private long _totalEventsLost;
    private long _eventsLostWindowInvalidations;
    private string? _lastStartError;
    private int _disposed;

    public string EtwSessionName { get; }
    public SensorCapabilityKind CapabilityKind => SensorCapabilityKind.GameFpsEtw;
    public IReadOnlyList<string> SupportedMetricIds => SupportedMetrics;
    public int ActivationCount => Volatile.Read(ref _activationCount);
    internal long TotalEventsLost => Interlocked.Read(ref _totalEventsLost);
    internal long EventsLostWindowInvalidations => Interlocked.Read(ref _eventsLostWindowInvalidations);

    public bool EtwFpsAuthorized
    {
        get
        {
            lock (_sync)
            {
                return _etwFpsAuthorized && !_instantlyDisabled;
            }
        }
    }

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

    public bool IsAvailable
    {
        get
        {
            lock (_sync)
            {
                return _etwFpsAuthorized && !_instantlyDisabled;
            }
        }
    }

    public string StatusCode
    {
        get
        {
            lock (_sync)
            {
                if (_instantlyDisabled)
                {
                    return "ETW_FPS_DISABLED_FOR_ANTICHEAT";
                }
                if (!_etwFpsAuthorized)
                {
                    return "CAPABILITY_NOT_AUTHORIZED";
                }
                if (!string.IsNullOrEmpty(_lastStartError))
                {
                    return _lastStartError;
                }
                return _captureActive ? "OK_NATIVE_ETW" : "STANDBY_NATIVE_ETW";
            }
        }
    }

    public NativeEtwFpsProvider(
        bool etwFpsAuthorized,
        IEtwSessionController? etwController = null,
        IInteractiveSessionFilter? sessionFilter = null,
        Func<long>? monotonicClockMs = null,
        Func<uint, (ulong CreationTime, string? ExeBaseName)>? processInfoResolver = null,
        Func<uint?>? foregroundPidResolver = null,
        int? hostProcessId = null,
        long? qpcFrequencyOverride = null)
        : this(
            etwFpsAuthorized,
            etwController,
            sessionFilter,
            monotonicClockMs,
            processInfoResolver,
            foregroundPidResolver,
            hostProcessId,
            qpcFrequencyOverride,
            traceApi: null,
            stopJoinTimeoutMs: 2000)
    {
    }

    internal NativeEtwFpsProvider(
        bool etwFpsAuthorized,
        IEtwSessionController? etwController,
        IInteractiveSessionFilter? sessionFilter,
        Func<long>? monotonicClockMs,
        Func<uint, (ulong CreationTime, string? ExeBaseName)>? processInfoResolver,
        Func<uint?>? foregroundPidResolver,
        int? hostProcessId,
        long? qpcFrequencyOverride,
        INativeFpsTraceApi? traceApi,
        int stopJoinTimeoutMs = 2000,
        Func<ulong, string, bool>? stopSessionByHandle = null,
        Func<ulong, string, (bool Ok, uint EventsLost)>? queryEventsLost = null)
    {
        int pid = hostProcessId ?? Environment.ProcessId;
        EtwSessionName = $"{SessionNamePrefix}{pid}";
        _etwFpsAuthorized = etwFpsAuthorized;
        _etwController = etwController ?? new WindowsEtwSessionController();
        _sessionFilter = sessionFilter ?? new WindowsInteractiveSessionFilter();
        _monotonicClockMs = monotonicClockMs ?? (() => Environment.TickCount64);
        _processInfoResolver = processInfoResolver ?? ResolveProcessCreationAndName;
        _qpcFrequency = qpcFrequencyOverride ?? Stopwatch.Frequency;
        _traceApi = traceApi ?? Win32NativeFpsTraceApi.Instance;
        _stopSessionByHandle = stopSessionByHandle;
        _queryEventsLost = queryEventsLost;
        _stopJoinTimeoutMs = Math.Clamp(stopJoinTimeoutMs, 10, 10_000);
        _aggregator = new EtwFpsFrameAggregator(
            windowMs: EtwFpsFrameAggregator.DefaultWindowMs,
            perPidCapacity: EtwFpsFrameAggregator.DefaultPerPidCapacity,
            processStartKeyResolver: p => _processInfoResolver(p).CreationTime,
            foregroundPidResolver: foregroundPidResolver);
    }

    public bool TryEnsureCaptureStarted()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        Thread? threadToJoin;
        lock (_sync)
        {
            if (!_etwFpsAuthorized || _instantlyDisabled || _systemSuspended || Volatile.Read(ref _disposed) != 0)
            {
                return false;
            }

            if (_captureActive && _activeSession?.ProcessingThread is { IsAlive: true })
            {
                return true;
            }

            if (_starting)
            {
                return false;
            }

            threadToJoin = DetachActiveSessionLocked() ?? _drainingThread;
        }

        JoinThreadOutsideLock(threadToJoin);

        lock (_sync)
        {
            if (!_etwFpsAuthorized || _instantlyDisabled || _systemSuspended || Volatile.Read(ref _disposed) != 0)
            {
                return false;
            }

            if (_captureActive && _activeSession?.ProcessingThread is { IsAlive: true })
            {
                return true;
            }

            if (_drainingThread is not null)
            {
                if (_drainingThread.IsAlive)
                {
                    _lastStartError = "NATIVE_ETW_SESSION_DRAINING";
                    return false;
                }

                _drainingThread = null;
            }

            if (_starting)
            {
                return false;
            }

            _starting = true;
            try
            {
                _etwController.CleanupOrphanSessions(SessionNamePrefix, ExtractPidFromSessionName());

                int propsSize = sizeof(Win32PipeInterop.EventTraceProperties);
                int nameBytes = (EtwSessionName.Length + 2) * 2;
                int totalSize = propsSize + nameBytes;
                nint propsBuf = Marshal.AllocHGlobal(totalSize);

                try
                {
                    new Span<byte>((void*)propsBuf, totalSize).Clear();
                    Win32PipeInterop.EventTraceProperties props = new()
                    {
                        Wnode = new Win32PipeInterop.WnodeHeader
                        {
                            BufferSize = (uint)totalSize,
                            ClientContext = 1, // QPC timestamps
                            Flags = Win32PipeInterop.WnodeFlagTracedGuid
                        },
                        BufferSize = 64,
                        MinimumBuffers = 4,
                        MaximumBuffers = 16,
                        LogFileMode = EventTraceRealTimeMode,
                        FlushTimer = 1,
                        LoggerNameOffset = (uint)propsSize
                    };
                    Marshal.StructureToPtr(props, propsBuf, fDeleteOld: false);

                    uint startStatus = _traceApi.StartTrace(out ulong sessionHandle, EtwSessionName, propsBuf);
                    if (startStatus == ErrorAlreadyExists)
                    {
                        _etwController.TryStopSession(EtwSessionName);
                        new Span<byte>((void*)propsBuf, totalSize).Clear();
                        Marshal.StructureToPtr(props, propsBuf, fDeleteOld: false);
                        startStatus = _traceApi.StartTrace(out sessionHandle, EtwSessionName, propsBuf);
                    }

                    if (startStatus != Win32PipeInterop.ErrorSuccess)
                    {
                        _lastStartError = startStatus == Win32PipeInterop.ErrorAccessDenied
                            ? "NATIVE_ETW_PRIVILEGE_REQUIRED"
                            : $"NATIVE_ETW_START_FAILED_{startStatus}";
                        return false;
                    }

                    uint dxgiErr = _traceApi.EnableProvider(
                        sessionHandle,
                        in MicrosoftWindowsDxgiProviderGuid,
                        EventControlCodeEnableProvider,
                        TraceLevelInformation,
                        ulong.MaxValue);

                    uint d3d9Err = _traceApi.EnableProvider(
                        sessionHandle,
                        in MicrosoftWindowsD3D9ProviderGuid,
                        EventControlCodeEnableProvider,
                        TraceLevelInformation,
                        ulong.MaxValue);

                    if (dxgiErr != Win32PipeInterop.ErrorSuccess && d3d9Err != Win32PipeInterop.ErrorSuccess)
                    {
                        _etwController.TryStopSession(EtwSessionName);
                        _lastStartError = $"NATIVE_ETW_ENABLE_FAILED_{dxgiErr}";
                        return false;
                    }

                    FpsTraceSessionContext sessionCtx = new(this, EtwSessionName)
                    {
                        SessionHandle = sessionHandle
                    };
                    nint loggerNamePtr = Marshal.StringToHGlobalUni(EtwSessionName);
                    GCHandle ctxHandle = GCHandle.Alloc(sessionCtx, GCHandleType.Normal);
                    bool handedToThread = false;

                    try
                    {
                        EtwEventTraceLogfileW logfile = default;
                        logfile.LoggerName = loggerNamePtr;
                        logfile.ProcessTraceMode = ProcessTraceModeRealTime | ProcessTraceModeEventRecord | ProcessTraceModeRawTimestamp;
                        logfile.BufferCallback = (nint)(delegate* unmanaged[Stdcall]<EtwEventTraceLogfileW*, uint>)&OnNativeBufferCallback;
                        logfile.EventRecordCallback = (nint)(delegate* unmanaged[Stdcall]<EtwEventRecord*, void>)&OnNativeEventRecord;
                        logfile.Context = GCHandle.ToIntPtr(ctxHandle);

                        ulong consumerHandle = _traceApi.OpenTrace(ref logfile, out int openErr);
                        if (consumerHandle == InvalidProcessTraceHandle)
                        {
                            _etwController.TryStopSession(EtwSessionName);
                            _lastStartError = $"NATIVE_ETW_OPEN_FAILED_{openErr}";
                            return false;
                        }

                        sessionCtx.ConsumerHandle = consumerHandle;
                        _activeSession = sessionCtx;
                        lock (_aggregationSync)
                        {
                            EstablishEventsLostBaselineLocked(sessionCtx);
                        }
                        _lastStartError = null;
                        _captureActive = true;

                        ulong localConsumer = consumerHandle;
                        nint localLoggerPtr = loggerNamePtr;
                        Thread thread = new(() => RunProcessTraceLoop(sessionCtx, localConsumer, ctxHandle, localLoggerPtr))
                        {
                            IsBackground = true,
                            Name = "NeonCat.NativeEtwFps"
                        };
                        sessionCtx.ProcessingThread = thread;
                        thread.Start();
                        handedToThread = true;
                        Interlocked.Increment(ref _activationCount);
                        return true;
                    }
                    finally
                    {
                        if (!handedToThread)
                        {
                            if (ReferenceEquals(_activeSession, sessionCtx))
                            {
                                _activeSession = null;
                                _captureActive = false;
                            }
                            sessionCtx.ProcessingThread = null;
                            Volatile.Write(ref sessionCtx.StopRequested, 1);
                            CloseConsumerOnce(sessionCtx);
                            StopControllerSessionOnce(sessionCtx, isCurrentSession: true);
                            if (ctxHandle.IsAllocated)
                            {
                                ctxHandle.Free();
                            }
                            if (loggerNamePtr != nint.Zero)
                            {
                                Marshal.FreeHGlobal(loggerNamePtr);
                            }
                        }
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(propsBuf);
                }
            }
            finally
            {
                _starting = false;
            }
        }
    }

    public void DisableImmediately()
    {
        Thread? threadToJoin;
        lock (_sync)
        {
            _instantlyDisabled = true;
            _etwFpsAuthorized = false;
            threadToJoin = DetachActiveSessionLocked();
        }

        JoinThreadOutsideLock(threadToJoin);
    }

    public void StopCapture()
    {
        Thread? threadToJoin;
        lock (_sync)
        {
            threadToJoin = DetachActiveSessionLocked();
        }

        JoinThreadOutsideLock(threadToJoin);
    }

    public void SetSystemSuspended(bool suspended)
    {
        Thread? threadToJoin = null;
        lock (_sync)
        {
            _systemSuspended = suspended;
            if (suspended)
            {
                threadToJoin = DetachActiveSessionLocked();
            }
        }

        JoinThreadOutsideLock(threadToJoin);
    }

    public void EnterIdleSleep()
    {
        StopCapture();
    }

    public void WakeFromIdle()
    {
        // Lazily starts only on explicit authorized Subscribe.
    }

    public ProviderSampleSnapshot ReadSamples(IReadOnlyCollection<string> requestedMetricIds, long monotonicTimestampMs)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        bool needStart;
        lock (_sync)
        {
            if (!_etwFpsAuthorized || _instantlyDisabled)
            {
                string reason = _instantlyDisabled ? "ETW_FPS_DISABLED_FOR_ANTICHEAT" : "ETW_FPS_NOT_AUTHORIZED";
                return BuildUnavailableSnapshot(requestedMetricIds, monotonicTimestampMs, MetricAvailability.PermissionDenied, reason);
            }

            if (_systemSuspended)
            {
                return BuildUnavailableSnapshot(requestedMetricIds, monotonicTimestampMs, MetricAvailability.Unavailable, "SYSTEM_POWER_SUSPENDED");
            }

            needStart = !_captureActive || _activeSession?.ProcessingThread is not { IsAlive: true };
        }

        if (needStart && !TryEnsureCaptureStarted())
        {
            lock (_sync)
            {
                if (!_etwFpsAuthorized || _instantlyDisabled)
                {
                    string reason = _instantlyDisabled ? "ETW_FPS_DISABLED_FOR_ANTICHEAT" : "ETW_FPS_NOT_AUTHORIZED";
                    return BuildUnavailableSnapshot(requestedMetricIds, monotonicTimestampMs, MetricAvailability.PermissionDenied, reason);
                }

                return BuildUnavailableSnapshot(
                    requestedMetricIds,
                    monotonicTimestampMs,
                    MetricAvailability.Unavailable,
                    _lastStartError ?? "NATIVE_ETW_UNAVAILABLE");
            }
        }

        lock (_aggregationSync)
        {
            if (!_etwFpsAuthorized || _instantlyDisabled)
            {
                string reason = _instantlyDisabled ? "ETW_FPS_DISABLED_FOR_ANTICHEAT" : "ETW_FPS_NOT_AUTHORIZED";
                return BuildUnavailableSnapshot(requestedMetricIds, monotonicTimestampMs, MetricAvailability.PermissionDenied, reason);
            }

            if (_systemSuspended)
            {
                return BuildUnavailableSnapshot(requestedMetricIds, monotonicTimestampMs, MetricAvailability.Unavailable, "SYSTEM_POWER_SUSPENDED");
            }

            CheckEventsLostLocked(_activeSession);

            AggregatedFpsMetrics? metrics = _aggregator.TryComputeMetrics(monotonicTimestampMs);
            if (metrics is null)
            {
                return BuildUnavailableSnapshot(
                    requestedMetricIds,
                    monotonicTimestampMs,
                    MetricAvailability.Unavailable,
                    "NO_ACTIVE_INTERACTIVE_GAME_PRESENT");
            }

            DeviceDescriptor anonGameDevice = new(
                DeviceId: "game:foreground",
                Kind: "game_session",
                Name: "Interactive Foreground Render Session",
                Vendor: "Windows.NativeETW",
                VendorId: 0,
                DeviceIdHex: 0,
                AdapterLuid: null,
                PciBus: null,
                PciDevice: null,
                PciFunction: null,
                IsDiscrete: false,
                DedicatedVramMiB: null,
                PowerState: "Active");

            List<MetricSample> samples = new(requestedMetricIds.Count);
            foreach (string metricId in requestedMetricIds)
            {
                samples.Add(metricId switch
                {
                    SensorMetricCatalog.GameFps => new MetricSample(
                        MetricId: SensorMetricCatalog.GameFps,
                        DeviceId: "game:foreground",
                        Source: ProviderSource,
                        Value: Math.Round(metrics.Fps, 1),
                        Unit: "fps",
                        Quality: SampleQuality.Good,
                        Availability: MetricAvailability.Available,
                        Reason: null,
                        MonotonicTimestampMs: monotonicTimestampMs),
                    SensorMetricCatalog.GameFrameTimeMs => new MetricSample(
                        MetricId: SensorMetricCatalog.GameFrameTimeMs,
                        DeviceId: "game:foreground",
                        Source: ProviderSource,
                        Value: Math.Round(metrics.AverageFrameTimeMs, 2),
                        Unit: "ms",
                        Quality: SampleQuality.Good,
                        Availability: MetricAvailability.Available,
                        Reason: null,
                        MonotonicTimestampMs: monotonicTimestampMs),
                    SensorMetricCatalog.GameFrameTimeP99Ms => new MetricSample(
                        MetricId: SensorMetricCatalog.GameFrameTimeP99Ms,
                        DeviceId: "game:foreground",
                        Source: ProviderSource,
                        Value: Math.Round(metrics.P99FrameTimeMs, 2),
                        Unit: "ms",
                        Quality: SampleQuality.Good,
                        Availability: MetricAvailability.Available,
                        Reason: null,
                        MonotonicTimestampMs: monotonicTimestampMs),
                    _ => new MetricSample(
                        MetricId: metricId,
                        DeviceId: "game:foreground",
                        Source: ProviderSource,
                        Value: null,
                        Unit: null,
                        Quality: SampleQuality.Missing,
                        Availability: MetricAvailability.Unsupported,
                        Reason: "UNSUPPORTED_METRIC",
                        MonotonicTimestampMs: monotonicTimestampMs)
                });
            }

            return new ProviderSampleSnapshot([anonGameDevice], samples);
        }
    }

    internal static bool IsTrackedPresentEvent(in Guid providerId, ushort eventId)
    {
        if (providerId == MicrosoftWindowsDxgiProviderGuid)
        {
            return eventId is DxgiPresentStartEventId or DxgiPresentMpoStartEventId;
        }

        if (providerId == MicrosoftWindowsD3D9ProviderGuid)
        {
            return eventId == D3D9PresentStartEventId;
        }

        return false;
    }

    internal void ProcessDecodedEventRecord(in EtwEventRecord record) =>
        ProcessDecodedEventRecord(sessionContext: null, in record);

    private void ProcessDecodedEventRecord(FpsTraceSessionContext? sessionContext, in EtwEventRecord record)
    {
        if (sessionContext is not null && Volatile.Read(ref sessionContext.StopRequested) != 0)
        {
            return;
        }

        if (!IsTrackedPresentEvent(in record.EventHeader.ProviderId, record.EventHeader.EventDescriptor.Id))
        {
            return;
        }

        uint pid = record.EventHeader.ProcessId;
        if (pid == 0)
        {
            return;
        }

        long nowMs = _monotonicClockMs();

        if (!CanRecordPresent(sessionContext))
        {
            return;
        }

        bool cacheHit = false;
        bool cachedAllowed = false;
        lock (_aggregationSync)
        {
            if (!CanRecordPresent(sessionContext))
            {
                return;
            }

            if (_pidFilterCache.TryGetValue(pid, out CachedPidFilterEntry cached) &&
                nowMs - cached.CheckedAtMs < FilterCacheTtlMs)
            {
                cacheHit = true;
                cachedAllowed = cached.Allowed;
                if (cachedAllowed)
                {
                    _aggregator.RecordPresentTimestampTicks(pid, record.EventHeader.TimeStamp, _qpcFrequency, nowMs);
                }
            }
        }

        if (cacheHit)
        {
            return;
        }

        (_, string? exeBaseName) = _processInfoResolver(pid);
        bool resolvedAllowed = _sessionFilter.IsInteractiveUserProcess(pid, exeBaseName);

        lock (_aggregationSync)
        {
            if (!CanRecordPresent(sessionContext))
            {
                return;
            }

            if (_pidFilterCache.Count >= MaxFilterCacheEntries)
            {
                _pidFilterCache.Clear();
            }

            _pidFilterCache[pid] = new CachedPidFilterEntry(resolvedAllowed, nowMs);

            if (resolvedAllowed)
            {
                _aggregator.RecordPresentTimestampTicks(pid, record.EventHeader.TimeStamp, _qpcFrequency, nowMs);
            }
        }
    }

    private bool CanRecordPresent(FpsTraceSessionContext? sessionContext) =>
        _etwFpsAuthorized &&
        !_instantlyDisabled &&
        !_systemSuspended &&
        _captureActive &&
        (sessionContext is null || ReferenceEquals(_activeSession, sessionContext));

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static void OnNativeEventRecord(EtwEventRecord* eventRecord)
    {
        if (eventRecord is null || eventRecord->UserContext == nint.Zero)
        {
            return;
        }

        try
        {
            GCHandle handle = GCHandle.FromIntPtr(eventRecord->UserContext);
            if (handle.IsAllocated && handle.Target is FpsTraceSessionContext ctx &&
                Volatile.Read(ref ctx.StopRequested) == 0)
            {
                ctx.Owner.ProcessDecodedEventRecord(ctx, in *eventRecord);
            }
        }
        catch
        {
            // Never allow managed exceptions to cross native ETW callback boundaries.
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static uint OnNativeBufferCallback(EtwEventTraceLogfileW* logfile)
    {
        if (logfile is null || logfile->Context == nint.Zero)
        {
            return 0u;
        }

        try
        {
            GCHandle handle = GCHandle.FromIntPtr(logfile->Context);
            if (handle.IsAllocated && handle.Target is FpsTraceSessionContext ctx)
            {
                return Volatile.Read(ref ctx.StopRequested) != 0 ? 0u : 1u;
            }
        }
        catch
        {
        }

        return 0u;
    }

    private void RunProcessTraceLoop(
        FpsTraceSessionContext sessionCtx,
        ulong consumerHandle,
        GCHandle ctxHandle,
        nint loggerNamePtr)
    {
        try
        {
            _ = _traceApi.ProcessTrace(consumerHandle);
        }
        catch
        {
        }
        finally
        {
            bool wasCurrent;
            lock (_sync)
            {
                wasCurrent = ReferenceEquals(_activeSession, sessionCtx);
                if (wasCurrent)
                {
                    _activeSession = null;
                    _captureActive = false;
                }

                if (ReferenceEquals(_drainingThread, Thread.CurrentThread))
                {
                    _drainingThread = null;
                }
            }

            StopControllerSessionOnce(sessionCtx, isCurrentSession: wasCurrent);
            CloseConsumerOnce(sessionCtx);

            if (ctxHandle.IsAllocated)
            {
                ctxHandle.Free();
            }

            if (loggerNamePtr != nint.Zero)
            {
                Marshal.FreeHGlobal(loggerNamePtr);
            }
        }
    }

    private Thread? DetachActiveSessionLocked()
    {
        FpsTraceSessionContext? session = _activeSession;
        _activeSession = null;
        _captureActive = false;
        lock (_aggregationSync)
        {
            _aggregator.Clear();
            _pidFilterCache.Clear();
        }

        if (session is null)
        {
            if (_drainingThread is { IsAlive: false })
            {
                _drainingThread = null;
            }

            return null;
        }

        Volatile.Write(ref session.StopRequested, 1);
        StopControllerSessionOnce(session, isCurrentSession: true);
        CloseConsumerOnce(session);

        Thread? thread = session.ProcessingThread;
        session.ProcessingThread = null;
        if (thread is not null && thread != Thread.CurrentThread && thread.IsAlive)
        {
            _drainingThread = thread;
            return thread;
        }

        if (_drainingThread is { IsAlive: false })
        {
            _drainingThread = null;
        }

        return null;
    }

    private void CloseConsumerOnce(FpsTraceSessionContext session)
    {
        ulong consumer = Interlocked.Exchange(ref session.ConsumerHandle, InvalidProcessTraceHandle);
        if (consumer != InvalidProcessTraceHandle)
        {
            _ = _traceApi.CloseTrace(consumer);
        }
    }

    private void StopControllerSessionOnce(FpsTraceSessionContext session, bool isCurrentSession)
    {
        if (Interlocked.Exchange(ref session.ControllerStopped, 1) != 0)
        {
            return;
        }

        if (_stopSessionByHandle is not null)
        {
            _ = _stopSessionByHandle(session.SessionHandle, session.SessionName);
        }
        else if (ReferenceEquals(_traceApi, Win32NativeFpsTraceApi.Instance) && session.SessionHandle != 0)
        {
            _ = EtwSessionHelpers.StopNativeSessionByHandle(session.SessionHandle);
        }
        else if (isCurrentSession)
        {
            _ = _etwController.TryStopSession(session.SessionName);
        }
    }

    private (bool Ok, uint EventsLost) QuerySessionEventsLost(FpsTraceSessionContext session)
    {
        if (Volatile.Read(ref session.StopRequested) != 0 ||
            Volatile.Read(ref session.ControllerStopped) != 0 ||
            !ReferenceEquals(_activeSession, session))
        {
            return (false, 0u);
        }

        if (_queryEventsLost is not null)
        {
            return _queryEventsLost(session.SessionHandle, session.SessionName);
        }

        if (!ReferenceEquals(_traceApi, Win32NativeFpsTraceApi.Instance) || session.SessionHandle == 0)
        {
            return (false, 0u);
        }

        int propsSize = sizeof(Win32PipeInterop.EventTraceProperties);
        int nameBytes = (session.SessionName.Length + 2) * 2;
        int totalSize = propsSize + nameBytes;
        nint buf = Marshal.AllocHGlobal(totalSize);
        try
        {
            new Span<byte>((void*)buf, totalSize).Clear();
            Win32PipeInterop.EventTraceProperties props = new()
            {
                Wnode = new Win32PipeInterop.WnodeHeader
                {
                    BufferSize = (uint)totalSize,
                    Flags = Win32PipeInterop.WnodeFlagTracedGuid
                },
                LoggerNameOffset = (uint)propsSize
            };
            Marshal.StructureToPtr(props, buf, fDeleteOld: false);
            uint err = Win32PipeInterop.ControlTrace(session.SessionHandle, null, buf, Win32PipeInterop.EventTraceControlQuery);
            if (err != Win32PipeInterop.ErrorSuccess)
            {
                return (false, 0u);
            }

            Win32PipeInterop.EventTraceProperties resultProps = Marshal.PtrToStructure<Win32PipeInterop.EventTraceProperties>(buf);
            return (true, resultProps.EventsLost);
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private void EstablishEventsLostBaselineLocked(FpsTraceSessionContext session)
    {
        if (!ReferenceEquals(_activeSession, session))
        {
            return;
        }

        (bool ok, uint currentLost) = QuerySessionEventsLost(session);
        session.HasQueriedEventsLostBaseline = ok;
        session.LastQueriedEventsLost = ok ? currentLost : 0u;
    }

    private void CheckEventsLostLocked(FpsTraceSessionContext? session)
    {
        if (session is null || !ReferenceEquals(_activeSession, session))
        {
            return;
        }

        (bool ok, uint currentLost) = QuerySessionEventsLost(session);
        if (!ok || !ReferenceEquals(_activeSession, session))
        {
            return;
        }

        long delta;
        if (!session.HasQueriedEventsLostBaseline)
        {
            session.HasQueriedEventsLostBaseline = true;
            session.LastQueriedEventsLost = currentLost;
            delta = currentLost;
        }
        else
        {
            delta = currentLost >= session.LastQueriedEventsLost
                ? currentLost - session.LastQueriedEventsLost
                : 0L;
            session.LastQueriedEventsLost = currentLost;
        }

        if (delta > 0)
        {
            Interlocked.Add(ref _totalEventsLost, delta);
            Interlocked.Increment(ref _eventsLostWindowInvalidations);
            _aggregator.InvalidateWindowsOnEventsLost();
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

    private static (ulong CreationTime, string? ExeBaseName) ResolveProcessCreationAndName(uint pid) =>
        EtwSessionHelpers.ResolveProcessCreationAndName(pid, resolveExeBaseName: true);

    private int ExtractPidFromSessionName() =>
        EtwSessionHelpers.ExtractPidFromSessionName(EtwSessionName, SessionNamePrefix);

    private static ProviderSampleSnapshot BuildUnavailableSnapshot(
        IReadOnlyCollection<string> requestedMetricIds,
        long monotonicTimestampMs,
        MetricAvailability availability,
        string reason)
    {
        List<MetricSample> samples = new(requestedMetricIds.Count);
        foreach (string metricId in requestedMetricIds)
        {
            samples.Add(new MetricSample(
                MetricId: metricId,
                DeviceId: "game:foreground",
                Source: ProviderSource,
                Value: null,
                Unit: metricId == SensorMetricCatalog.GameFps ? "fps" : "ms",
                Quality: SampleQuality.Missing,
                Availability: availability,
                Reason: reason,
                MonotonicTimestampMs: monotonicTimestampMs));
        }

        return new ProviderSampleSnapshot([], samples);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        StopCapture();
    }

    private readonly record struct CachedPidFilterEntry(bool Allowed, long CheckedAtMs);

    private sealed class FpsTraceSessionContext(NativeEtwFpsProvider owner, string sessionName)
    {
        public NativeEtwFpsProvider Owner { get; } = owner;
        public string SessionName { get; } = sessionName;
        public int StopRequested;
        public int ControllerStopped;
        public ulong SessionHandle;
        public ulong ConsumerHandle = InvalidProcessTraceHandle;
        public Thread? ProcessingThread;
        public bool HasQueriedEventsLostBaseline;
        public uint LastQueriedEventsLost;
    }

    private sealed unsafe class Win32NativeFpsTraceApi : INativeFpsTraceApi
    {
        public static readonly Win32NativeFpsTraceApi Instance = new();

        public uint StartTrace(out ulong traceHandle, string instanceName, nint properties) =>
            EtwSessionHelpers.StartTraceW(out traceHandle, instanceName, properties);

        public uint EnableProvider(ulong traceHandle, in Guid providerId, uint controlCode, byte level, ulong matchAnyKeyword) =>
            EtwSessionHelpers.EnableTraceEx2(traceHandle, in providerId, controlCode, level, matchAnyKeyword, 0, 0, nint.Zero);

        public ulong OpenTrace(ref EtwEventTraceLogfileW logfile, out int lastWin32Error)
        {
            fixed (EtwEventTraceLogfileW* pLogfile = &logfile)
            {
                ulong handle = EtwSessionHelpers.OpenTraceRaw((nint)pLogfile);
                lastWin32Error = handle == InvalidProcessTraceHandle ? Marshal.GetLastPInvokeError() : 0;
                return handle;
            }
        }

        public uint ProcessTrace(ulong consumerHandle)
        {
            ulong handle = consumerHandle;
            return EtwSessionHelpers.ProcessTrace(&handle, 1, nint.Zero, nint.Zero);
        }

        public uint CloseTrace(ulong consumerHandle) =>
            EtwSessionHelpers.CloseTrace(consumerHandle);
    }

    // Windows SDK x64 ETW structures (evntcons.h / evntrace.h / evntprov.h / timezoneapi.h)

    [StructLayout(LayoutKind.Sequential)]
    internal struct EtwEventDescriptor
    {
        public ushort Id;
        public byte Version;
        public byte Channel;
        public byte Level;
        public byte Opcode;
        public ushort Task;
        public ulong Keyword;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EtwEventHeader
    {
        public ushort Size;
        public ushort HeaderType;
        public ushort Flags;
        public ushort EventProperty;
        public uint ThreadId;
        public uint ProcessId;
        public long TimeStamp;
        public Guid ProviderId;
        public EtwEventDescriptor EventDescriptor;
        public ulong ProcessorTime;
        public Guid ActivityId;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EtwBufferContext
    {
        public ushort ProcessorIndex;
        public ushort LoggerId;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EtwEventRecord
    {
        public EtwEventHeader EventHeader;
        public EtwBufferContext BufferContext;
        public ushort ExtendedDataCount;
        public ushort UserDataLength;
        public nint ExtendedData;
        public nint UserData;
        public nint UserContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EtwSystemTime
    {
        public ushort Year;
        public ushort Month;
        public ushort DayOfWeek;
        public ushort Day;
        public ushort Hour;
        public ushort Minute;
        public ushort Second;
        public ushort Milliseconds;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct EtwTimeZoneInformation
    {
        public int Bias;
        public fixed char StandardName[32];
        public EtwSystemTime StandardDate;
        public int StandardBias;
        public fixed char DaylightName[32];
        public EtwSystemTime DaylightDate;
        public int DaylightBias;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EtwTraceLogfileHeader
    {
        public uint BufferSize;
        public uint Version;
        public uint ProviderVersion;
        public uint NumberOfProcessors;
        public long EndTime;
        public uint TimerResolution;
        public uint MaximumFileSize;
        public uint LogFileMode;
        public uint BuffersWritten;
        public Guid LogInstanceGuid;
        public nint LoggerName;
        public nint LogFileName;
        public EtwTimeZoneInformation TimeZone;
        public long BootTime;
        public long PerfFreq;
        public long StartTime;
        public uint ReservedFlags;
        public uint BuffersLost;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EtwEventTraceHeader
    {
        public ushort Size;
        public ushort FieldTypeFlags;
        public uint Version;
        public uint ThreadId;
        public uint ProcessId;
        public long TimeStamp;
        public Guid Guid;
        public ulong ProcessorTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EtwEventTrace
    {
        public EtwEventTraceHeader Header;
        public uint InstanceId;
        public uint ParentInstanceId;
        public Guid ParentGuid;
        public nint MofData;
        public uint MofLength;
        public EtwBufferContext BufferContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EtwEventTraceLogfileW
    {
        public nint LogFileName;
        public nint LoggerName;
        public long CurrentTime;
        public uint BuffersRead;
        public uint ProcessTraceMode;
        public EtwEventTrace CurrentEvent;
        public EtwTraceLogfileHeader LogfileHeader;
        public nint BufferCallback;
        public uint BufferSize;
        public uint Filled;
        public uint EventsLost;
        public nint EventRecordCallback;
        public uint IsKernelTrace;
        public nint Context;
    }
}
