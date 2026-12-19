using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using NeonCat.Contracts;
using NeonCat.SensorHost.Security;

namespace NeonCat.SensorHost.Providers;

public sealed record PresentMonFrameEvent(
    uint ProcessId,
    double FrameTimeMs,
    long MonotonicTimestampMs);

public interface IEtwSessionController
{
    bool TryStopSession(string sessionName);
    IReadOnlyList<string> CleanupOrphanSessions(string sessionPrefix, int currentProcessId);
}

public interface IInteractiveSessionFilter
{
    bool IsInteractiveUserProcess(uint processId, string? processName);
}

public interface IPresentMonProcessHandle : IDisposable
{
    bool IsRunning { get; }
    void TerminateImmediately();
}

public interface IPresentMonProcessRunner
{
    bool IsBinaryAvailable(string executablePath);
    IPresentMonProcessHandle StartCapture(
        string executablePath,
        string sessionName,
        Action<string> onStdoutLine);
}

public sealed unsafe class WindowsEtwSessionController : IEtwSessionController
{
    private const int MaxSessionNameChars = 128;

    public bool TryStopSession(string sessionName)
    {
        if (string.IsNullOrWhiteSpace(sessionName))
        {
            return false;
        }

        int propsSize = Marshal.SizeOf<Win32PipeInterop.EventTraceProperties>();
        int nameBytes = (MaxSessionNameChars + 1) * 2;
        int totalSize = propsSize + nameBytes;
        nint buffer = Marshal.AllocHGlobal(totalSize);

        try
        {
            new Span<byte>((void*)buffer, totalSize).Clear();
            Win32PipeInterop.EventTraceProperties props = new()
            {
                Wnode = new Win32PipeInterop.WnodeHeader
                {
                    BufferSize = (uint)totalSize,
                    Flags = Win32PipeInterop.WnodeFlagTracedGuid
                },
                LoggerNameOffset = (uint)propsSize
            };
            Marshal.StructureToPtr(props, buffer, fDeleteOld: false);

            uint err = Win32PipeInterop.ControlTrace(
                0,
                sessionName,
                buffer,
                Win32PipeInterop.EventTraceControlStop);

            return err == Win32PipeInterop.ErrorSuccess;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    public IReadOnlyList<string> CleanupOrphanSessions(string sessionPrefix, int currentProcessId)
    {
        List<string> stopped = [];

        // Stop our own current session name first if left over from an earlier abnormal exit of same PID.
        string ownName = $"{sessionPrefix}{currentProcessId}";
        if (TryStopSession(ownName))
        {
            stopped.Add(ownName);
        }

        // Enumerate active ETW sessions via QueryAllTracesW and stop any NeonCatFps_<deadPid> orphans.
        const int maxSessions = 64;
        int propsSize = Marshal.SizeOf<Win32PipeInterop.EventTraceProperties>();
        int strBytes = 512 * 2;
        int entrySize = propsSize + strBytes * 2;

        nint[] buffers = new nint[maxSessions];
        try
        {
            for (int i = 0; i < maxSessions; i++)
            {
                buffers[i] = Marshal.AllocHGlobal(entrySize);
                new Span<byte>((void*)buffers[i], entrySize).Clear();
                Win32PipeInterop.EventTraceProperties props = new()
                {
                    Wnode = new Win32PipeInterop.WnodeHeader
                    {
                        BufferSize = (uint)entrySize,
                        Flags = Win32PipeInterop.WnodeFlagTracedGuid
                    },
                    LoggerNameOffset = (uint)propsSize,
                    LogFileNameOffset = (uint)(propsSize + strBytes)
                };
                Marshal.StructureToPtr(props, buffers[i], fDeleteOld: false);
            }

            fixed (nint* pArray = buffers)
            {
                uint status = Win32PipeInterop.QueryAllTraces(pArray, (uint)maxSessions, out uint count);
                if (status != Win32PipeInterop.ErrorSuccess)
                {
                    return stopped;
                }

                uint inspectCount = Math.Min(count, (uint)maxSessions);
                for (uint i = 0; i < inspectCount; i++)
                {
                    Win32PipeInterop.EventTraceProperties p =
                        Marshal.PtrToStructure<Win32PipeInterop.EventTraceProperties>(buffers[i]);
                    if (p.LoggerNameOffset == 0 || p.LoggerNameOffset >= (uint)entrySize)
                    {
                        continue;
                    }

                    string? name = Marshal.PtrToStringUni(buffers[i] + (nint)p.LoggerNameOffset);
                    if (string.IsNullOrWhiteSpace(name) ||
                        !name.StartsWith(sessionPrefix, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    string suffix = name[sessionPrefix.Length..];
                    int underscoreIdx = suffix.IndexOf('_');
                    ReadOnlySpan<char> pidPart = underscoreIdx >= 0 ? suffix.AsSpan(0, underscoreIdx) : suffix.AsSpan();
                    if (int.TryParse(pidPart, NumberStyles.Integer, CultureInfo.InvariantCulture, out int ownerPid) &&
                        ownerPid != currentProcessId &&
                        !IsProcessAlive(ownerPid))
                    {
                        if (TryStopSession(name))
                        {
                            stopped.Add(name);
                        }
                    }
                }
            }
        }
        finally
        {
            for (int i = 0; i < maxSessions; i++)
            {
                if (buffers[i] != nint.Zero)
                {
                    Marshal.FreeHGlobal(buffers[i]);
                }
            }
        }

        return stopped;
    }

    private static bool IsProcessAlive(int pid)
    {
        try
        {
            using Process p = Process.GetProcessById(pid);
            return !p.HasExited;
        }
        catch
        {
            return false;
        }
    }
}

public sealed class WindowsInteractiveSessionFilter : IInteractiveSessionFilter
{
    private static readonly HashSet<string> ExcludedShellProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "dwm.exe",
        "explorer.exe",
        "ShellExperienceHost.exe",
        "SearchHost.exe",
        "StartMenuExperienceHost.exe",
        "TextInputHost.exe",
        "LockApp.exe",
        "ApplicationFrameHost.exe",
        "NeonCat.Desktop.exe",
        "NeonCat.SensorHost.exe",
        "PresentMon.exe"
    };

    private readonly Func<uint, (bool Ok, uint SessionId)> _pidToSessionResolver;
    private readonly Func<uint> _activeInteractiveSessionResolver;

    public WindowsInteractiveSessionFilter(
        Func<uint, (bool Ok, uint SessionId)>? pidToSessionResolver = null,
        Func<uint>? activeInteractiveSessionResolver = null)
    {
        _pidToSessionResolver = pidToSessionResolver ?? DefaultResolveSession;
        _activeInteractiveSessionResolver = activeInteractiveSessionResolver ?? Win32PipeInterop.WTSGetActiveConsoleSessionId;
    }

    public bool IsInteractiveUserProcess(uint processId, string? processName)
    {
        if (processId == 0)
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(processName))
        {
            string baseName = Path.GetFileName(processName);
            if (ExcludedShellProcesses.Contains(baseName))
            {
                return false;
            }
        }

        uint activeSession = _activeInteractiveSessionResolver();
        if (activeSession == uint.MaxValue || activeSession == 0)
        {
            return false;
        }

        (bool ok, uint procSession) = _pidToSessionResolver(processId);
        if (!ok || procSession == 0)
        {
            return false;
        }

        return procSession == activeSession;
    }

    private static (bool Ok, uint SessionId) DefaultResolveSession(uint pid)
    {
        bool ok = Win32PipeInterop.ProcessIdToSessionId(pid, out uint sessionId);
        return (ok, sessionId);
    }
}

public sealed class OfficialPresentMonProcessRunner : IPresentMonProcessRunner
{
    public bool IsBinaryAvailable(string executablePath) =>
        !string.IsNullOrWhiteSpace(executablePath) && File.Exists(executablePath);

    public IPresentMonProcessHandle StartCapture(
        string executablePath,
        string sessionName,
        Action<string> onStdoutLine)
    {
        ProcessStartInfo psi = new()
        {
            FileName = executablePath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = false
        };

        // Read-only ETW capture arguments only — zero DLL injection, zero hooking.
        psi.ArgumentList.Add("--session_name");
        psi.ArgumentList.Add(sessionName);
        psi.ArgumentList.Add("--output_stdout");
        psi.ArgumentList.Add("--stop_existing_session");
        psi.ArgumentList.Add("--no_top");
        psi.ArgumentList.Add("--qpc_time");

        Process proc = new() { StartInfo = psi, EnableRaisingEvents = true };
        proc.OutputDataReceived += (_, e) =>
        {
            if (!string.IsNullOrWhiteSpace(e.Data))
            {
                onStdoutLine(e.Data);
            }
        };

        if (!proc.Start())
        {
            proc.Dispose();
            throw new InvalidOperationException("Failed to start PresentMon ETW helper process.");
        }

        Win32JobObject? jobObject = Win32JobObject.TryCreateKillOnClose(out _);
        if (jobObject is not null && !jobObject.TryAssignProcess(proc, out _))
        {
            jobObject.Dispose();
            jobObject = null;
        }

        proc.BeginOutputReadLine();
        proc.BeginErrorReadLine();
        return new ProcessBackedPresentMonHandle(proc, jobObject);
    }

    private sealed class ProcessBackedPresentMonHandle(Process process, Win32JobObject? jobObject) : IPresentMonProcessHandle
    {
        private bool _disposed;

        public bool IsRunning
        {
            get
            {
                if (_disposed)
                {
                    return false;
                }
                try
                {
                    return !process.HasExited;
                }
                catch
                {
                    return false;
                }
            }
        }

        public void TerminateImmediately()
        {
            if (_disposed)
            {
                return;
            }

            try
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                    process.WaitForExit(1000);
                }
            }
            catch
            {
            }
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            TerminateImmediately();
            jobObject?.Dispose();
            process.Dispose();
        }
    }
}

/// <summary>
/// Independent PresentMon ETW FPS telemetry provider.
/// Completely decoupled from PawnIO and LHM; gated strictly by EtwFpsAuthorized, uses a unique
/// per-host ETW session name (NeonCatFps_&lt;pid&gt;), cleans up orphan sessions on start/stop,
/// filters to interactive user processes only, leaks zero paths or command lines, and supports
/// instant one-click disable for anti-cheat compatibility.
/// </summary>
public sealed class PresentMonFpsProvider : ISensorProvider
{
    public const string SessionNamePrefix = "NeonCatFps_";
    public const long CrashRestartBackoffMs = 30_000;
    private const string ProviderSource = "NeonCat.SensorHost.PresentMonEtw";

    private static readonly string[] SupportedMetrics =
    [
        SensorMetricCatalog.GameFps,
        SensorMetricCatalog.GameFrameTimeMs,
        SensorMetricCatalog.GameFrameTimeP99Ms
    ];

    private readonly string _presentMonExecutablePath;
    private readonly IEtwSessionController _etwController;
    private readonly IInteractiveSessionFilter _sessionFilter;
    private readonly IPresentMonProcessRunner _processRunner;
    private readonly Func<long> _monotonicClockMs;
    private readonly EtwFpsFrameAggregator _aggregator;
    private readonly INativeEtwFpsBackend _nativeFallback;
    private readonly bool _ownsNativeFallback;
    private readonly object _sync = new();

    private IPresentMonProcessHandle? _activeProcess;
    private bool _etwFpsAuthorized;
    private bool _instantlyDisabled;
    private bool _captureActive;
    private bool _usingNativeFallback;
    private bool _pendingCrashRestart;
    private long _lastStartAttemptMs = long.MinValue;
    private int _activationCount;
    private int _orphanCleanupCount;
    private int _crashRestartCount;
    private bool _disposed;

    // Parsed column indices from PresentMon CSV header
    private int _colApplication = 0;
    private int _colProcessId = 1;
    private int _colMsBetweenPresents = 9;

    public string EtwSessionName { get; }
    public SensorCapabilityKind CapabilityKind => SensorCapabilityKind.GameFpsEtw;
    public IReadOnlyList<string> SupportedMetricIds => SupportedMetrics;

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
                if (_usingNativeFallback)
                {
                    return _nativeFallback.IsCaptureActive;
                }
                return _captureActive && _activeProcess is { IsRunning: true };
            }
        }
    }

    public bool UsingNativeFallback
    {
        get
        {
            lock (_sync)
            {
                return _usingNativeFallback;
            }
        }
    }

    public int ActivationCount => Volatile.Read(ref _activationCount);
    public int OrphanCleanupCount => Volatile.Read(ref _orphanCleanupCount);
    public int CrashRestartCount => Volatile.Read(ref _crashRestartCount);

    public bool IsAvailable
    {
        get
        {
            lock (_sync)
            {
                if (!_etwFpsAuthorized || _instantlyDisabled)
                {
                    return false;
                }

                return _processRunner.IsBinaryAvailable(_presentMonExecutablePath) || _nativeFallback.IsAvailable;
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
                if (!_processRunner.IsBinaryAvailable(_presentMonExecutablePath))
                {
                    return _nativeFallback.StatusCode;
                }
                return _captureActive && _activeProcess is { IsRunning: true } ? "OK" : "STANDBY";
            }
        }
    }

    public PresentMonFpsProvider(
        bool etwFpsAuthorized,
        string? presentMonExecutablePath = null,
        IEtwSessionController? etwController = null,
        IInteractiveSessionFilter? sessionFilter = null,
        IPresentMonProcessRunner? processRunner = null,
        Func<long>? monotonicClockMs = null,
        int? hostProcessId = null,
        INativeEtwFpsBackend? nativeEtwFallback = null,
        Func<uint, ulong>? processStartKeyResolver = null,
        Func<uint?>? foregroundPidResolver = null)
    {
        int pid = hostProcessId ?? Environment.ProcessId;
        EtwSessionName = $"{SessionNamePrefix}{pid}";
        _etwFpsAuthorized = etwFpsAuthorized;
        _presentMonExecutablePath = presentMonExecutablePath
            ?? Path.Combine(AppContext.BaseDirectory, "PresentMon.exe");
        _etwController = etwController ?? new WindowsEtwSessionController();
        _sessionFilter = sessionFilter ?? new WindowsInteractiveSessionFilter();
        _processRunner = processRunner ?? new OfficialPresentMonProcessRunner();
        _monotonicClockMs = monotonicClockMs ?? (() => Environment.TickCount64);
        _aggregator = new EtwFpsFrameAggregator(
            windowMs: EtwFpsFrameAggregator.DefaultWindowMs,
            perPidCapacity: EtwFpsFrameAggregator.DefaultPerPidCapacity,
            processStartKeyResolver: processStartKeyResolver ?? ResolveProcessCreationTime,
            foregroundPidResolver: foregroundPidResolver);

        if (nativeEtwFallback is not null)
        {
            _nativeFallback = nativeEtwFallback;
            _ownsNativeFallback = false;
        }
        else
        {
            _nativeFallback = new NativeEtwFpsProvider(
                etwFpsAuthorized: etwFpsAuthorized,
                etwController: _etwController,
                sessionFilter: _sessionFilter,
                monotonicClockMs: _monotonicClockMs,
                foregroundPidResolver: foregroundPidResolver,
                hostProcessId: pid);
            _ownsNativeFallback = true;
        }
    }

    /// <summary>
    /// Starts ETW capture ONLY if EtwFpsAuthorized is explicitly enabled and not instantly disabled.
    /// Uses PresentMon.exe when available (with crash auto-restart + 30s backoff) and seamlessly falls back
    /// to NativeEtwFpsProvider when PresentMon.exe is absent.
    /// </summary>
    public bool TryEnsureCaptureStarted()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        bool delegateToNativeFallback = false;
        lock (_sync)
        {
            if (!_etwFpsAuthorized || _instantlyDisabled)
            {
                return false;
            }

            if (!_processRunner.IsBinaryAvailable(_presentMonExecutablePath))
            {
                StopCaptureLocked();
                _usingNativeFallback = true;
                delegateToNativeFallback = true;
            }
            else
            {
                return TryEnsureCaptureStartedLocked(_monotonicClockMs());
            }
        }

        if (delegateToNativeFallback)
        {
            bool wasActive = _nativeFallback.IsCaptureActive;
            bool started = wasActive || _nativeFallback.TryEnsureCaptureStarted();
            lock (_sync)
            {
                _captureActive = started && _etwFpsAuthorized && !_instantlyDisabled;
                if (started && !wasActive && _captureActive)
                {
                    Interlocked.Increment(ref _activationCount);
                }

                return _captureActive;
            }
        }

        return false;
    }

    private bool TryEnsureCaptureStartedLocked(long nowMs)
    {
        if (!_etwFpsAuthorized || _instantlyDisabled)
        {
            return false;
        }

        if (!_processRunner.IsBinaryAvailable(_presentMonExecutablePath))
        {
            _usingNativeFallback = true;
            if (_nativeFallback.IsCaptureActive)
            {
                _captureActive = true;
                return true;
            }

            if (_nativeFallback.TryEnsureCaptureStarted())
            {
                _captureActive = true;
                Interlocked.Increment(ref _activationCount);
                return true;
            }

            _captureActive = false;
            return false;
        }

        _usingNativeFallback = false;

        if (_captureActive && _activeProcess is { IsRunning: true })
        {
            return true;
        }

        if (_activeProcess is not null && !_activeProcess.IsRunning)
        {
            _pendingCrashRestart = true;
            _captureActive = false;
            try
            {
                _activeProcess.Dispose();
            }
            finally
            {
                _activeProcess = null;
            }
            _etwController.TryStopSession(EtwSessionName);
        }

        if (_lastStartAttemptMs != long.MinValue &&
            nowMs - _lastStartAttemptMs < CrashRestartBackoffMs)
        {
            return false;
        }

        _lastStartAttemptMs = nowMs;

        // Clean up any orphaned sessions before starting a fresh session.
        _etwController.CleanupOrphanSessions(SessionNamePrefix, ExtractPidFromSessionName());
        Interlocked.Increment(ref _orphanCleanupCount);

        try
        {
            _activeProcess = _processRunner.StartCapture(
                _presentMonExecutablePath,
                EtwSessionName,
                OnPresentMonCsvLine);
            _captureActive = true;
            Interlocked.Increment(ref _activationCount);
            if (_pendingCrashRestart)
            {
                _pendingCrashRestart = false;
                Interlocked.Increment(ref _crashRestartCount);
            }
            return true;
        }
        catch
        {
            _activeProcess = null;
            _captureActive = false;
            return false;
        }
    }

    /// <summary>
    /// Instant one-click disable for anti-cheat compatibility:
    /// revokes runtime capture immediately, kills helper process, stops ETW trace session, and clears frame state.
    /// </summary>
    public void DisableImmediately()
    {
        lock (_sync)
        {
            _instantlyDisabled = true;
            _etwFpsAuthorized = false;
            StopCaptureLocked();
        }

        _nativeFallback.DisableImmediately();
    }

    public void StopCapture()
    {
        lock (_sync)
        {
            StopCaptureLocked();
        }
    }

    public void EnterIdleSleep()
    {
        StopCapture();
        _nativeFallback.EnterIdleSleep();
    }

    public void WakeFromIdle()
    {
        _nativeFallback.WakeFromIdle();
    }

    public ProviderSampleSnapshot ReadSamples(IReadOnlyCollection<string> requestedMetricIds, long monotonicTimestampMs)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        bool useNativeFallback = false;
        lock (_sync)
        {
            if (!_etwFpsAuthorized || _instantlyDisabled)
            {
                string reason = _instantlyDisabled ? "ETW_FPS_DISABLED_FOR_ANTICHEAT" : "ETW_FPS_NOT_AUTHORIZED";
                return BuildUnavailableSnapshot(requestedMetricIds, monotonicTimestampMs, MetricAvailability.PermissionDenied, reason);
            }

            if (!_processRunner.IsBinaryAvailable(_presentMonExecutablePath))
            {
                if (!_usingNativeFallback)
                {
                    StopCaptureLocked();
                    _usingNativeFallback = true;
                }

                useNativeFallback = true;
            }
        }

        if (useNativeFallback)
        {
            if (!_nativeFallback.IsCaptureActive)
            {
                _ = TryEnsureCaptureStarted();
            }

            return _nativeFallback.ReadSamples(requestedMetricIds, monotonicTimestampMs);
        }

        lock (_sync)
        {
            if (!_etwFpsAuthorized || _instantlyDisabled)
            {
                string reason = _instantlyDisabled ? "ETW_FPS_DISABLED_FOR_ANTICHEAT" : "ETW_FPS_NOT_AUTHORIZED";
                return BuildUnavailableSnapshot(requestedMetricIds, monotonicTimestampMs, MetricAvailability.PermissionDenied, reason);
            }

            // Detect helper process crash (!IsRunning) and trigger backoff-protected auto-restart.
            if (!_captureActive || _activeProcess is null || !_activeProcess.IsRunning)
            {
                bool restarted = TryEnsureCaptureStartedLocked(monotonicTimestampMs);
                if (!restarted)
                {
                    return BuildUnavailableSnapshot(
                        requestedMetricIds,
                        monotonicTimestampMs,
                        MetricAvailability.Unavailable,
                        "PRESENTMON_CRASH_RESTART_BACKOFF");
                }
            }

            AggregatedFpsMetrics? metrics = _aggregator.TryComputeMetrics(monotonicTimestampMs);
            if (metrics is null)
            {
                return BuildUnavailableSnapshot(requestedMetricIds, monotonicTimestampMs, MetricAvailability.Unavailable, "NO_ACTIVE_INTERACTIVE_GAME_PRESENT");
            }

            // Anonymized device descriptor: never emits executable path, command line, or window title.
            DeviceDescriptor anonGameDevice = new(
                DeviceId: "game:foreground",
                Kind: "game_session",
                Name: "Interactive Foreground Render Session",
                Vendor: "PresentMon.ETW",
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

    /// <summary>
    /// Parses a single stdout CSV line emitted by official PresentMon.
    /// Applies interactive-session filtering and discards all process path/name metadata immediately.
    /// </summary>
    internal void OnPresentMonCsvLine(string csvLine)
    {
        if (string.IsNullOrWhiteSpace(csvLine))
        {
            return;
        }

        string[] parts = csvLine.Split(',');
        if (parts.Length < 3)
        {
            return;
        }

        // Detect header row dynamically (compatible across PresentMon 1.9.x CSV schemas)
        if (string.Equals(parts[0].Trim(), "Application", StringComparison.OrdinalIgnoreCase))
        {
            lock (_sync)
            {
                for (int i = 0; i < parts.Length; i++)
                {
                    string h = parts[i].Trim();
                    if (string.Equals(h, "Application", StringComparison.OrdinalIgnoreCase))
                    {
                        _colApplication = i;
                    }
                    else if (string.Equals(h, "ProcessID", StringComparison.OrdinalIgnoreCase))
                    {
                        _colProcessId = i;
                    }
                    else if (string.Equals(h, "MsBetweenPresents", StringComparison.OrdinalIgnoreCase))
                    {
                        _colMsBetweenPresents = i;
                    }
                }
            }
            return;
        }

        lock (_sync)
        {
            if (!_etwFpsAuthorized || _instantlyDisabled || !_captureActive)
            {
                return;
            }

            if (_colApplication >= parts.Length ||
                _colProcessId >= parts.Length ||
                _colMsBetweenPresents >= parts.Length)
            {
                return;
            }

            string rawAppName = parts[_colApplication].Trim();
            if (!uint.TryParse(parts[_colProcessId].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out uint pid))
            {
                return;
            }

            if (!double.TryParse(parts[_colMsBetweenPresents].Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out double msBetweenPresents) ||
                double.IsNaN(msBetweenPresents) ||
                double.IsInfinity(msBetweenPresents) ||
                msBetweenPresents <= 0.0 ||
                msBetweenPresents > 10_000.0)
            {
                return;
            }

            // Interactive session & non-shell process gate (never retains process name or path).
            if (!_sessionFilter.IsInteractiveUserProcess(pid, rawAppName))
            {
                return;
            }

            long nowMs = _monotonicClockMs();
            _aggregator.RecordFrameTime(pid, msBetweenPresents, nowMs);
        }
    }

    private void StopCaptureLocked()
    {
        bool wasActive = _captureActive || _activeProcess is not null;
        _captureActive = false;
        _pendingCrashRestart = false;
        _aggregator.Clear();

        if (_usingNativeFallback)
        {
            _usingNativeFallback = false;
            _nativeFallback.StopCapture();
        }

        if (_activeProcess is not null)
        {
            try
            {
                _activeProcess.TerminateImmediately();
                _activeProcess.Dispose();
            }
            finally
            {
                _activeProcess = null;
            }
        }

        if (wasActive)
        {
            _etwController.TryStopSession(EtwSessionName);
            Interlocked.Increment(ref _orphanCleanupCount);
        }
    }

    private static ulong ResolveProcessCreationTime(uint pid)
    {
        nint hProc = Win32PipeInterop.OpenProcess(
            Win32PipeInterop.ProcessQueryLimitedInformation,
            bInheritHandle: false,
            dwProcessId: pid);
        if (hProc == nint.Zero)
        {
            return 0UL;
        }

        try
        {
            return Win32PipeInterop.GetProcessTimes(hProc, out Win32PipeInterop.FileTime ct, out _, out _, out _)
                ? ct.ToUInt64()
                : 0UL;
        }
        finally
        {
            Win32PipeInterop.CloseHandle(hProc);
        }
    }

    private int ExtractPidFromSessionName()
    {
        string suffix = EtwSessionName[SessionNamePrefix.Length..];
        return int.TryParse(suffix, NumberStyles.Integer, CultureInfo.InvariantCulture, out int pid)
            ? pid
            : Environment.ProcessId;
    }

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

        return new ProviderSampleSnapshot(Array.Empty<DeviceDescriptor>(), samples);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        lock (_sync)
        {
            StopCaptureLocked();
            if (_ownsNativeFallback)
            {
                _nativeFallback.Dispose();
            }
        }
    }
}
