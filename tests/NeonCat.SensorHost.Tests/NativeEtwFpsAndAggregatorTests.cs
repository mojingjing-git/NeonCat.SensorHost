using System.Runtime.InteropServices;
using NeonCat.Contracts;
using NeonCat.SensorHost.Providers;
using NeonCat.SensorHost.Security;
using Xunit;
using SensorHostProgram = NeonCat.SensorHost.Program;

namespace NeonCat.SensorHost.Tests;

public sealed class NativeEtwFpsAndAggregatorTests
{
    [Fact]
    public unsafe void NativeEtwStructs_MatchWindowsSdkX64SizesAndOffsets()
    {
        Assert.True(IntPtr.Size == 8, "ETW layout test requires x64 process.");

        Assert.Equal(112, sizeof(NativeEtwFpsProvider.EtwEventRecord));
        Assert.Equal(80, sizeof(NativeEtwFpsProvider.EtwEventHeader));
        Assert.Equal(16, sizeof(NativeEtwFpsProvider.EtwEventDescriptor));
        Assert.Equal(4, sizeof(NativeEtwFpsProvider.EtwBufferContext));
        Assert.Equal(448, sizeof(NativeEtwFpsProvider.EtwEventTraceLogfileW));
        Assert.Equal(280, sizeof(NativeEtwFpsProvider.EtwTraceLogfileHeader));
        Assert.Equal(88, sizeof(NativeEtwFpsProvider.EtwEventTrace));
        Assert.Equal(48, sizeof(NativeEtwFpsProvider.EtwEventTraceHeader));
        Assert.Equal(172, sizeof(NativeEtwFpsProvider.EtwTimeZoneInformation));
        Assert.Equal(120, sizeof(Win32PipeInterop.EventTraceProperties));

        // EVENT_RECORD offsets (Windows SDK 10.0.22621.0 evntcons.h)
        Assert.Equal(0, Marshal.OffsetOf<NativeEtwFpsProvider.EtwEventRecord>(nameof(NativeEtwFpsProvider.EtwEventRecord.EventHeader)).ToInt32());
        Assert.Equal(12, Marshal.OffsetOf<NativeEtwFpsProvider.EtwEventHeader>(nameof(NativeEtwFpsProvider.EtwEventHeader.ProcessId)).ToInt32());
        Assert.Equal(16, Marshal.OffsetOf<NativeEtwFpsProvider.EtwEventHeader>(nameof(NativeEtwFpsProvider.EtwEventHeader.TimeStamp)).ToInt32());
        Assert.Equal(24, Marshal.OffsetOf<NativeEtwFpsProvider.EtwEventHeader>(nameof(NativeEtwFpsProvider.EtwEventHeader.ProviderId)).ToInt32());
        Assert.Equal(40, Marshal.OffsetOf<NativeEtwFpsProvider.EtwEventHeader>(nameof(NativeEtwFpsProvider.EtwEventHeader.EventDescriptor)).ToInt32());
        Assert.Equal(86, Marshal.OffsetOf<NativeEtwFpsProvider.EtwEventRecord>(nameof(NativeEtwFpsProvider.EtwEventRecord.UserDataLength)).ToInt32());
        Assert.Equal(96, Marshal.OffsetOf<NativeEtwFpsProvider.EtwEventRecord>(nameof(NativeEtwFpsProvider.EtwEventRecord.UserData)).ToInt32());
        Assert.Equal(104, Marshal.OffsetOf<NativeEtwFpsProvider.EtwEventRecord>(nameof(NativeEtwFpsProvider.EtwEventRecord.UserContext)).ToInt32());

        // EVENT_TRACE_LOGFILEW offsets (Windows SDK 10.0.22621.0 evntrace.h)
        Assert.Equal(8, Marshal.OffsetOf<NativeEtwFpsProvider.EtwEventTraceLogfileW>(nameof(NativeEtwFpsProvider.EtwEventTraceLogfileW.LoggerName)).ToInt32());
        Assert.Equal(28, Marshal.OffsetOf<NativeEtwFpsProvider.EtwEventTraceLogfileW>(nameof(NativeEtwFpsProvider.EtwEventTraceLogfileW.ProcessTraceMode)).ToInt32());
        Assert.Equal(32, Marshal.OffsetOf<NativeEtwFpsProvider.EtwEventTraceLogfileW>(nameof(NativeEtwFpsProvider.EtwEventTraceLogfileW.CurrentEvent)).ToInt32());
        Assert.Equal(120, Marshal.OffsetOf<NativeEtwFpsProvider.EtwEventTraceLogfileW>(nameof(NativeEtwFpsProvider.EtwEventTraceLogfileW.LogfileHeader)).ToInt32());
        Assert.Equal(400, Marshal.OffsetOf<NativeEtwFpsProvider.EtwEventTraceLogfileW>(nameof(NativeEtwFpsProvider.EtwEventTraceLogfileW.BufferCallback)).ToInt32());
        Assert.Equal(424, Marshal.OffsetOf<NativeEtwFpsProvider.EtwEventTraceLogfileW>(nameof(NativeEtwFpsProvider.EtwEventTraceLogfileW.EventRecordCallback)).ToInt32());
        Assert.Equal(440, Marshal.OffsetOf<NativeEtwFpsProvider.EtwEventTraceLogfileW>(nameof(NativeEtwFpsProvider.EtwEventTraceLogfileW.Context)).ToInt32());
    }

    [Fact]
    public void EtwFpsFrameAggregator_IsolatesPidBuckets_AndResetsOnPidReuse()
    {
        ulong pid100CreationTime = 1_000_000UL;
        EtwFpsFrameAggregator agg = new(
            windowMs: 2000,
            processStartKeyResolver: pid => pid == 100u ? pid100CreationTime : 2_000_000UL);

        // PID 100 runs at 8.0ms (125 FPS); PID 200 runs slower at 100.0ms (10 FPS)
        for (int i = 0; i < 10; i++)
        {
            agg.RecordFrameTime(100u, 8.0, 1000 + i * 10);
        }
        agg.RecordFrameTime(200u, 100.0, 1050);
        agg.RecordFrameTime(200u, 100.0, 1080);

        AggregatedFpsMetrics? m1 = agg.TryComputeMetrics(1100);
        Assert.NotNull(m1);
        Assert.Equal(100u, m1!.SelectedProcessId);
        Assert.Equal(8.0, m1.AverageFrameTimeMs, precision: 3);
        Assert.Equal(125.0, m1.Fps, precision: 1);

        // Simulate OS reusing PID 100 with a new process creation timestamp after >=1000ms metadata recheck interval
        pid100CreationTime = 9_999_999UL;
        agg.RecordFrameTime(100u, 16.0, 2200);
        agg.RecordFrameTime(100u, 16.0, 2220);

        AggregatedFpsMetrics? m2 = agg.TryComputeMetrics(2230);
        Assert.NotNull(m2);
        Assert.Equal(100u, m2!.SelectedProcessId);
        Assert.Equal(2, m2.SampleCount);
        Assert.Equal(16.0, m2.AverageFrameTimeMs, precision: 3);
        Assert.Equal(62.5, m2.Fps, precision: 1);
    }

    [Fact]
    public void EtwFpsFrameAggregator_EnforcesStickyFocusHysteresis_1_1x_1_2x_And_2_0x()
    {
        uint? fgPid = null;
        EtwFpsFrameAggregator agg = new(windowMs: 2000, foregroundPidResolver: () => fgPid);

        // 1. Warmup phase (<3s, <20 samples): PID 10 locked with 10 frames.
        for (int i = 0; i < 10; i++)
        {
            agg.RecordFrameTime(10u, 10.0, 1000 + i * 20);
        }
        Assert.Equal(10u, agg.TryComputeMetrics(1200)!.SelectedProcessId);

        // Challenger PID 20 with 11 frames (1.1x) does NOT beat warmup 1.2x threshold
        for (int i = 0; i < 11; i++)
        {
            agg.RecordFrameTime(20u, 10.0, 1210 + i * 10);
        }
        Assert.Equal(10u, agg.TryComputeMetrics(1350)!.SelectedProcessId);

        // Challenger PID 20 reaches 12 frames (1.2x) -> takes over during warmup
        agg.RecordFrameTime(20u, 10.0, 1360);
        Assert.Equal(20u, agg.TryComputeMetrics(1370)!.SelectedProcessId);

        // 2. Steady lock phase (>=3s held and >=20 samples in 2s window): advance to t=5000 while keeping PID 20 active
        for (int i = 0; i < 20; i++)
        {
            agg.RecordFrameTime(20u, 10.0, 4000 + i * 40);
        }
        Assert.Equal(20u, agg.TryComputeMetrics(4800)!.SelectedProcessId);

        // Challenger PID 30 has 35 frames (1.75x < 2.0x) -> steady-locked PID 20 retains focus
        for (int i = 0; i < 35; i++)
        {
            agg.RecordFrameTime(30u, 8.0, 4000 + i * 20);
        }
        Assert.Equal(20u, agg.TryComputeMetrics(4810)!.SelectedProcessId);

        // Challenger PID 30 reaches 40 frames (2.0x) -> steals steady focus
        for (int i = 0; i < 5; i++)
        {
            agg.RecordFrameTime(30u, 8.0, 4815 + i * 5);
        }
        Assert.Equal(30u, agg.TryComputeMetrics(4850)!.SelectedProcessId);

        // 3. Foreground window hint (1.1x): OS reports PID 40 is foreground; 44 frames vs 40 (1.1x) switches cleanly
        fgPid = 40u;
        for (int i = 0; i < 44; i++)
        {
            agg.RecordFrameTime(40u, 12.0, 4860 + i * 1);
        }
        Assert.Equal(40u, agg.TryComputeMetrics(4920)!.SelectedProcessId);
    }

    [Fact]
    public void EtwFpsFrameAggregator_AppliesDirectMeanUnder6_TrimmedMeanAt6Plus_P99_And2sWindow()
    {
        EtwFpsFrameAggregator agg = new(windowMs: 2000);

        // 5 samples (<6) -> direct mean: (4 + 8 + 8 + 8 + 52) / 5 = 16.0ms, P99 = 52.0ms
        double[] fiveSamples = [4.0, 8.0, 8.0, 8.0, 52.0];
        for (int i = 0; i < fiveSamples.Length; i++)
        {
            agg.RecordFrameTime(500u, fiveSamples[i], 1000 + i * 10);
        }

        AggregatedFpsMetrics? m5 = agg.TryComputeMetrics(1100);
        Assert.NotNull(m5);
        Assert.False(m5!.UsedTrimmedMean);
        Assert.Equal(16.0, m5.AverageFrameTimeMs, precision: 3);
        Assert.Equal(52.0, m5.P99FrameTimeMs, precision: 3);

        // 6 samples (>=6) -> drop min (1.0) and max (100.0), average [10, 10, 10, 10] = 10.0ms, P99 = 100.0ms
        agg.Clear();
        double[] sixSamples = [1.0, 10.0, 10.0, 10.0, 10.0, 100.0];
        for (int i = 0; i < sixSamples.Length; i++)
        {
            agg.RecordFrameTime(500u, sixSamples[i], 5000 + i * 10);
        }

        AggregatedFpsMetrics? m6 = agg.TryComputeMetrics(5100);
        Assert.NotNull(m6);
        Assert.True(m6!.UsedTrimmedMean);
        Assert.Equal(10.0, m6.AverageFrameTimeMs, precision: 3);
        Assert.Equal(100.0, m6.Fps, precision: 1);
        Assert.Equal(100.0, m6.P99FrameTimeMs, precision: 3);

        // Past 2-second rolling window -> pruned completely
        Assert.Null(agg.TryComputeMetrics(7200));
    }

    [Fact]
    public void NativeEtwFpsProvider_FiltersDxgiAndD3D9PresentStartEventsOnly()
    {
        Assert.True(NativeEtwFpsProvider.IsTrackedPresentEvent(NativeEtwFpsProvider.MicrosoftWindowsDxgiProviderGuid, 42));
        Assert.True(NativeEtwFpsProvider.IsTrackedPresentEvent(NativeEtwFpsProvider.MicrosoftWindowsDxgiProviderGuid, 55));
        Assert.False(NativeEtwFpsProvider.IsTrackedPresentEvent(NativeEtwFpsProvider.MicrosoftWindowsDxgiProviderGuid, 43));

        Assert.True(NativeEtwFpsProvider.IsTrackedPresentEvent(NativeEtwFpsProvider.MicrosoftWindowsD3D9ProviderGuid, 1));
        Assert.False(NativeEtwFpsProvider.IsTrackedPresentEvent(NativeEtwFpsProvider.MicrosoftWindowsD3D9ProviderGuid, 2));

        Assert.False(NativeEtwFpsProvider.IsTrackedPresentEvent(Guid.NewGuid(), 42));
    }

    [Fact]
    public void PresentMonFpsProvider_RestartsCrashedHelperAfter30sBackoff_AndFallsBackToNativeEtwWhenBinaryMissing()
    {
        long clockMs = 10_000;
        FakeEtwController etw = new();
        FakePresentMonRunner runner = new(binaryAvailable: true);

        using (PresentMonFpsProvider fps = new(
            etwFpsAuthorized: true,
            presentMonExecutablePath: @"C:\fake\PresentMon.exe",
            etwController: etw,
            sessionFilter: new FakeInteractiveFilter(true),
            processRunner: runner,
            monotonicClockMs: () => clockMs,
            hostProcessId: 9001))
        {
            Assert.True(fps.TryEnsureCaptureStarted());
            Assert.Equal(1, runner.StartCalls);

            // Simulate helper crash 2 seconds after start
            clockMs += 2_000;
            runner.LastHandle!.TerminateImmediately();
            Assert.False(fps.IsCaptureActive);

            // ReadSamples within 30s backoff must NOT spam restarts
            ProviderSampleSnapshot duringBackoff = fps.ReadSamples([SensorMetricCatalog.GameFps], clockMs);
            Assert.Equal(1, runner.StartCalls);
            Assert.Equal("PRESENTMON_CRASH_RESTART_BACKOFF", duringBackoff.Samples[0].Reason);

            // Advance past 30s backoff -> ReadSamples automatically restarts helper
            clockMs += PresentMonFpsProvider.CrashRestartBackoffMs;
            ProviderSampleSnapshot afterBackoff = fps.ReadSamples([SensorMetricCatalog.GameFps], clockMs);
            Assert.Equal(2, runner.StartCalls);
            Assert.Equal(1, fps.CrashRestartCount);
            Assert.True(fps.IsCaptureActive);
            Assert.Equal("NO_ACTIVE_INTERACTIVE_GAME_PRESENT", afterBackoff.Samples[0].Reason);
        }

        // Missing PresentMon.exe -> seamless fallback to native ETW backend
        FakeNativeEtwBackend fakeNative = new();
        FakePresentMonRunner missingRunner = new(binaryAvailable: false);
        using (PresentMonFpsProvider fallbackFps = new(
            etwFpsAuthorized: true,
            presentMonExecutablePath: @"C:\missing\PresentMon.exe",
            etwController: etw,
            sessionFilter: new FakeInteractiveFilter(true),
            processRunner: missingRunner,
            monotonicClockMs: () => clockMs,
            hostProcessId: 9002,
            nativeEtwFallback: fakeNative))
        {
            Assert.True(fallbackFps.IsAvailable);
            ProviderSampleSnapshot snap = fallbackFps.ReadSamples([SensorMetricCatalog.GameFps], clockMs);
            Assert.True(fallbackFps.UsingNativeFallback);
            Assert.Equal(1, fakeNative.StartCalls);
            Assert.Equal(144.0, snap.Samples[0].Value);
            Assert.Equal(0, missingRunner.StartCalls);

            fallbackFps.DisableImmediately();
            Assert.True(fakeNative.Disabled);
            Assert.False(fallbackFps.IsCaptureActive);
        }
    }

    [Fact]
    public void Win32JobObject_AndCrashLogWriter_OperateCleanly()
    {
        using Win32JobObject? job = Win32JobObject.TryCreateKillOnClose(out int win32Err);
        Assert.NotNull(job);
        Assert.Equal(0, win32Err);
        Assert.True(job!.IsValid);
        job.Dispose();
        Assert.False(job.IsValid);

        string tempLogDir = Path.Combine(Path.GetTempPath(), $"NeonCat.Tests.CrashLog.{Guid.NewGuid():N}");
        try
        {
            string? path = SensorHostProgram.WriteCrashLog("UnitTest", "Synthetic unhandled fault", isTerminating: false, logDirectoryOverride: tempLogDir);
            Assert.NotNull(path);
            Assert.True(File.Exists(path!));
            string content = File.ReadAllText(path!);
            Assert.Contains("Synthetic unhandled fault", content, StringComparison.Ordinal);
        }
        finally
        {
            if (Directory.Exists(tempLogDir))
            {
                Directory.Delete(tempLogDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task NativeEtwFpsProvider_JoinsOutsideSyncLockWithoutReentrancyDeadlock_AndGuardsDrainingSession()
    {
        long clockMs = 10_000;
        FakeEtwController etwController = new();
        FakeInteractiveFilter sessionFilter = new(allowAll: true);
        FakeNativeFpsTraceApi traceApi = new();

        using NativeEtwFpsProvider provider = new(
            etwFpsAuthorized: true,
            etwController: etwController,
            sessionFilter: sessionFilter,
            monotonicClockMs: () => clockMs,
            processInfoResolver: _ => (123_456UL, "TestGame.exe"),
            foregroundPidResolver: () => 777u,
            hostProcessId: 9101,
            qpcFrequencyOverride: 10_000_000L,
            traceApi: traceApi,
            stopJoinTimeoutMs: 40);

        // 1. ReadSamples auto-starts capture without holding _sync across TryEnsureCaptureStarted.
        ProviderSampleSnapshot initial = provider.ReadSamples([SensorMetricCatalog.GameFps], clockMs);
        Assert.True(provider.IsCaptureActive);
        Assert.Equal(1, provider.ActivationCount);
        Assert.Equal("NO_ACTIVE_INTERACTIVE_GAME_PRESENT", initial.Samples.Single().Reason);

        // Emit consecutive 10ms (100 FPS) DXGI Present_Start frames through the real UnmanagedCallersOnly GCHandle callback.
        for (int i = 0; i < 8; i++)
        {
            clockMs += 10;
            traceApi.EmitDxgiPresent(processId: 777u, qpcTimestamp: (i + 1) * 100_000L);
        }

        ProviderSampleSnapshot activeSnap = provider.ReadSamples([SensorMetricCatalog.GameFps], clockMs);
        Assert.Equal(100.0, activeSnap.Samples.Single().Value!.Value, precision: 1);

        // 2. Concurrent ReadSamples + StopCapture + restart stress completes without deadlock.
        Task stopAndRestartTask = Task.Run(() =>
        {
            for (int round = 0; round < 6; round++)
            {
                provider.StopCapture();
                Assert.True(provider.TryEnsureCaptureStarted());
            }
        });
        Task concurrentReadTask = Task.Run(() =>
        {
            for (int round = 0; round < 12; round++)
            {
                _ = provider.ReadSamples([SensorMetricCatalog.GameFps], Interlocked.Add(ref clockMs, 16));
            }
        });

        await Task.WhenAll(stopAndRestartTask, concurrentReadTask).WaitAsync(TimeSpan.FromSeconds(4));

        // 3. Simulate a slow-draining ProcessTrace thread exceeding stopJoinTimeoutMs (40ms):
        //    StopCapture returns cleanly without deadlocking, and TryEnsureCaptureStarted refuses overlapping session until drain completes.
        using ManualResetEventSlim releaseSlowDrain = new(false);
        traceApi.HoldAfterCloseSignal = releaseSlowDrain;

        provider.StopCapture();
        Assert.False(provider.IsCaptureActive);

        Assert.False(provider.TryEnsureCaptureStarted());
        Assert.Equal("NATIVE_ETW_SESSION_DRAINING", provider.StatusCode);

        releaseSlowDrain.Set();
        Assert.True(SpinWait.SpinUntil(() => traceApi.ActiveProcessTraceThreads == 0, millisecondsTimeout: 2000));
        traceApi.HoldAfterCloseSignal = null;

        Assert.True(provider.TryEnsureCaptureStarted());
        Assert.True(provider.IsCaptureActive);
    }

    private sealed unsafe class FakeNativeFpsTraceApi : INativeFpsTraceApi
    {
        private readonly object _gate = new();
        private readonly Dictionary<ulong, ManualResetEventSlim> _activeConsumers = [];
        private ulong _nextHandle = 100;
        private nint _latestEventCallback;
        private nint _latestBufferCallback;
        private nint _latestContext;
        private int _activeThreads;

        public ManualResetEventSlim? HoldAfterCloseSignal { get; set; }
        public int ActiveProcessTraceThreads => Volatile.Read(ref _activeThreads);

        public uint StartTrace(out ulong traceHandle, string instanceName, nint properties)
        {
            lock (_gate)
            {
                traceHandle = ++_nextHandle;
                return Win32PipeInterop.ErrorSuccess;
            }
        }

        public uint EnableProvider(ulong traceHandle, in Guid providerId, uint controlCode, byte level, ulong matchAnyKeyword) =>
            Win32PipeInterop.ErrorSuccess;

        public ulong OpenTrace(ref NativeEtwFpsProvider.EtwEventTraceLogfileW logfile, out int lastWin32Error)
        {
            lastWin32Error = 0;
            lock (_gate)
            {
                ulong consumer = ++_nextHandle;
                _activeConsumers[consumer] = new ManualResetEventSlim(false);
                _latestBufferCallback = logfile.BufferCallback;
                _latestEventCallback = logfile.EventRecordCallback;
                _latestContext = logfile.Context;
                return consumer;
            }
        }

        public uint ProcessTrace(ulong consumerHandle)
        {
            ManualResetEventSlim? waitSignal;
            nint bufCb;
            nint ctx;
            lock (_gate)
            {
                _activeConsumers.TryGetValue(consumerHandle, out waitSignal);
                bufCb = _latestBufferCallback;
                ctx = _latestContext;
            }

            Interlocked.Increment(ref _activeThreads);
            try
            {
                waitSignal?.Wait(3000);
                ManualResetEventSlim? hold = HoldAfterCloseSignal;
                hold?.Wait(2000);

                if (bufCb != nint.Zero && ctx != nint.Zero)
                {
                    NativeEtwFpsProvider.EtwEventTraceLogfileW lf = default;
                    lf.Context = ctx;
                    var fn = (delegate* unmanaged[Stdcall]<NativeEtwFpsProvider.EtwEventTraceLogfileW*, uint>)bufCb;
                    _ = fn(&lf);
                }

                return Win32PipeInterop.ErrorSuccess;
            }
            finally
            {
                lock (_gate)
                {
                    if (_activeConsumers.Remove(consumerHandle, out ManualResetEventSlim? removed))
                    {
                        removed.Dispose();
                    }
                }
                Interlocked.Decrement(ref _activeThreads);
            }
        }

        public uint CloseTrace(ulong consumerHandle)
        {
            lock (_gate)
            {
                if (_activeConsumers.TryGetValue(consumerHandle, out ManualResetEventSlim? signal))
                {
                    signal.Set();
                }
            }

            return Win32PipeInterop.ErrorSuccess;
        }

        public void EmitDxgiPresent(uint processId, long qpcTimestamp)
        {
            nint cb;
            nint ctx;
            lock (_gate)
            {
                cb = _latestEventCallback;
                ctx = _latestContext;
            }

            if (cb == nint.Zero || ctx == nint.Zero)
            {
                return;
            }

            NativeEtwFpsProvider.EtwEventRecord rec = default;
            rec.EventHeader.ProcessId = processId;
            rec.EventHeader.TimeStamp = qpcTimestamp;
            rec.EventHeader.ProviderId = NativeEtwFpsProvider.MicrosoftWindowsDxgiProviderGuid;
            rec.EventHeader.EventDescriptor.Id = NativeEtwFpsProvider.DxgiPresentStartEventId;
            rec.UserContext = ctx;

            var fn = (delegate* unmanaged[Stdcall]<NativeEtwFpsProvider.EtwEventRecord*, void>)cb;
            fn(&rec);
        }
    }

    private sealed class FakeNativeEtwBackend : INativeEtwFpsBackend
    {
        public int StartCalls { get; private set; }
        public bool Disabled { get; private set; }
        public bool EtwFpsAuthorized => !Disabled;
        public bool IsCaptureActive { get; private set; }
        public int ActivationCount => StartCalls;
        public SensorCapabilityKind CapabilityKind => SensorCapabilityKind.GameFpsEtw;
        public IReadOnlyList<string> SupportedMetricIds => [SensorMetricCatalog.GameFps];
        public bool IsAvailable => !Disabled;
        public string StatusCode => Disabled ? "ETW_FPS_DISABLED_FOR_ANTICHEAT" : (IsCaptureActive ? "OK_NATIVE_ETW" : "STANDBY_NATIVE_ETW");

        public bool TryEnsureCaptureStarted()
        {
            if (Disabled) return false;
            StartCalls++;
            IsCaptureActive = true;
            return true;
        }

        public void StopCapture() => IsCaptureActive = false;
        public void DisableImmediately() { Disabled = true; IsCaptureActive = false; }
        public void EnterIdleSleep() => StopCapture();
        public void WakeFromIdle() { }
        public void Dispose() => StopCapture();

        public ProviderSampleSnapshot ReadSamples(IReadOnlyCollection<string> requestedMetricIds, long monotonicTimestampMs)
        {
            List<MetricSample> samples = requestedMetricIds.Select(id => new MetricSample(
                MetricId: id,
                DeviceId: "game:foreground",
                Source: "NeonCat.SensorHost.NativeEtw",
                Value: id == SensorMetricCatalog.GameFps ? 144.0 : 6.94,
                Unit: id == SensorMetricCatalog.GameFps ? "fps" : "ms",
                Quality: SampleQuality.Good,
                Availability: MetricAvailability.Available,
                Reason: null,
                MonotonicTimestampMs: monotonicTimestampMs)).ToList();
            return new ProviderSampleSnapshot([], samples);
        }
    }
}
