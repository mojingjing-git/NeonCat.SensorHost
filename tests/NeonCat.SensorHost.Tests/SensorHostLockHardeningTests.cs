using LibreHardwareMonitor.Hardware;
using NeonCat.Contracts;
using NeonCat.Protocol;
using NeonCat.SensorHost.Providers;
using NeonCat.SensorHost.Security;
using Xunit;

namespace NeonCat.SensorHost.Tests;

public sealed class SensorHostLockHardeningTests
{
    [Fact]
    public async Task NativeEtwFps_DisableImmediately_DoesNotBlockOnStalledStart_AndCancelsSession()
    {
        using var startEntered = new ManualResetEventSlim(false);
        using var releaseStart = new ManualResetEventSlim(false);
        var stoppedHandles = new List<ulong>();
        var traceApi = new StallingStartFpsTraceApi(startEntered, releaseStart);

        using var provider = new NativeEtwFpsProvider(
            etwFpsAuthorized: true,
            etwController: new TestEtwController(),
            sessionFilter: new TestInteractiveFilter(),
            monotonicClockMs: static () => 10_000,
            processInfoResolver: static _ => (123UL, "Game.exe"),
            foregroundPidResolver: null,
            hostProcessId: 9201,
            qpcFrequencyOverride: 10_000_000L,
            traceApi: traceApi,
            stopJoinTimeoutMs: 200,
            stopSessionByHandle: (h, _) =>
            {
                lock (stoppedHandles)
                {
                    stoppedHandles.Add(h);
                }
                return true;
            });

        Task<bool> startTask = Task.Run(provider.TryEnsureCaptureStarted);
        Assert.True(startEntered.Wait(TimeSpan.FromSeconds(2)));

        Task disableTask = Task.Run(provider.DisableImmediately);
        try
        {
            await disableTask.WaitAsync(TimeSpan.FromSeconds(2));
        }
        finally
        {
            releaseStart.Set();
        }

        Assert.False(await startTask.WaitAsync(TimeSpan.FromSeconds(2)));
        Assert.Equal(1, traceApi.StartTraceCalls);
        Assert.Equal(0, traceApi.EnableProviderCalls);
        Assert.Equal(0, traceApi.OpenTraceCalls);
        Assert.Single(stoppedHandles);
        Assert.Equal(traceApi.LastSessionHandle, stoppedHandles[0]);
        Assert.False(provider.EtwFpsAuthorized);
        Assert.False(provider.IsCaptureActive);
        Assert.Equal(0, provider.ActivationCount);
    }

    [Fact]
    public async Task NativeEtwFps_ConcurrentStartRequests_SerializeToSingleSession()
    {
        using var startEntered = new ManualResetEventSlim(false);
        using var releaseStart = new ManualResetEventSlim(false);
        var traceApi = new StallingStartFpsTraceApi(startEntered, releaseStart);

        using var provider = new NativeEtwFpsProvider(
            etwFpsAuthorized: true,
            etwController: new TestEtwController(),
            sessionFilter: new TestInteractiveFilter(),
            monotonicClockMs: static () => 10_000,
            processInfoResolver: static _ => (123UL, "Game.exe"),
            foregroundPidResolver: null,
            hostProcessId: 9202,
            qpcFrequencyOverride: 10_000_000L,
            traceApi: traceApi,
            stopJoinTimeoutMs: 200);

        Task<bool> firstStart = Task.Run(provider.TryEnsureCaptureStarted);
        Assert.True(startEntered.Wait(TimeSpan.FromSeconds(2)));

        Task<bool> secondStart = Task.Run(provider.TryEnsureCaptureStarted);
        Task<bool> thirdStart = Task.Run(provider.TryEnsureCaptureStarted);

        try
        {
            await Task.Delay(50);
        }
        finally
        {
            releaseStart.Set();
        }

        bool[] results = await Task.WhenAll(firstStart, secondStart, thirdStart).WaitAsync(TimeSpan.FromSeconds(2));
        Assert.All(results, static result => Assert.True(result));
        Assert.Equal(1, traceApi.StartTraceCalls);
        Assert.Equal(1, traceApi.MaxConcurrentStarts);
        Assert.Equal(1, traceApi.OpenTraceCalls);
        Assert.Equal(1, provider.ActivationCount);
        Assert.True(provider.IsCaptureActive);
    }

    [Fact]
    public async Task NativeEtwFps_NewGenerationStartAfterStop_WaitsForStaleCleanupThenStartsCleanly()
    {
        using var startEntered = new ManualResetEventSlim(false);
        using var releaseStart = new ManualResetEventSlim(false);
        var stoppedHandles = new List<ulong>();
        var traceApi = new StallingStartFpsTraceApi(startEntered, releaseStart, stallOnlyFirstStart: true);

        using var provider = new NativeEtwFpsProvider(
            etwFpsAuthorized: true,
            etwController: new TestEtwController(),
            sessionFilter: new TestInteractiveFilter(),
            monotonicClockMs: static () => 10_000,
            processInfoResolver: static _ => (123UL, "Game.exe"),
            foregroundPidResolver: null,
            hostProcessId: 9203,
            qpcFrequencyOverride: 10_000_000L,
            traceApi: traceApi,
            stopJoinTimeoutMs: 200,
            stopSessionByHandle: (h, _) =>
            {
                lock (stoppedHandles)
                {
                    stoppedHandles.Add(h);
                }
                return true;
            });

        Task<bool> staleStart = Task.Run(provider.TryEnsureCaptureStarted);
        Assert.True(startEntered.Wait(TimeSpan.FromSeconds(2)));

        // StopCapture increments _lifecycleGeneration without disabling authorization.
        Task stopTask = Task.Run(provider.StopCapture);
        await stopTask.WaitAsync(TimeSpan.FromSeconds(2));

        // New-generation caller waits for stale gen cleanup, then retries admission and starts cleanly.
        Task<bool> nextGenStart = Task.Run(provider.TryEnsureCaptureStarted);
        try
        {
            await Task.Delay(50);
            Assert.False(nextGenStart.IsCompleted);
        }
        finally
        {
            releaseStart.Set();
        }

        Assert.False(await staleStart.WaitAsync(TimeSpan.FromSeconds(2)));
        Assert.True(await nextGenStart.WaitAsync(TimeSpan.FromSeconds(2)));
        Assert.Equal(2, traceApi.StartTraceCalls);
        Assert.Equal(1, traceApi.MaxConcurrentStarts);
        Assert.Equal(1, provider.ActivationCount);
        Assert.True(provider.IsCaptureActive);
        Assert.Single(stoppedHandles);
    }

    [Fact]
    public async Task Lhm_ControllerRebuild_DoesNotBlockStateOrCachedCatalogReads()
    {
        using var rebuildEntered = new ManualResetEventSlim(false);
        using var releaseRebuild = new ManualResetEventSlim(false);
        var reader = new BlockingAdvancedLhmReader(
            initiallyOpen: true,
            rebuildEntered: rebuildEntered,
            rebuildRelease: releaseRebuild);
        using var provider = new LhmSensorProvider(
            new PawnIoDetector(new FakePawnIoBackend(installed: true)),
            reader,
            hasElevatedDriverPrivilege: static () => true);

        (_, IReadOnlyList<SensorCatalogEntry> initialCatalog) = provider.GetCatalogSnapshot(1_000);
        Assert.Single(initialCatalog);

        var enabledPolicy = new SensorProbePolicyDto(ControllerProbeMode: "On");
        Task<bool> applyTask = Task.Run(() => provider.ApplyProbePolicy(enabledPolicy));
        Assert.True(rebuildEntered.Wait(TimeSpan.FromSeconds(2)));

        try
        {
            SensorProbePolicyDto currentPolicy =
                await Task.Run(() => provider.CurrentProbePolicy).WaitAsync(TimeSpan.FromSeconds(2));
            Assert.Equal("On", currentPolicy.ControllerProbeMode);

            bool noOpApplied = await Task.Run(() => provider.ApplyProbePolicy(new SensorProbePolicyDto(ControllerProbeMode: "On")))
                .WaitAsync(TimeSpan.FromSeconds(2));
            Assert.False(noOpApplied);

            (_, IReadOnlyList<SensorCatalogEntry> cachedCatalog) =
                await Task.Run(() => provider.GetCatalogSnapshot(2_000)).WaitAsync(TimeSpan.FromSeconds(2));
            Assert.Single(cachedCatalog);
        }
        finally
        {
            releaseRebuild.Set();
        }

        Assert.True(await applyTask.WaitAsync(TimeSpan.FromSeconds(2)));
        Assert.True(provider.IsControllerEnabled);
    }

    [Fact]
    public async Task Lhm_HardwarePoll_DoesNotBlockStateReadsOrNoOpPolicyChecks()
    {
        using var updateEntered = new ManualResetEventSlim(false);
        using var releaseUpdate = new ManualResetEventSlim(false);
        var reader = new BlockingAdvancedLhmReader(
            initiallyOpen: true,
            updateEntered: updateEntered,
            updateRelease: releaseUpdate);
        using var provider = new LhmSensorProvider(
            new PawnIoDetector(new FakePawnIoBackend(installed: true)),
            reader,
            hasElevatedDriverPrivilege: static () => true);

        Task<ProviderSampleSnapshot> readTask = Task.Run(() =>
            provider.ReadSamples([SensorMetricCatalog.CpuTemperaturePackage], 1_000));
        Assert.True(updateEntered.Wait(TimeSpan.FromSeconds(2)));

        try
        {
            _ = await Task.Run(() => provider.CurrentProbePolicy).WaitAsync(TimeSpan.FromSeconds(2));
            _ = await Task.Run(() => provider.LatestPawnIoStatus).WaitAsync(TimeSpan.FromSeconds(2));
            bool changed = await Task.Run(() => provider.ApplyProbePolicy(new SensorProbePolicyDto()))
                .WaitAsync(TimeSpan.FromSeconds(2));
            Assert.False(changed);
        }
        finally
        {
            releaseUpdate.Set();
        }

        ProviderSampleSnapshot snapshot = await readTask.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal(55.0, Assert.Single(snapshot.Samples).Value);
    }

    [Fact]
    public async Task NativeEtw_PresentHotPath_IsNotBlockedByLifecycleStop()
    {
        var traceApi = new BlockingCloseFpsTraceApi();
        long clockMs = 10_000;
        using var provider = new NativeEtwFpsProvider(
            etwFpsAuthorized: true,
            etwController: new TestEtwController(),
            sessionFilter: new TestInteractiveFilter(),
            monotonicClockMs: () => clockMs,
            processInfoResolver: static _ => (123UL, "Game.exe"),
            foregroundPidResolver: null,
            hostProcessId: 9204,
            qpcFrequencyOverride: 10_000_000L,
            traceApi: traceApi,
            stopJoinTimeoutMs: 200);

        Assert.True(provider.TryEnsureCaptureStarted());
        Assert.True(traceApi.WaitForProcessTrace(TimeSpan.FromSeconds(2)));

        Task stopTask = Task.Run(provider.StopCapture);
        Assert.True(traceApi.WaitForCloseTrace(TimeSpan.FromSeconds(2)));

        try
        {
            EtwEventRecord record = default;
            record.EventHeader.ProcessId = 777;
            record.EventHeader.ProviderId = NativeEtwFpsProvider.MicrosoftWindowsDxgiProviderGuid;
            record.EventHeader.EventDescriptor.Id = NativeEtwFpsProvider.DxgiPresentStartEventId;

            Task processTask = Task.Run(() =>
            {
                EtwEventRecord local = record;
                provider.ProcessDecodedEventRecord(in local);
            });
            await processTask.WaitAsync(TimeSpan.FromSeconds(2));
        }
        finally
        {
            traceApi.ReleaseBlockedCalls();
        }

        await stopTask.WaitAsync(TimeSpan.FromSeconds(2));
    }

    private sealed class TestInteractiveFilter : IInteractiveSessionFilter
    {
        public bool IsInteractiveUserProcess(uint processId, string? processName) => true;
    }

    private sealed class TestEtwController : IEtwSessionController
    {
        public bool TryStopSession(string sessionName) => true;
        public IReadOnlyList<string> CleanupOrphanSessions(string sessionPrefix, int currentProcessId) => [];
    }

    private sealed class BlockingAdvancedLhmReader : IAdvancedLhmHardwareReader
    {
        private readonly ManualResetEventSlim? _rebuildEntered;
        private readonly ManualResetEventSlim? _rebuildRelease;
        private readonly ManualResetEventSlim? _updateEntered;
        private readonly ManualResetEventSlim? _updateRelease;
        private int _isOpen;
        private int _controllerEnabled;
        private int _rebuildCount;

        public BlockingAdvancedLhmReader(
            bool initiallyOpen,
            ManualResetEventSlim? rebuildEntered = null,
            ManualResetEventSlim? rebuildRelease = null,
            ManualResetEventSlim? updateEntered = null,
            ManualResetEventSlim? updateRelease = null)
        {
            _isOpen = initiallyOpen ? 1 : 0;
            _rebuildEntered = rebuildEntered;
            _rebuildRelease = rebuildRelease;
            _updateEntered = updateEntered;
            _updateRelease = updateRelease;
        }

        public bool IsOpen => Volatile.Read(ref _isOpen) != 0;
        public bool IsControllerEnabled => Volatile.Read(ref _controllerEnabled) != 0;
        public bool IsGpuEnabled => true;
        public bool IsStorageEnabled => false;
        public int RebuildCount => Volatile.Read(ref _rebuildCount);
        public int HistoryDisabledSensorCount => 0;
        public int GpuWarmupCount => 0;
        public int ConsecutiveUpdateFailureCount => 0;

        public void Open() => Volatile.Write(ref _isOpen, 1);

        public void Close() => Volatile.Write(ref _isOpen, 0);

        public IReadOnlyList<RawHardwareSensorReading> UpdateAndReadAll() =>
            UpdateAndReadFiltered(new LhmPollContext(
                LhmHardwareSubsystems.Cpu,
                AllowWakeDiscreteGpu: false,
                EnableControllers: false,
                new ControllerDeviceExclusion()), Environment.TickCount64);

        public IReadOnlyList<RawHardwareSensorReading> UpdateAndReadFiltered(
            LhmPollContext context,
            long monotonicTimestampMs)
        {
            _updateEntered?.Set();
            _updateRelease?.Wait(TimeSpan.FromSeconds(5));
            return
            [
                new RawHardwareSensorReading(
                    HardwareType.Cpu,
                    "Test CPU",
                    "/hw/cpu",
                    SensorType.Temperature,
                    "CPU Package",
                    55.0f)
            ];
        }

        public IReadOnlyList<SensorCatalogEntry> ReadCatalogEntries(
            LhmPollContext context,
            long monotonicTimestampMs) =>
        [
            new SensorCatalogEntry(
                HardwareId: "/hw/cpu",
                ParentHardwareId: null,
                HardwareName: "Test CPU",
                HardwareType: "Cpu",
                SensorId: "/hw/cpu/temp/0",
                SensorName: "CPU Package",
                SensorType: "Temperature",
                Value: 55.0,
                MaxValue: 100.0,
                Unit: "C")
        ];

        public void Rebuild(bool controllerEnabled, long monotonicTimestampMs) =>
            Rebuild(controllerEnabled, true, false, false, monotonicTimestampMs);

        public void Rebuild(
            bool controllerEnabled,
            bool policyAllowsGpu,
            bool allowWakeDiscreteGpu,
            bool storageEnabled,
            long monotonicTimestampMs)
        {
            _rebuildEntered?.Set();
            _rebuildRelease?.Wait(TimeSpan.FromSeconds(5));
            Volatile.Write(ref _controllerEnabled, controllerEnabled ? 1 : 0);
            Volatile.Write(ref _isOpen, 1);
            Interlocked.Increment(ref _rebuildCount);
        }

        public bool NeedsSessionRebuild(
            bool controllerEnabled,
            bool policyAllowsGpu,
            bool allowWakeDiscreteGpu,
            bool storageEnabled) =>
            IsControllerEnabled != controllerEnabled;

        public void Dispose() => Close();
    }

    private sealed unsafe class StallingStartFpsTraceApi(
        ManualResetEventSlim startEntered,
        ManualResetEventSlim releaseStart,
        bool stallOnlyFirstStart = false) : INativeFpsTraceApi
    {
        private readonly object _gate = new();
        private readonly Dictionary<ulong, ManualResetEventSlim> _consumers = [];
        private ulong _nextHandle = 100;
        private int _startTraceCalls;
        private int _activeStarts;
        private int _maxConcurrentStarts;
        private int _enableProviderCalls;
        private int _openTraceCalls;
        private ulong _lastSessionHandle;

        public int StartTraceCalls => Volatile.Read(ref _startTraceCalls);
        public int MaxConcurrentStarts => Volatile.Read(ref _maxConcurrentStarts);
        public int EnableProviderCalls => Volatile.Read(ref _enableProviderCalls);
        public int OpenTraceCalls => Volatile.Read(ref _openTraceCalls);
        public ulong LastSessionHandle => Volatile.Read(ref _lastSessionHandle);

        public uint StartTrace(out ulong traceHandle, string instanceName, nint properties)
        {
            int callIndex = Interlocked.Increment(ref _startTraceCalls);
            int active = Interlocked.Increment(ref _activeStarts);
            int observed;
            do
            {
                observed = Volatile.Read(ref _maxConcurrentStarts);
                if (active <= observed)
                {
                    break;
                }
            }
            while (Interlocked.CompareExchange(ref _maxConcurrentStarts, active, observed) != observed);

            try
            {
                if (!stallOnlyFirstStart || callIndex == 1)
                {
                    startEntered.Set();
                    releaseStart.Wait(TimeSpan.FromSeconds(5));
                }

                lock (_gate)
                {
                    traceHandle = ++_nextHandle;
                    Volatile.Write(ref _lastSessionHandle, traceHandle);
                }

                return Win32PipeInterop.ErrorSuccess;
            }
            finally
            {
                Interlocked.Decrement(ref _activeStarts);
            }
        }

        public uint EnableProvider(
            ulong traceHandle,
            in Guid providerId,
            uint controlCode,
            byte level,
            ulong matchAnyKeyword)
        {
            Interlocked.Increment(ref _enableProviderCalls);
            return Win32PipeInterop.ErrorSuccess;
        }

        public ulong OpenTrace(ref EtwEventTraceLogfileW logfile, out int lastWin32Error)
        {
            lastWin32Error = 0;
            Interlocked.Increment(ref _openTraceCalls);
            lock (_gate)
            {
                ulong consumer = ++_nextHandle;
                _consumers[consumer] = new ManualResetEventSlim(false);
                return consumer;
            }
        }

        public uint ProcessTrace(ulong consumerHandle)
        {
            ManualResetEventSlim? signal;
            lock (_gate)
            {
                _consumers.TryGetValue(consumerHandle, out signal);
            }

            signal?.Wait(TimeSpan.FromSeconds(5));
            lock (_gate)
            {
                if (_consumers.Remove(consumerHandle, out ManualResetEventSlim? removed))
                {
                    removed.Dispose();
                }
            }
            return Win32PipeInterop.ErrorSuccess;
        }

        public uint CloseTrace(ulong consumerHandle)
        {
            lock (_gate)
            {
                if (_consumers.TryGetValue(consumerHandle, out ManualResetEventSlim? signal))
                {
                    signal.Set();
                }
            }
            return Win32PipeInterop.ErrorSuccess;
        }
    }

    private sealed unsafe class BlockingCloseFpsTraceApi : INativeFpsTraceApi
    {
        private readonly ManualResetEventSlim _processTraceEntered = new(false);
        private readonly ManualResetEventSlim _processTraceRelease = new(false);
        private readonly ManualResetEventSlim _closeTraceEntered = new(false);
        private readonly ManualResetEventSlim _closeTraceRelease = new(false);

        public bool WaitForProcessTrace(TimeSpan timeout) => _processTraceEntered.Wait(timeout);
        public bool WaitForCloseTrace(TimeSpan timeout) => _closeTraceEntered.Wait(timeout);

        public void ReleaseBlockedCalls()
        {
            _closeTraceRelease.Set();
            _processTraceRelease.Set();
        }

        public uint StartTrace(out ulong traceHandle, string instanceName, nint properties)
        {
            traceHandle = 1;
            return Win32PipeInterop.ErrorSuccess;
        }

        public uint EnableProvider(
            ulong traceHandle,
            in Guid providerId,
            uint controlCode,
            byte level,
            ulong matchAnyKeyword) => Win32PipeInterop.ErrorSuccess;

        public ulong OpenTrace(ref EtwEventTraceLogfileW logfile, out int lastWin32Error)
        {
            lastWin32Error = 0;
            return 2;
        }

        public uint ProcessTrace(ulong consumerHandle)
        {
            _processTraceEntered.Set();
            _processTraceRelease.Wait(TimeSpan.FromSeconds(5));
            return Win32PipeInterop.ErrorSuccess;
        }

        public uint CloseTrace(ulong consumerHandle)
        {
            _closeTraceEntered.Set();
            _closeTraceRelease.Wait(TimeSpan.FromSeconds(5));
            _processTraceRelease.Set();
            return Win32PipeInterop.ErrorSuccess;
        }
    }
}
