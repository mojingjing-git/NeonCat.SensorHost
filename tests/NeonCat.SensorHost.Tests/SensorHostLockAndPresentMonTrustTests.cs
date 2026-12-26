using LibreHardwareMonitor.Hardware;
using NeonCat.Contracts;
using NeonCat.Protocol;
using NeonCat.SensorHost.Providers;
using NeonCat.SensorHost.Security;
using Xunit;

namespace NeonCat.SensorHost.Tests;

public sealed class SensorHostLockAndPresentMonTrustTests
{
    [Fact]
    public void OfficialPresentMonRunner_CachesAvailabilityButRevalidatesEveryStart()
    {
        string executablePath = Path.Combine(Path.GetTempPath(), $"presentmon-{Guid.NewGuid():N}.exe");
        int verifyCalls = 0;
        bool trusted = true;
        long nowMs = 1_000;
        var runner = new OfficialPresentMonProcessRunner(
            _ =>
            {
                Interlocked.Increment(ref verifyCalls);
                return trusted;
            },
            () => nowMs);

        Assert.True(runner.IsBinaryAvailable(executablePath));
        Assert.True(runner.IsBinaryAvailable(executablePath));
        Assert.Equal(1, verifyCalls);

        nowMs += OfficialPresentMonProcessRunner.AvailabilityCacheTtlMs;
        Assert.True(runner.IsBinaryAvailable(executablePath));
        Assert.Equal(2, verifyCalls);

        trusted = false;
        Assert.Throws<UnauthorizedAccessException>(() =>
        {
            _ = runner.StartCapture(executablePath, "session", static _ => { });
        });
        Assert.Equal(3, verifyCalls);
        Assert.False(runner.IsBinaryAvailable(executablePath));
        Assert.Equal(3, verifyCalls);
    }

    [Fact]
    public async Task PresentMon_AvailabilityProbeOutsideLock_AllowsImmediateAuthorizationRevocation()
    {
        using var probeEntered = new ManualResetEventSlim(false);
        using var releaseProbe = new ManualResetEventSlim(false);
        var runner = new TestPresentMonRunner
        {
            AvailabilityEntered = probeEntered,
            AvailabilityRelease = releaseProbe
        };
        using var provider = new PresentMonFpsProvider(
            etwFpsAuthorized: true,
            presentMonExecutablePath: @"C:\fake\PresentMon.exe",
            etwController: new TestEtwController(),
            sessionFilter: new TestInteractiveFilter(),
            processRunner: runner,
            monotonicClockMs: static () => 10_000,
            hostProcessId: 9201);

        Task<bool> startTask = Task.Run(provider.TryEnsureCaptureStarted);
        Assert.True(probeEntered.Wait(TimeSpan.FromSeconds(2)));

        Task disableTask = Task.Run(provider.DisableImmediately);
        try
        {
            await disableTask.WaitAsync(TimeSpan.FromSeconds(2));
        }
        finally
        {
            releaseProbe.Set();
        }

        Assert.False(await startTask.WaitAsync(TimeSpan.FromSeconds(2)));
        Assert.Equal(0, runner.StartCalls);
        Assert.False(provider.EtwFpsAuthorized);
        Assert.False(provider.IsCaptureActive);
    }

    [Fact]
    public async Task PresentMon_ConcurrentStartRequests_SerializeToSingleHelperProcess()
    {
        using var startEntered = new ManualResetEventSlim(false);
        using var releaseStart = new ManualResetEventSlim(false);
        var runner = new TestPresentMonRunner
        {
            AvailabilityEntered = startEntered,
            AvailabilityRelease = releaseStart
        };
        using var provider = new PresentMonFpsProvider(
            etwFpsAuthorized: true,
            presentMonExecutablePath: @"C:\fake\PresentMon.exe",
            etwController: new TestEtwController(),
            sessionFilter: new TestInteractiveFilter(),
            processRunner: runner,
            monotonicClockMs: static () => 10_000,
            hostProcessId: 9202);

        Task<bool> firstStart = Task.Run(provider.TryEnsureCaptureStarted);
        Assert.True(startEntered.Wait(TimeSpan.FromSeconds(2)));
        Task<bool> secondStart = Task.Run(provider.TryEnsureCaptureStarted);
        try
        {
            Assert.True(SpinWait.SpinUntil(() => runner.AvailabilityCalls >= 2, millisecondsTimeout: 2_000));
        }
        finally
        {
            releaseStart.Set();
        }
        bool[] results = await Task.WhenAll(firstStart, secondStart).WaitAsync(TimeSpan.FromSeconds(2));
        Assert.All(results, static result => Assert.True(result));
        Assert.Equal(1, runner.StartCalls);
        Assert.Equal(1, runner.MaxConcurrentStarts);
    }

    [Fact]
    public async Task PresentMon_CsvHotPath_IsNotBlockedByLifecycleStop()
    {
        using var terminateEntered = new ManualResetEventSlim(false);
        using var releaseTerminate = new ManualResetEventSlim(false);
        var handle = new TestPresentMonHandle(terminateEntered, releaseTerminate);
        var runner = new TestPresentMonRunner { Handle = handle };
        using var provider = new PresentMonFpsProvider(
            etwFpsAuthorized: true,
            presentMonExecutablePath: @"C:\fake\PresentMon.exe",
            etwController: new TestEtwController(),
            sessionFilter: new TestInteractiveFilter(),
            processRunner: runner,
            monotonicClockMs: static () => 10_000,
            hostProcessId: 9203);

        Assert.True(provider.TryEnsureCaptureStarted());
        Task disableTask = Task.Run(provider.DisableImmediately);
        Assert.True(terminateEntered.Wait(TimeSpan.FromSeconds(2)));

        try
        {
            Task feedTask = Task.Run(() => provider.OnPresentMonCsvLine("Game.exe,777,8.0"));
            await feedTask.WaitAsync(TimeSpan.FromSeconds(2));
        }
        finally
        {
            releaseTerminate.Set();
        }

        await disableTask.WaitAsync(TimeSpan.FromSeconds(2));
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
            NativeEtwFpsProvider.EtwEventRecord record = default;
            record.EventHeader.ProcessId = 777;
            record.EventHeader.ProviderId = NativeEtwFpsProvider.MicrosoftWindowsDxgiProviderGuid;
            record.EventHeader.EventDescriptor.Id = NativeEtwFpsProvider.DxgiPresentStartEventId;

            Task processTask = Task.Run(() =>
            {
                NativeEtwFpsProvider.EtwEventRecord local = record;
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

    private sealed class TestPresentMonRunner : IPresentMonProcessRunner
    {
        private int _availabilityCalls;
        private int _startCalls;
        private int _activeStarts;
        private int _maxConcurrentStarts;

        public bool BinaryAvailable { get; init; } = true;
        public ManualResetEventSlim? AvailabilityEntered { get; init; }
        public ManualResetEventSlim? AvailabilityRelease { get; init; }
        public ManualResetEventSlim? StartEntered { get; init; }
        public ManualResetEventSlim? StartRelease { get; init; }
        public IPresentMonProcessHandle? Handle { get; init; }
        public int AvailabilityCalls => Volatile.Read(ref _availabilityCalls);
        public int StartCalls => Volatile.Read(ref _startCalls);
        public int MaxConcurrentStarts => Volatile.Read(ref _maxConcurrentStarts);

        public bool IsBinaryAvailable(string executablePath)
        {
            Interlocked.Increment(ref _availabilityCalls);
            AvailabilityEntered?.Set();
            AvailabilityRelease?.Wait(TimeSpan.FromSeconds(5));
            return BinaryAvailable;
        }

        public IPresentMonProcessHandle StartCapture(
            string executablePath,
            string sessionName,
            Action<string> onStdoutLine)
        {
            Interlocked.Increment(ref _startCalls);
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

            StartEntered?.Set();
            StartRelease?.Wait(TimeSpan.FromSeconds(5));
            Interlocked.Decrement(ref _activeStarts);
            return Handle ?? new TestPresentMonHandle();
        }
    }

    private sealed class TestPresentMonHandle(
        ManualResetEventSlim? terminateEntered = null,
        ManualResetEventSlim? terminateRelease = null) : IPresentMonProcessHandle
    {
        private int _running = 1;

        public bool IsRunning => Volatile.Read(ref _running) != 0;

        public void TerminateImmediately()
        {
            if (Interlocked.Exchange(ref _running, 0) == 0)
            {
                return;
            }

            terminateEntered?.Set();
            terminateRelease?.Wait(TimeSpan.FromSeconds(5));
        }

        public void Dispose() => TerminateImmediately();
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

        public ulong OpenTrace(ref NativeEtwFpsProvider.EtwEventTraceLogfileW logfile, out int lastWin32Error)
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
