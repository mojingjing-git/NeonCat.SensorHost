using LibreHardwareMonitor.Hardware;
using NeonCat.Contracts;
using NeonCat.Protocol;
using NeonCat.SensorHost.Providers;
using NeonCat.SensorHost.Server;
using Xunit;

namespace NeonCat.SensorHost.Tests;

public sealed class ProviderAndIdleSleepTests
{
    [Fact]
    public void PawnIoDetector_HandlesMissingWinget_Reboot3010_AndHvciWithoutWeakeningSecurity()
    {
        PawnIoDetector missingWithWinget = new(new FakePawnIoBackend(installed: false, hvci: true, winget: true));
        PawnIoDetectionResult r1 = missingWithWinget.Detect();
        Assert.False(r1.DriverInstalled);
        Assert.True(r1.HvciEnabled);
        Assert.Equal(PawnIoDetector.OfficialWingetCommand, r1.Guidance.WingetCommand);
        Assert.Equal(PawnIoDetector.OfficialDownloadUrl, r1.Guidance.OfficialDownloadUrl);
        Assert.Equal("INSTALL_PAWNIO_VIA_WINGET_OR_OFFICIAL_SITE", r1.Guidance.RecommendedActionCode);
        Assert.Contains("Keep Core Isolation, HVCI", r1.Guidance.SecurityNote);
        Assert.DoesNotContain("disable HVCI", r1.Guidance.SecurityNote, StringComparison.OrdinalIgnoreCase);

        PawnIoDetector missingNoWinget = new(new FakePawnIoBackend(installed: false, hvci: true, winget: false));
        PawnIoDetectionResult r2 = missingNoWinget.Detect();
        Assert.Equal("DOWNLOAD_OFFICIAL_PAWNIO_INSTALLER", r2.Guidance.RecommendedActionCode);
        Assert.False(r2.Guidance.WingetAvailable);

        PawnIoGuidanceDescriptor reboot3010 = PawnIoDetector.EvaluateGuidance(
            driverInstalled: false,
            serviceStatus: PawnIoServiceStatus.NotInstalled,
            wingetAvailable: true,
            hvciEnabled: true,
            lastWingetExitCode: 3010);
        Assert.True(reboot3010.RebootRequired);
        Assert.Equal("REBOOT_REQUIRED_AFTER_PAWNIO_INSTALL", reboot3010.RecommendedActionCode);
    }

    [Fact]
    public void LhmSensorProvider_ReturnsExplicitUnavailable_NeverFakingZero_AndMapsAllHardwareGroups()
    {
        // Case 1: PawnIO absent -> explicit Unavailable with Value == null (never 0)
        using (LhmSensorProvider absentProvider = new(
            new PawnIoDetector(new FakePawnIoBackend(installed: false)),
            new FakeLhmReader([])))
        {
            Assert.False(absentProvider.IsAvailable);
            ProviderSampleSnapshot snap = absentProvider.ReadSamples(
                [SensorMetricCatalog.CpuTemperaturePackage, SensorMetricCatalog.FanCpuRpm],
                monotonicTimestampMs: 12345);

            Assert.All(snap.Samples, s =>
            {
                Assert.Null(s.Value);
                Assert.Equal(SampleQuality.Missing, s.Quality);
                Assert.Equal(MetricAvailability.Unavailable, s.Availability);
                Assert.Equal("PAWNIO_DRIVER_NOT_INSTALLED", s.Reason);
                Assert.Equal(12345, s.MonotonicTimestampMs);
            });
        }

        // Case 2: PawnIO present -> maps real values accurately, returns Unavailable for missing/NaN sensors
        RawHardwareSensorReading[] readings =
        [
            new(HardwareType.Cpu, "AMD Ryzen 9 7950X", "/cpu/0", SensorType.Temperature, "Core (Tctl/Tdie)", 62.25f),
            new(HardwareType.Cpu, "AMD Ryzen 9 7950X", "/cpu/0", SensorType.Power, "Package", 88.4f),
            new(HardwareType.Motherboard, "ASUS ROG X670E", "/lpc/0", SensorType.Temperature, "Motherboard", 37.0f),
            new(HardwareType.SuperIO, "Nuvoton NCT6798D", "/lpc/0", SensorType.Temperature, "VRM MOS", 48.5f),
            new(HardwareType.SuperIO, "Nuvoton NCT6798D", "/lpc/0", SensorType.Fan, "CPU Fan", 1240.0f),
            new(HardwareType.SuperIO, "Nuvoton NCT6798D", "/lpc/0", SensorType.Fan, "Chassis Fan #1", 910.0f),
            new(HardwareType.Cooler, "Corsair iCUE H150i", "/cooler/0", SensorType.Fan, "AIO Pump", 2450.0f),
            new(HardwareType.Cooler, "Corsair iCUE H150i", "/cooler/0", SensorType.Temperature, "Coolant Temp", 31.8f),
            new(HardwareType.Cooler, "Corsair iCUE H150i", "/cooler/0", SensorType.Flow, "Water Flow", float.NaN)
        ];

        using LhmSensorProvider provider = new(
            new PawnIoDetector(new FakePawnIoBackend(installed: true)),
            new FakeLhmReader(readings),
            hasElevatedDriverPrivilege: () => true);

        ProviderSampleSnapshot result = provider.ReadSamples(
            [
                SensorMetricCatalog.CpuTemperaturePackage,
                SensorMetricCatalog.CpuPowerPackage,
                SensorMetricCatalog.MotherboardTemperaturePrimary,
                SensorMetricCatalog.MotherboardTemperatureVrm,
                SensorMetricCatalog.MotherboardTemperatureChipset, // Missing on board
                SensorMetricCatalog.FanCpuRpm,
                SensorMetricCatalog.FanCaseRpm,
                SensorMetricCatalog.FanAioPumpRpm,
                SensorMetricCatalog.LiquidTemperatureCoolant,
                SensorMetricCatalog.LiquidFlowRate // NaN must map to Unavailable, NEVER 0
            ],
            monotonicTimestampMs: 55_000);

        MetricSample ById(string id) => result.Samples.Single(s => s.MetricId == id);

        Assert.Equal(62.25, ById(SensorMetricCatalog.CpuTemperaturePackage).Value);
        Assert.Equal(88.4, ById(SensorMetricCatalog.CpuPowerPackage).Value);
        Assert.Equal(37.0, ById(SensorMetricCatalog.MotherboardTemperaturePrimary).Value);
        Assert.Equal(48.5, ById(SensorMetricCatalog.MotherboardTemperatureVrm).Value);
        Assert.Equal(1240.0, ById(SensorMetricCatalog.FanCpuRpm).Value);
        Assert.Equal(910.0, ById(SensorMetricCatalog.FanCaseRpm).Value);
        Assert.Equal(2450.0, ById(SensorMetricCatalog.FanAioPumpRpm).Value);
        Assert.Equal(31.8, ById(SensorMetricCatalog.LiquidTemperatureCoolant).Value);

        // Missing sensor & NaN sensor MUST be Unavailable with Value == null
        Assert.Null(ById(SensorMetricCatalog.MotherboardTemperatureChipset).Value);
        Assert.Equal(MetricAvailability.Unavailable, ById(SensorMetricCatalog.MotherboardTemperatureChipset).Availability);
        Assert.Null(ById(SensorMetricCatalog.LiquidFlowRate).Value);
        Assert.Equal(MetricAvailability.Unavailable, ById(SensorMetricCatalog.LiquidFlowRate).Availability);

        // Case 3: Non-elevated LHM 0.0f sentinel on CPU temp/power must NEVER report fake 0.0 Good/Available
        RawHardwareSensorReading[] zeroSentinels =
        [
            new(HardwareType.Cpu, "AMD Ryzen", "/cpu/0", SensorType.Temperature, "CPU Package", 0.0f),
            new(HardwareType.Cpu, "AMD Ryzen", "/cpu/0", SensorType.Power, "CPU Package", 0.0f)
        ];
        using LhmSensorProvider unprivileged = new(
            new PawnIoDetector(new FakePawnIoBackend(installed: true)),
            new FakeLhmReader(zeroSentinels),
            hasElevatedDriverPrivilege: () => false);
        ProviderSampleSnapshot deniedSnap = unprivileged.ReadSamples(
            [SensorMetricCatalog.CpuTemperaturePackage, SensorMetricCatalog.CpuPowerPackage],
            monotonicTimestampMs: 60_000);
        Assert.All(deniedSnap.Samples, s =>
        {
            Assert.Null(s.Value);
            Assert.Equal(SampleQuality.Missing, s.Quality);
            Assert.Equal(MetricAvailability.PermissionDenied, s.Availability);
            Assert.Equal("ELEVATION_REQUIRED_FOR_PAWNIO_SENSORS", s.Reason);
        });
    }

    [Fact]
    public void NativeEtwFpsProvider_IsIndependentFromPawnIo_FiltersInteractiveSession_LeaksZeroPaths_AndSupportsInstantDisable()
    {
        long nowMs = 10_000;
        FakeEtwController etw = new();
        FakeNativeEtwTraceApi traceApi = new();
        WindowsInteractiveSessionFilter sessionFilter = new(
            pidToSessionResolver: pid => pid switch
            {
                400 => (true, 0u), // Session 0 service (must be excluded)
                500 => (true, 1u), // Interactive shell dwm.exe (must be excluded)
                777 => (true, 1u), // Interactive game process (must be accepted)
                _ => (false, 0u)
            },
            activeInteractiveSessionResolver: () => 1u);

        // Notice: zero PawnIO dependency anywhere in NativeEtwFpsProvider!
        using NativeEtwFpsProvider fps = new(
            etwFpsAuthorized: true,
            etwController: etw,
            sessionFilter: sessionFilter,
            monotonicClockMs: () => nowMs,
            processInfoResolver: pid => pid switch
            {
                400 => (100UL, @"C:\Windows\System32\svchost.exe"),
                500 => (200UL, "dwm.exe"),
                777 => (300UL, @"D:\SecretUserFolder\TopSecretGame.exe --token=abc123"),
                _ => (0UL, null)
            },
            foregroundPidResolver: () => 777u,
            hostProcessId: 4242,
            qpcFrequencyOverride: 10_000_000L,
            traceApi: traceApi,
            stopJoinTimeoutMs: 500);

        Assert.Equal("NeonCatNativeFps_4242", fps.EtwSessionName);
        Assert.True(fps.TryEnsureCaptureStarted());
        Assert.Equal(1, fps.ActivationCount);
        Assert.Single(etw.OrphanCleanupCalls);
        Assert.Equal("NeonCatNativeFps_4242", traceApi.LastSessionName);

        // Feed Session 0 process + dwm.exe + interactive game with sensitive path at 8.0ms/frame (125 FPS)
        traceApi.EmitDxgiPresent(processId: 400u, qpcTimestamp: 100_000L);
        traceApi.EmitDxgiPresent(processId: 400u, qpcTimestamp: 266_600L);
        traceApi.EmitDxgiPresent(processId: 500u, qpcTimestamp: 100_000L);
        traceApi.EmitDxgiPresent(processId: 500u, qpcTimestamp: 266_600L);

        traceApi.EmitDxgiPresent(processId: 777u, qpcTimestamp: 1_000_000L);
        nowMs += 8;
        traceApi.EmitDxgiPresent(processId: 777u, qpcTimestamp: 1_080_000L);
        nowMs += 8;
        traceApi.EmitDxgiPresent(processId: 777u, qpcTimestamp: 1_160_000L);

        ProviderSampleSnapshot snap = fps.ReadSamples(
            [SensorMetricCatalog.GameFps, SensorMetricCatalog.GameFrameTimeMs, SensorMetricCatalog.GameFrameTimeP99Ms],
            nowMs);

        Assert.Equal(125.0, snap.Samples.Single(s => s.MetricId == SensorMetricCatalog.GameFps).Value);
        Assert.Equal(8.0, snap.Samples.Single(s => s.MetricId == SensorMetricCatalog.GameFrameTimeMs).Value);

        // Verify ZERO path, filename, or command-line leakage in samples or devices
        foreach (DeviceDescriptor d in snap.Devices)
        {
            Assert.DoesNotContain("SecretUserFolder", d.Name, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("TopSecretGame", d.Name, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("token=abc123", d.Name, StringComparison.OrdinalIgnoreCase);
        }
        foreach (MetricSample s in snap.Samples)
        {
            Assert.Equal("game:foreground", s.DeviceId);
            Assert.DoesNotContain("SecretUserFolder", s.Reason ?? string.Empty, StringComparison.OrdinalIgnoreCase);
        }

        // Instant one-click disable for anti-cheat compatibility
        fps.DisableImmediately();
        Assert.False(fps.EtwFpsAuthorized);
        Assert.False(fps.IsCaptureActive);
        Assert.True(traceApi.CloseTraceCalls >= 1);
        Assert.Contains("NeonCatNativeFps_4242", etw.StoppedSessions);

        // Subsequent start attempt after instant disable must fail
        Assert.False(fps.TryEnsureCaptureStarted());
        ProviderSampleSnapshot afterDisable = fps.ReadSamples([SensorMetricCatalog.GameFps], nowMs + 100);
        Assert.Equal(MetricAvailability.PermissionDenied, afterDisable.Samples[0].Availability);
        Assert.Equal("ETW_FPS_DISABLED_FOR_ANTICHEAT", afterDisable.Samples[0].Reason);
    }

    [Fact]
    public void IdleSleepController_EntersZeroPollSleepAfterExactly15Seconds_AndWakesImmediatelyOnSubscribe()
    {
        long clockMs = 1_000;
        IdleSleepController idle = new(idleThresholdMs: 15_000, monotonicClockMs: () => clockMs);
        FakeLhmReader fakeReader = new([]);
        using LhmSensorProvider lhm = new(new PawnIoDetector(new FakePawnIoBackend(installed: true)), fakeReader);

        Assert.False(idle.IsIdleSleeping);
        Assert.False(idle.ShouldPollNow());

        // Add subscriber -> active polling allowed
        idle.OnSubscriberAdded();
        Assert.True(idle.ShouldPollNow());
        lhm.ReadSamples([SensorMetricCatalog.CpuTemperaturePackage], clockMs);
        Assert.Equal(1, lhm.PollCount);
        Assert.True(fakeReader.IsOpen);

        // Advance 30s while subscribed -> must NOT sleep
        clockMs += 30_000;
        Assert.False(idle.EvaluateIdleTransition());
        Assert.False(idle.IsIdleSleeping);

        // Unsubscribe -> idle timer starts at clockMs = 31_000
        idle.OnSubscriberRemoved();
        Assert.Equal(0, idle.ActiveSubscribers);

        // At +14,999ms -> still NOT sleeping
        clockMs += 14_999;
        Assert.False(idle.EvaluateIdleTransition());
        Assert.False(idle.IsIdleSleeping);

        // At +15,000ms -> edge transition into idle zero-poll sleep
        clockMs += 1;
        Assert.True(idle.EvaluateIdleTransition());
        Assert.True(idle.IsIdleSleeping);
        Assert.False(idle.ShouldPollNow());
        lhm.EnterIdleSleep();
        Assert.True(lhm.IsIdleSleeping);
        Assert.False(fakeReader.IsOpen);
        int pollsAtSleep = lhm.PollCount;

        // Advance another 60s idle -> zero extra transitions or polls
        clockMs += 60_000;
        Assert.False(idle.EvaluateIdleTransition());
        Assert.Equal(pollsAtSleep, lhm.PollCount);

        // New subscriber arrives -> wakes immediately
        bool woke = idle.OnSubscriberAdded();
        Assert.True(woke);
        Assert.False(idle.IsIdleSleeping);
        Assert.True(idle.ShouldPollNow());
        Assert.Equal(1, idle.SleepTransitionCount);
        Assert.Equal(1, idle.WakeTransitionCount);
    }

    [Fact]
    public void LhmSensorProvider_EmitsPerGpuDescriptorsAndHotspotsWithPciMetadata_ForMultipleGpus()
    {
        RawHardwareSensorReading[] readings =
        [
            new(
                HardwareType.GpuNvidia,
                "NVIDIA GeForce RTX 3080 Ti",
                "/gpu-nvidia/0",
                SensorType.Temperature,
                "GPU Core",
                52.0f,
                VendorId: 0x10DE,
                DeviceIdHex: 0x2208,
                PciBus: 0x2E,
                PciDevice: 0,
                PciFunction: 0),
            new(
                HardwareType.GpuNvidia,
                "NVIDIA GeForce RTX 3080 Ti",
                "/gpu-nvidia/0",
                SensorType.Temperature,
                "GPU Hot Spot",
                64.5f,
                VendorId: 0x10DE,
                DeviceIdHex: 0x2208,
                PciBus: 0x2E,
                PciDevice: 0,
                PciFunction: 0),
            new(
                HardwareType.GpuNvidia,
                "NVIDIA GeForce RTX 3080",
                "/gpu-nvidia/1",
                SensorType.Temperature,
                "GPU Core",
                36.0f,
                VendorId: 0x10DE,
                DeviceIdHex: 0x2206,
                PciBus: 0x2D,
                PciDevice: 0,
                PciFunction: 0),
            new(
                HardwareType.GpuNvidia,
                "NVIDIA GeForce RTX 3080",
                "/gpu-nvidia/1",
                SensorType.Temperature,
                "GPU Hot Spot",
                45.25f,
                VendorId: 0x10DE,
                DeviceIdHex: 0x2206,
                PciBus: 0x2D,
                PciDevice: 0,
                PciFunction: 0)
        ];

        using LhmSensorProvider provider = new(
            new PawnIoDetector(new FakePawnIoBackend(installed: true)),
            new FakeLhmReader(readings),
            hasElevatedDriverPrivilege: () => true);

        ProviderSampleSnapshot snap = provider.ReadSamples(
            [SensorMetricCatalog.GpuTemperatureHotspot, SensorMetricCatalog.GpuTemperatureCore],
            monotonicTimestampMs: 77_000);

        // Must emit a DeviceDescriptor for EVERY GPU using lhm-gpu:{n} (never collapsing to gpu:0).
        List<DeviceDescriptor> gpus = snap.Devices.Where(d => d.Kind == "gpu").ToList();
        Assert.Equal(2, gpus.Count);
        Assert.DoesNotContain(gpus, d => d.DeviceId == "gpu:0");

        // Deterministic ordering places lower PCI bus (0x2D RTX 3080) at lhm-gpu:0 and 0x2E RTX 3080 Ti at lhm-gpu:1.
        DeviceDescriptor gpu0 = gpus.Single(d => d.DeviceId == "lhm-gpu:0");
        Assert.Equal("NVIDIA", gpu0.Vendor);
        Assert.Equal("NVIDIA GeForce RTX 3080", gpu0.Name);
        Assert.Equal(0x10DEu, gpu0.VendorId);
        Assert.Equal(0x2206u, gpu0.DeviceIdHex);
        Assert.Equal(0x2D, gpu0.PciBus);
        Assert.Equal(0, gpu0.PciDevice);
        Assert.Equal(0, gpu0.PciFunction);
        Assert.True(gpu0.IsDiscrete);

        DeviceDescriptor gpu1 = gpus.Single(d => d.DeviceId == "lhm-gpu:1");
        Assert.Equal("NVIDIA", gpu1.Vendor);
        Assert.Equal("NVIDIA GeForce RTX 3080 Ti", gpu1.Name);
        Assert.Equal(0x10DEu, gpu1.VendorId);
        Assert.Equal(0x2208u, gpu1.DeviceIdHex);
        Assert.Equal(0x2E, gpu1.PciBus);
        Assert.Equal(0, gpu1.PciDevice);
        Assert.Equal(0, gpu1.PciFunction);
        Assert.True(gpu1.IsDiscrete);

        // Hotspot and core samples must be emitted per GPU tagged with that GPU's deterministic lhm-gpu:{n} DeviceId.
        List<MetricSample> hotspots = snap.Samples.Where(s => s.MetricId == SensorMetricCatalog.GpuTemperatureHotspot).ToList();
        Assert.Equal(2, hotspots.Count);
        Assert.Equal(45.25, hotspots.Single(s => s.DeviceId == "lhm-gpu:0").Value);
        Assert.Equal(64.5, hotspots.Single(s => s.DeviceId == "lhm-gpu:1").Value);
        Assert.All(hotspots, s => Assert.Equal("NeonCat.SensorHost.Lhm", s.Source));

        List<MetricSample> cores = snap.Samples.Where(s => s.MetricId == SensorMetricCatalog.GpuTemperatureCore).ToList();
        Assert.Equal(2, cores.Count);
        Assert.Equal(36.0, cores.Single(s => s.DeviceId == "lhm-gpu:0").Value);
        Assert.Equal(52.0, cores.Single(s => s.DeviceId == "lhm-gpu:1").Value);

        // Verify PnP normalization helper handles both direct PnP IDs and device interface paths.
        Assert.Equal(
            @"PCI\VEN_10DE&DEV_2208&SUBSYS_88021043&REV_A1\4&14ed3518&0&001A",
            LibreHardwareMonitorReader.NormalizePnpInstanceId(
                @"\\?\PCI#VEN_10DE&DEV_2208&SUBSYS_88021043&REV_A1#4&14ed3518&0&001A#{1ca05180-a699-450a-9a0c-de4fbe3ddd89}"));
        (uint ven, uint dev) = LibreHardwareMonitorReader.ParsePciVenDev(@"PCI\VEN_10DE&DEV_2206&SUBSYS_146D10DE\4&19aa7bb9");
        Assert.Equal(0x10DEu, ven);
        Assert.Equal(0x2206u, dev);
    }

    [Fact]
    public void LhmSensorProvider_DoesNotFallbackHotspotToGpuCoreOrMemoryJunction()
    {
        RawHardwareSensorReading[] readings =
        [
            new(
                HardwareType.GpuNvidia,
                "NVIDIA GeForce RTX 3080",
                "/gpu-nvidia/0",
                SensorType.Temperature,
                "GPU Core",
                54.0f,
                VendorId: 0x10DE,
                DeviceIdHex: 0x2206,
                PciBus: 0x2D,
                PciDevice: 0,
                PciFunction: 0),
            new(
                HardwareType.GpuNvidia,
                "NVIDIA GeForce RTX 3080",
                "/gpu-nvidia/0",
                SensorType.Temperature,
                "GPU Memory Junction",
                76.0f,
                VendorId: 0x10DE,
                DeviceIdHex: 0x2206,
                PciBus: 0x2D,
                PciDevice: 0,
                PciFunction: 0),
            new(
                HardwareType.GpuAmd,
                "AMD Radeon RX 7900 XTX",
                "/gpu-amd/1",
                SensorType.Temperature,
                "GPU Core",
                60.0f,
                VendorId: 0x1002,
                DeviceIdHex: 0x744C,
                PciBus: 0x03,
                PciDevice: 0,
                PciFunction: 0),
            new(
                HardwareType.GpuAmd,
                "AMD Radeon RX 7900 XTX",
                "/gpu-amd/1",
                SensorType.Temperature,
                "GPU Junction",
                78.5f,
                VendorId: 0x1002,
                DeviceIdHex: 0x744C,
                PciBus: 0x03,
                PciDevice: 0,
                PciFunction: 0)
        ];

        using LhmSensorProvider provider = new(
            new PawnIoDetector(new FakePawnIoBackend(installed: true)),
            new FakeLhmReader(readings),
            hasElevatedDriverPrivilege: () => true);

        ProviderSampleSnapshot snap = provider.ReadSamples(
            [
                SensorMetricCatalog.GpuTemperatureCore,
                SensorMetricCatalog.GpuTemperatureHotspot,
                SensorMetricCatalog.GpuTemperatureMemory
            ],
            monotonicTimestampMs: 88_000);

        // Deterministic ordering places PCI bus 0x03 (AMD RX 7900 XTX) at lhm-gpu:0 and PCI bus 0x2D (RTX 3080) at lhm-gpu:1.
        // RTX 3080 (lhm-gpu:1) has only GPU Core + GPU Memory Junction -> hotspot must be Unavailable (never fall back).
        MetricSample nvCore = snap.Samples.Single(s => s.MetricId == SensorMetricCatalog.GpuTemperatureCore && s.DeviceId == "lhm-gpu:1");
        MetricSample nvHotspot = snap.Samples.Single(s => s.MetricId == SensorMetricCatalog.GpuTemperatureHotspot && s.DeviceId == "lhm-gpu:1");
        MetricSample nvMem = snap.Samples.Single(s => s.MetricId == SensorMetricCatalog.GpuTemperatureMemory && s.DeviceId == "lhm-gpu:1");

        Assert.Equal(54.0, nvCore.Value);
        Assert.Equal(MetricAvailability.Available, nvCore.Availability);
        Assert.Equal(76.0, nvMem.Value);
        Assert.Null(nvHotspot.Value);
        Assert.Equal(SampleQuality.Missing, nvHotspot.Quality);
        Assert.Equal(MetricAvailability.Unavailable, nvHotspot.Availability);
        Assert.Equal("SENSOR_NOT_FOUND", nvHotspot.Reason);

        // AMD RX 7900 XTX (lhm-gpu:0) has a real GPU Junction sensor -> hotspot emits 78.5 C while core emits 60.0 C.
        MetricSample amdCore = snap.Samples.Single(s => s.MetricId == SensorMetricCatalog.GpuTemperatureCore && s.DeviceId == "lhm-gpu:0");
        MetricSample amdHotspot = snap.Samples.Single(s => s.MetricId == SensorMetricCatalog.GpuTemperatureHotspot && s.DeviceId == "lhm-gpu:0");
        Assert.Equal(60.0, amdCore.Value);
        Assert.Equal(78.5, amdHotspot.Value);
        Assert.Equal(MetricAvailability.Available, amdHotspot.Availability);
    }

    [Fact]
    public void PawnIoDetector_CachesWingetAndRespectsTenSecondTtl_AndIdleCatalogClosesReader()
    {
        long clockMs = 10_000;
        var countingBackend = new CountingPawnIoBackend(installed: false);
        var detector = new PawnIoDetector(countingBackend, () => clockMs, cacheTtlMs: 10_000);

        PawnIoDetectionResult d1 = detector.Detect();
        Assert.False(d1.DriverInstalled);
        Assert.Equal(1, countingBackend.RegistryReads);
        Assert.Equal(1, countingBackend.WingetChecks);

        // Within 10s TTL: returns cached result without probing registry/SCM/winget again.
        clockMs += 4_000;
        PawnIoDetectionResult d2 = detector.Detect();
        Assert.False(d2.DriverInstalled);
        Assert.Equal(1, countingBackend.RegistryReads);
        Assert.Equal(1, countingBackend.WingetChecks);

        // After 10s TTL: re-probes driver state (sees newly installed driver) while winget stays process-cached.
        countingBackend.Installed = true;
        clockMs += 7_000;
        PawnIoDetectionResult d3 = detector.Detect();
        Assert.True(d3.DriverInstalled);
        Assert.Equal(2, countingBackend.RegistryReads);
        Assert.Equal(1, countingBackend.WingetChecks);

        // Idle-sleeping LhmSensorProvider catalog read closes hardware reader in finally after cache miss,
        // and RefreshDriverStatus invalidates/bumps catalog version when driver status transitions.
        var reader = new FakeLhmReader(
        [
            new RawHardwareSensorReading(HardwareType.Cpu, "AMD Ryzen", "/amdcpu/0", SensorType.Temperature, "Core (Tctl/Tdie)", 52.0f)
        ]);
        var dynBackend = new CountingPawnIoBackend(installed: false);
        long providerClock = 50_000;
        using var provider = new LhmSensorProvider(
            new PawnIoDetector(dynBackend, () => providerClock, cacheTtlMs: 10_000),
            reader,
            hasElevatedDriverPrivilege: () => true);

        provider.EnterIdleSleep();
        (long verBefore, IReadOnlyList<SensorCatalogEntry> emptyEntries) = provider.GetCatalogSnapshot(providerClock);
        Assert.Empty(emptyEntries);
        Assert.False(reader.IsOpen);

        dynBackend.Installed = true;
        providerClock += 12_000;
        PawnIoDetectionResult refreshed = provider.RefreshDriverStatus();
        Assert.True(refreshed.DriverInstalled);

        (long verAfter, IReadOnlyList<SensorCatalogEntry> liveEntries) = provider.GetCatalogSnapshot(providerClock);
        Assert.True(verAfter > verBefore);
        Assert.NotEmpty(liveEntries);
        Assert.False(reader.IsOpen);
    }

    private sealed class CountingPawnIoBackend(bool installed) : IPawnIoProbeBackend
    {
        public bool Installed { get; set; } = installed;
        public int RegistryReads { get; private set; }
        public int WingetChecks { get; private set; }

        public PawnIoRegistrySnapshot ReadServiceRegistry()
        {
            RegistryReads++;
            return Installed
                ? new PawnIoRegistrySnapshot(true, @"System32\drivers\PawnIO.sys", 3, "PawnIO")
                : new PawnIoRegistrySnapshot(false, null, null, null);
        }

        public PawnIoServiceStatus QueryServiceStatus() => Installed ? PawnIoServiceStatus.Running : PawnIoServiceStatus.NotInstalled;
        public (bool IsInstalled, Version? Version) QueryLhmPawnIoStatus() => Installed ? (true, new Version(2, 2, 0, 0)) : (false, null);
        public string? ReadDriverFileVersion(string? rawImagePath) => Installed ? "2.2.0.0" : null;
        public bool IsHvciEnabled() => true;
        public bool IsWingetAvailable()
        {
            WingetChecks++;
            return true;
        }
    }
}
