using System.Buffers.Binary;
using LibreHardwareMonitor.Hardware;
using NeonCat.Contracts;
using NeonCat.Protocol;
using NeonCat.SensorHost.Providers;
using Xunit;

namespace NeonCat.SensorHost.Tests;

public sealed class LhmHardwareAccuracyAndGuardsTests
{
    [Fact]
    public void DisableHistoryVisitor_ZeroesValuesTimeWindow_OnRootSubHardwareAndAfterRebuild()
    {
        List<FakeLhmSession> createdSessions = [];
        FakeLhmSession BuildSession()
        {
            FakeLhmSensor cpuTemp = new("CPU Package", "/cpu/0/temperature/0", SensorType.Temperature, 55.0f, TimeSpan.FromHours(24));
            FakeLhmSensor moboTemp = new("Motherboard", "/lpc/0/temperature/0", SensorType.Temperature, 38.0f, TimeSpan.FromHours(24));
            FakeLhmSensor vrmTemp = new("VRM MOS", "/lpc/superio/temperature/1", SensorType.Temperature, 47.0f, TimeSpan.FromHours(12));
            FakeLhmSensor fanCpu = new("CPU Fan", "/lpc/superio/fan/0", SensorType.Fan, 1300.0f, TimeSpan.FromHours(6));

            FakeLhmHardware superIo = new("Nuvoton NCT6798D", "/lpc/superio", HardwareType.SuperIO, [vrmTemp, fanCpu]);
            FakeLhmHardware mobo = new("ASUS ROG X670E", "/lpc/0", HardwareType.Motherboard, [moboTemp], [superIo]);
            FakeLhmHardware cpu = new("AMD Ryzen 9 7950X", "/cpu/0", HardwareType.Cpu, [cpuTemp]);

            FakeLhmSession session = new([cpu, mobo]);
            createdSessions.Add(session);
            return session;
        }

        using LibreHardwareMonitorReader reader = new(sessionFactory: BuildSession, gpuPowerStateProbe: new FakeGpuPowerProbe());
        reader.Open();

        Assert.Single(createdSessions);
        foreach (FakeLhmSensor sensor in createdSessions[0].AllSensors)
        {
            Assert.Equal(TimeSpan.Zero, sensor.ValuesTimeWindow);
        }
        Assert.Equal(4, reader.HistoryDisabledSensorCount);

        // Rebuild must also traverse and zero ValuesTimeWindow on the newly constructed Computer session.
        reader.Rebuild(controllerEnabled: false, monotonicTimestampMs: 2000);
        Assert.Equal(2, createdSessions.Count);
        Assert.True(createdSessions[0].Closed);
        foreach (FakeLhmSensor sensor in createdSessions[1].AllSensors)
        {
            Assert.Equal(TimeSpan.Zero, sensor.ValuesTimeWindow);
        }
    }

    [Fact]
    public void SlowScanThrottle_Enforces3000MsOnMotherboardSuperIoAndCooler_WhileCpuUpdatesEveryTick()
    {
        FakeLhmSensor cpuTemp = new("CPU Package", "/cpu/0/temperature/0", SensorType.Temperature, 60.0f);
        FakeLhmSensor moboTemp = new("Motherboard", "/lpc/0/temperature/0", SensorType.Temperature, 39.0f);
        FakeLhmSensor superIoFan = new("CPU Fan", "/lpc/superio/fan/0", SensorType.Fan, 1250.0f);
        FakeLhmSensor coolerPump = new("AIO Pump", "/cooler/0/fan/0", SensorType.Fan, 2400.0f);

        FakeLhmHardware superIo = new("Nuvoton NCT6798D", "/lpc/superio", HardwareType.SuperIO, [superIoFan]);
        FakeLhmHardware mobo = new("Test Mainboard", "/lpc/0", HardwareType.Motherboard, [moboTemp], [superIo]);
        FakeLhmHardware cooler = new("Corsair iCUE H150i", "/cooler/0", HardwareType.Cooler, [coolerPump]);
        FakeLhmHardware cpu = new("Test CPU", "/cpu/0", HardwareType.Cpu, [cpuTemp]);

        using LibreHardwareMonitorReader reader = new(
            sessionFactory: () => new FakeLhmSession([cpu, mobo, cooler]),
            gpuPowerStateProbe: new FakeGpuPowerProbe());
        using LhmSensorProvider provider = new(
            new PawnIoDetector(new FakePawnIoBackend(installed: true)),
            reader,
            hasElevatedDriverPrivilege: () => true);

        string[] metrics =
        [
            SensorMetricCatalog.CpuTemperaturePackage,
            SensorMetricCatalog.MotherboardTemperaturePrimary,
            SensorMetricCatalog.FanCpuRpm,
            SensorMetricCatalog.FanAioPumpRpm
        ];

        // Tick 1 at t=1000ms: all subscribed hardware updates once.
        ProviderSampleSnapshot s1 = provider.ReadSamples(metrics, 1000);
        Assert.Equal(1, cpu.UpdateCount);
        Assert.Equal(1, mobo.UpdateCount);
        Assert.Equal(1, superIo.UpdateCount);
        Assert.Equal(1, cooler.UpdateCount);
        Assert.Equal(39.0, s1.Samples.Single(s => s.MetricId == SensorMetricCatalog.MotherboardTemperaturePrimary).Value);
        Assert.Equal(0, provider.LastMaxSampleAgeMs);

        // Tick 2 at t=2000ms (+1000ms): CPU updates, slow nodes MUST skip Update() while still returning cached values.
        ProviderSampleSnapshot s2 = provider.ReadSamples(metrics, 2000);
        Assert.Equal(2, cpu.UpdateCount);
        Assert.Equal(1, mobo.UpdateCount);
        Assert.Equal(1, superIo.UpdateCount);
        Assert.Equal(1, cooler.UpdateCount);
        Assert.Equal(39.0, s2.Samples.Single(s => s.MetricId == SensorMetricCatalog.MotherboardTemperaturePrimary).Value);
        Assert.Equal(1000, provider.LastMaxSampleAgeMs);

        // Tick 3 at t=3999ms (+2999ms): still below 3000ms threshold -> slow nodes still skipped.
        _ = provider.ReadSamples(metrics, 3999);
        Assert.Equal(3, cpu.UpdateCount);
        Assert.Equal(1, mobo.UpdateCount);
        Assert.Equal(1, superIo.UpdateCount);
        Assert.Equal(1, cooler.UpdateCount);
        Assert.Equal(2999, provider.LastMaxSampleAgeMs);

        // Tick 4 at t=4000ms (+3000ms): threshold reached -> slow nodes refresh once!
        _ = provider.ReadSamples(metrics, 4000);
        Assert.Equal(4, cpu.UpdateCount);
        Assert.Equal(2, mobo.UpdateCount);
        Assert.Equal(2, superIo.UpdateCount);
        Assert.Equal(2, cooler.UpdateCount);
        Assert.Equal(0, provider.LastMaxSampleAgeMs);
    }

    [Fact]
    public void SubsystemPruning_SkipsHardwareUpdate_ForUnsubscribedSubsystemsAndActiveSubsystemsPolicy()
    {
        FakeLhmHardware cpu = new("Test CPU", "/cpu/0", HardwareType.Cpu,
            [new FakeLhmSensor("CPU Package", "/cpu/0/temperature/0", SensorType.Temperature, 50.0f)]);
        FakeLhmHardware mobo = new("Test Board", "/lpc/0", HardwareType.Motherboard,
            [new FakeLhmSensor("Motherboard", "/lpc/0/temperature/0", SensorType.Temperature, 36.0f)]);
        FakeLhmHardware gpu = new("NVIDIA GeForce RTX 4080", "/gpu-nvidia/0", HardwareType.GpuNvidia,
            [new FakeLhmSensor("GPU Core", "/gpu-nvidia/0/temperature/0", SensorType.Temperature, 45.0f)],
            deviceId: @"PCI\VEN_10DE&DEV_2704\4&1");
        FakeLhmHardware cooler = new("NZXT Kraken", "/cooler/0", HardwareType.Cooler,
            [new FakeLhmSensor("AIO Pump", "/cooler/0/fan/0", SensorType.Fan, 2300.0f)]);

        FakeGpuPowerProbe powerProbe = new(new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [@"PCI\VEN_10DE&DEV_2704\4&1"] = "D0"
        });

        using LibreHardwareMonitorReader reader = new(
            sessionFactory: () => new FakeLhmSession([cpu, mobo, gpu, cooler]),
            gpuPowerStateProbe: powerProbe);
        using LhmSensorProvider provider = new(
            new PawnIoDetector(new FakePawnIoBackend(installed: true)),
            reader,
            hasElevatedDriverPrivilege: () => true);

        // Only subscribe to CPU package temp -> GPU, Motherboard, Cooler MUST skip Update().
        ProviderSampleSnapshot snap = provider.ReadSamples([SensorMetricCatalog.CpuTemperaturePackage], 1000);
        Assert.Equal(50.0, snap.Samples.Single().Value);
        Assert.Equal(1, cpu.UpdateCount);
        Assert.Equal(0, mobo.UpdateCount);
        Assert.Equal(0, gpu.UpdateCount);
        Assert.Equal(0, cooler.UpdateCount);

        // Explicit ActiveSubsystems = ["cpu"] prunes GPU even when gpu.temperature.core is requested.
        provider.ApplyProbePolicy(new SensorProbePolicyDto(ActiveSubsystems: ["cpu"]));
        _ = provider.ReadSamples([SensorMetricCatalog.CpuTemperaturePackage, SensorMetricCatalog.GpuTemperatureCore], 2000);
        Assert.Equal(2, cpu.UpdateCount);
        Assert.Equal(0, gpu.UpdateCount);
        Assert.Equal(0, mobo.UpdateCount);
        Assert.Equal(0, cooler.UpdateCount);
    }

    [Fact]
    public void GpuD3SleepGuard_SkipsDiscreteGpuUpdateWhenSleeping_AllowsWhenWakeEnabled_AndWarmsIntelIgpu()
    {
        // Verify pure CM_POWER_DATA decoder across all power states.
        byte[] MakePowerData(int state)
        {
            byte[] buf = new byte[56];
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0, 4), 56);
            BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(4, 4), state);
            return buf;
        }
        Assert.Equal("D0", GpuPowerStateProbe.DecodePowerDataBuffer(MakePowerData(1)));
        Assert.Equal("D1", GpuPowerStateProbe.DecodePowerDataBuffer(MakePowerData(2)));
        Assert.Equal("D2", GpuPowerStateProbe.DecodePowerDataBuffer(MakePowerData(3)));
        Assert.Equal("D3", GpuPowerStateProbe.DecodePowerDataBuffer(MakePowerData(4)));
        Assert.Equal("Unknown", GpuPowerStateProbe.DecodePowerDataBuffer(MakePowerData(0)));
        Assert.Equal("Unknown", GpuPowerStateProbe.DecodePowerDataBuffer(new byte[4]));

        const string dgpuPnp = @"PCI\VEN_10DE&DEV_2820&SUBSYS_12341043\4&abc";
        const string igpuPnp = @"PCI\VEN_8086&DEV_A780&SUBSYS_12341043\3&def";

        FakeLhmHardware dgpu = new(
            "NVIDIA GeForce RTX 4070 Laptop GPU",
            "/gpu-nvidia/0",
            HardwareType.GpuNvidia,
            [new FakeLhmSensor("GPU Core", "/gpu-nvidia/0/temperature/0", SensorType.Temperature, 67.5f)],
            deviceId: dgpuPnp);

        // Intel iGPU initially has only Temperature (no Load sensor), simulating LHM lazy Load activation.
        FakeLhmHardware intelIgpu = new(
            "Intel(R) Iris(R) Xe Graphics",
            "/gpu-intel/0",
            HardwareType.GpuIntel,
            [new FakeLhmSensor("GPU Package", "/gpu-intel/0/temperature/0", SensorType.Temperature, 44.0f)],
            deviceId: igpuPnp,
            onUpdate: hw =>
            {
                if (!hw.MutableSensors.Any(s => s.SensorType == SensorType.Load))
                {
                    hw.MutableSensors.Add(new FakeLhmSensor("D3D 3D", "/gpu-intel/0/load/0", SensorType.Load, 12.0f, TimeSpan.FromHours(24)));
                }
            });

        FakeGpuPowerProbe powerProbe = new(new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [dgpuPnp] = "D3",
            [igpuPnp] = "D0"
        });

        using LibreHardwareMonitorReader reader = new(
            sessionFactory: () => new FakeLhmSession([dgpu, intelIgpu]),
            gpuPowerStateProbe: powerProbe);
        using LhmSensorProvider provider = new(
            new PawnIoDetector(new FakePawnIoBackend(installed: true)),
            reader,
            hasElevatedDriverPrivilege: () => true);

        // 1. AllowWakeDiscreteGpu = false (default): dGPU in D3 MUST skip hardware.Update(), emit PowerState="D3" & SkippedSleepingDevice.
        //    Intel iGPU MUST have been warmed up once on Open() so Load sensor is activated with ValuesTimeWindow == Zero.
        ProviderSampleSnapshot sleepingSnap = provider.ReadSamples([SensorMetricCatalog.GpuTemperatureCore], 10_000);
        Assert.Equal(0, dgpu.UpdateCount);
        Assert.Equal(1, reader.GpuWarmupCount);
        Assert.Contains(intelIgpu.MutableSensors, s => s.SensorType == SensorType.Load && s.ValuesTimeWindow == TimeSpan.Zero);

        DeviceDescriptor dgpuDesc = sleepingSnap.Devices.Single(d => d.Name.Contains("RTX 4070"));
        Assert.Equal("D3", dgpuDesc.PowerState);
        Assert.True(dgpuDesc.IsDiscrete);

        MetricSample dgpuSample = sleepingSnap.Samples.Single(s => s.DeviceId == dgpuDesc.DeviceId);
        Assert.Null(dgpuSample.Value);
        Assert.Equal(SampleQuality.Missing, dgpuSample.Quality);
        Assert.Equal(MetricAvailability.SkippedSleepingDevice, dgpuSample.Availability);

        // 2. AllowWakeDiscreteGpu = true: dGPU polling is permitted and reads real temperature.
        provider.ApplyProbePolicy(new SensorProbePolicyDto(AllowWakeDiscreteGpu: true));
        powerProbe.SetState(dgpuPnp, "D0");
        ProviderSampleSnapshot awakeSnap = provider.ReadSamples([SensorMetricCatalog.GpuTemperatureCore], 11_000);
        Assert.Equal(1, dgpu.UpdateCount);

        DeviceDescriptor awakeDesc = awakeSnap.Devices.Single(d => d.Name.Contains("RTX 4070"));
        Assert.Equal("D0", awakeDesc.PowerState);
        MetricSample awakeSample = awakeSnap.Samples.Single(s => s.DeviceId == awakeDesc.DeviceId);
        Assert.Equal(67.5, awakeSample.Value);
        Assert.Equal(MetricAvailability.Available, awakeSample.Availability);
    }

    [Fact]
    public void ControllerPreConstructionGate_SetsFlagBeforeOpen_TriggersRebuild_AndExcludesDapLink()
    {
        List<(bool ControllerFlagAtOpen, FakeLhmSession Session)> openLog = [];
        FakeLhmHardware? lastDapLink = null;
        FakeLhmHardware? lastKraken = null;

        FakeLhmSession BuildSession()
        {
            FakeLhmHardware cpu = new("Test CPU", "/cpu/0", HardwareType.Cpu,
                [new FakeLhmSensor("CPU Package", "/cpu/0/temperature/0", SensorType.Temperature, 52.0f)]);
            FakeLhmHardware dapLink = new("ARM DAPLink CMSIS-DAP", "/hid/0d28/0", HardwareType.Cooler,
                [new FakeLhmSensor("Debug Fan", "/hid/0d28/0/fan/0", SensorType.Fan, 1500.0f)]);
            FakeLhmHardware kraken = new("NZXT Kraken X73", "/nzxt/kraken/0", HardwareType.Cooler,
                [new FakeLhmSensor("AIO Pump", "/nzxt/kraken/0/fan/0", SensorType.Fan, 2600.0f)]);

            lastDapLink = dapLink;
            lastKraken = kraken;

            FakeLhmSession session = new([cpu, dapLink, kraken], onOpen: s =>
            {
                openLog.Add((s.IsControllerEnabled, s));
            });
            return session;
        }

        using LibreHardwareMonitorReader reader = new(
            sessionFactory: BuildSession,
            gpuPowerStateProbe: new FakeGpuPowerProbe());
        using LhmSensorProvider provider = new(
            new PawnIoDetector(new FakePawnIoBackend(installed: true)),
            reader,
            hasElevatedDriverPrivilege: () => true);

        // 1. Default Auto mode + CPU-only metric -> IsControllerEnabled MUST be false BEFORE Open().
        _ = provider.ReadSamples([SensorMetricCatalog.CpuTemperaturePackage], 1000);
        Assert.Single(openLog);
        Assert.False(openLog[0].ControllerFlagAtOpen);
        Assert.False(provider.IsControllerEnabled);

        // 2. Auto mode + fan/pump metric -> triggers controlled rebuild with IsControllerEnabled == true BEFORE Open().
        //    DAPLink / CMSIS-DAP / 0d28 MUST skip Update() while NZXT Kraken updates normally.
        ProviderSampleSnapshot fanSnap = provider.ReadSamples([SensorMetricCatalog.FanAioPumpRpm], 2000);
        Assert.Equal(2, openLog.Count);
        Assert.True(openLog[1].ControllerFlagAtOpen);
        Assert.True(provider.IsControllerEnabled);
        Assert.Equal(1, provider.RebuildCount);
        Assert.Equal(0, lastDapLink!.UpdateCount);
        Assert.Equal(1, lastKraken!.UpdateCount);
        Assert.Equal(2600.0, fanSnap.Samples.Single().Value);

        // 3. Switch ControllerProbeMode = Off -> triggers controlled rebuild with IsControllerEnabled == false BEFORE Open().
        provider.ApplyProbePolicy(new SensorProbePolicyDto(ControllerProbeMode: "Off"));
        Assert.Equal(3, openLog.Count);
        Assert.False(openLog[2].ControllerFlagAtOpen);
        Assert.False(provider.IsControllerEnabled);
        Assert.Equal(2, provider.RebuildCount);

        // Even requesting fan metrics under Off mode keeps IsControllerEnabled == false!
        _ = provider.ReadSamples([SensorMetricCatalog.FanAioPumpRpm], 6000);
        Assert.Equal(3, openLog.Count);
        Assert.False(provider.IsControllerEnabled);

        // 4. Switch ControllerProbeMode = On -> rebuilds with IsControllerEnabled == true even with CPU-only metrics.
        provider.ApplyProbePolicy(new SensorProbePolicyDto(ControllerProbeMode: "On"));
        Assert.Equal(4, openLog.Count);
        Assert.True(openLog[3].ControllerFlagAtOpen);
        Assert.True(provider.IsControllerEnabled);
    }

    [Fact]
    public void MotherboardTemperature_Applies15To68Window_0To95Fallback_95HardCap_AndPreferredOverride()
    {
        // Case 1: Floating probe 118 C ignored, prefers max inside 15-68 C (61 C) over 79 C.
        RawHardwareSensorReading[] mixedProbes =
        [
            new(HardwareType.SuperIO, "Nuvoton NCT6798D", "/lpc/0", SensorType.Temperature, "Temperature #1", 42.0f, SensorIdentifier: "/lpc/0/temperature/0"),
            new(HardwareType.SuperIO, "Nuvoton NCT6798D", "/lpc/0", SensorType.Temperature, "Temperature #2", 61.0f, SensorIdentifier: "/lpc/0/temperature/1"),
            new(HardwareType.SuperIO, "Nuvoton NCT6798D", "/lpc/0", SensorType.Temperature, "Temperature #3", 79.0f, SensorIdentifier: "/lpc/0/temperature/2"),
            new(HardwareType.SuperIO, "Nuvoton NCT6798D", "/lpc/0", SensorType.Temperature, "Temperature #5", 118.0f, SensorIdentifier: "/lpc/0/temperature/4")
        ];

        MetricSample safePick = LhmSensorProvider.ResolveMotherboardPrimaryTemperature(mixedProbes, null, 1000, hasElevatedPrivilege: true);
        Assert.Equal(61.0, safePick.Value);

        // Case 2: PreferredSensors["mobo.temp"] overrides auto selection directly.
        Dictionary<string, string> manualPref = new() { ["mobo.temp"] = "/lpc/0/temperature/2" };
        MetricSample manualPick = LhmSensorProvider.ResolveMotherboardPrimaryTemperature(mixedProbes, manualPref, 1000, hasElevatedPrivilege: true);
        Assert.Equal(79.0, manualPick.Value);

        // Case 3: No probe in 15-68 C -> falls back to max in (0, 95] C (84 C), still rejecting 112 C.
        RawHardwareSensorReading[] hotProbes =
        [
            new(HardwareType.SuperIO, "Nuvoton", "/lpc/0", SensorType.Temperature, "Temperature #1", 72.0f),
            new(HardwareType.SuperIO, "Nuvoton", "/lpc/0", SensorType.Temperature, "Temperature #2", 84.0f),
            new(HardwareType.SuperIO, "Nuvoton", "/lpc/0", SensorType.Temperature, "Temperature #5", 112.0f)
        ];
        MetricSample fallbackPick = LhmSensorProvider.ResolveMotherboardPrimaryTemperature(hotProbes, null, 1000, hasElevatedPrivilege: true);
        Assert.Equal(84.0, fallbackPick.Value);

        // Case 4: Only bogus > 95 C floating probes -> Unavailable (never emits 100+ C).
        RawHardwareSensorReading[] bogusOnly =
        [
            new(HardwareType.SuperIO, "Nuvoton", "/lpc/0", SensorType.Temperature, "Motherboard", 125.0f),
            new(HardwareType.SuperIO, "Nuvoton", "/lpc/0", SensorType.Temperature, "Temperature #5", 104.0f)
        ];
        MetricSample rejected = LhmSensorProvider.ResolveMotherboardPrimaryTemperature(bogusOnly, null, 1000, hasElevatedPrivilege: true);
        Assert.Null(rejected.Value);
        Assert.Equal(MetricAvailability.Unavailable, rejected.Availability);
    }

    [Fact]
    public void FanResolution_Filters200RpmNoise_ExcludesBlacklistedHardware_UsesPumpHeuristicAndPreferredSensors()
    {
        RawHardwareSensorReading[] readings =
        [
            // Blacklisted hardware types (must be ignored)
            new(HardwareType.GpuNvidia, "RTX 4080", "/gpu-nvidia/0", SensorType.Fan, "GPU Fan", 1800.0f, SensorIdentifier: "/gpu/0/fan/0"),
            new(HardwareType.Cpu, "CPU", "/cpu/0", SensorType.Fan, "CPU Fan", 1900.0f, SensorIdentifier: "/cpu/0/fan/0"),
            // Stopped / empty headers <= 200 RPM (must NOT steal CPU fan slot!)
            new(HardwareType.SuperIO, "Nuvoton", "/lpc/0", SensorType.Fan, "CPU Fan", 0.0f, SensorIdentifier: "/lpc/0/fan/0"),
            new(HardwareType.SuperIO, "Nuvoton", "/lpc/0", SensorType.Fan, "Fan #1", 195.0f, SensorIdentifier: "/lpc/0/fan/1"),
            // Real active fans (> 200 RPM)
            new(HardwareType.SuperIO, "Nuvoton", "/lpc/0", SensorType.Fan, "CPU OPT", 1320.0f, SensorIdentifier: "/lpc/0/fan/2"),
            new(HardwareType.SuperIO, "Nuvoton", "/lpc/0", SensorType.Fan, "Fan #4", 3450.0f, SensorIdentifier: "/lpc/0/fan/3"), // unnamed >3000 RPM pump heuristic
            new(HardwareType.SuperIO, "Nuvoton", "/lpc/0", SensorType.Fan, "Rear Exhaust", 980.0f, SensorIdentifier: "/lpc/0/fan/4"),
            new(HardwareType.SuperIO, "Nuvoton", "/lpc/0", SensorType.Fan, "Fan #6", 750.0f, SensorIdentifier: "/lpc/0/fan/5")
        ];

        FanResolution autoRes = LhmSensorProvider.ResolveFans(readings, preferredSensors: null);
        Assert.Equal(1320.0f, autoRes.CpuFan?.Value);
        Assert.Equal(3450.0f, autoRes.PumpFan?.Value);
        Assert.Equal(980.0f, autoRes.CaseFan?.Value); // Rear prioritized over lowest leftover

        // PreferredSensors overrides (using fan.cpu.rpm / fan.pump.rpm / fan.case.rpm keys)
        Dictionary<string, string> preferred = new()
        {
            ["fan.cpu.rpm"] = "/lpc/0/fan/4",
            ["fan.pump.rpm"] = "/lpc/0/fan/2",
            ["fan.case.rpm"] = "/lpc/0/fan/5"
        };
        FanResolution manualRes = LhmSensorProvider.ResolveFans(readings, preferred);
        Assert.Equal(980.0f, manualRes.CpuFan?.Value);
        Assert.Equal(1320.0f, manualRes.PumpFan?.Value);
        Assert.Equal(750.0f, manualRes.CaseFan?.Value);

        // Fallback lowest-RPM case fan when no Rear/Chassis/Sys/Case keyword matches
        RawHardwareSensorReading[] unnamedFans =
        [
            new(HardwareType.SuperIO, "Nuvoton", "/lpc/0", SensorType.Fan, "CPU Fan", 1400.0f),
            new(HardwareType.SuperIO, "Nuvoton", "/lpc/0", SensorType.Fan, "Fan #2", 1100.0f),
            new(HardwareType.SuperIO, "Nuvoton", "/lpc/0", SensorType.Fan, "Fan #3", 780.0f)
        ];
        FanResolution fallbackRes = LhmSensorProvider.ResolveFans(unnamedFans, null);
        Assert.Equal(1400.0f, fallbackRes.CpuFan?.Value);
        Assert.Null(fallbackRes.PumpFan);
        Assert.Equal(780.0f, fallbackRes.CaseFan?.Value);
    }

    [Fact]
    public void CpuClockLhm_FiltersSleepingCoresBelow400Mhz_AndCorrectsAmdZen5BusSpeedScale()
    {
        // Case 1: Standard CPU with sleeping cores <= 400 MHz filtered out.
        RawHardwareSensorReading[] normalClocks =
        [
            new(HardwareType.Cpu, "Intel Core i9", "/cpu/0", SensorType.Clock, "Bus Speed", 100.0f),
            new(HardwareType.Cpu, "Intel Core i9", "/cpu/0", SensorType.Clock, "Core #1", 250.0f),
            new(HardwareType.Cpu, "Intel Core i9", "/cpu/0", SensorType.Clock, "Core #2", 400.0f),
            new(HardwareType.Cpu, "Intel Core i9", "/cpu/0", SensorType.Clock, "Core #3", 4600.0f),
            new(HardwareType.Cpu, "Intel Core i9", "/cpu/0", SensorType.Clock, "Core #4", 5000.0f)
        ];
        MetricSample normal = LhmSensorProvider.ResolveCpuClockLhm(normalClocks, 1000, hasElevatedPrivilege: true);
        Assert.Equal(MetricAvailability.Available, normal.Availability);
        Assert.Equal("MHz", normal.Unit);
        Assert.Equal(4800.0, normal.Value);

        // Case 2: AMD Zen 5 bus speed reads 12.5 MHz -> factor = 100 / 12.5 = 8.0x.
        // Core #1 (40 * 8 = 320 MHz <= 400 filtered), Core #2 (625 * 8 = 5000 MHz), Core #3 (650 * 8 = 5200 MHz) -> avg 5100 MHz.
        RawHardwareSensorReading[] zen5Clocks =
        [
            new(HardwareType.Cpu, "AMD Ryzen 9 9950X", "/amdcpu/0", SensorType.Clock, "Bus Speed", 12.5f),
            new(HardwareType.Cpu, "AMD Ryzen 9 9950X", "/amdcpu/0", SensorType.Clock, "Core #1", 40.0f),
            new(HardwareType.Cpu, "AMD Ryzen 9 9950X", "/amdcpu/0", SensorType.Clock, "Core #2", 625.0f),
            new(HardwareType.Cpu, "AMD Ryzen 9 9950X", "/amdcpu/0", SensorType.Clock, "Core #3", 650.0f)
        ];
        MetricSample zen5 = LhmSensorProvider.ResolveCpuClockLhm(zen5Clocks, 2000, hasElevatedPrivilege: true);
        Assert.Equal(MetricAvailability.Available, zen5.Availability);
        Assert.Equal(5100.0, zen5.Value);
    }

    [Fact]
    public void CpuVoltageResolver_ClassifiesAll5Buckets_EnforcesPriority_DeterministicMaxCore_VidReason_AndMoboPullUp()
    {
        // Verify 5-category classification.
        Assert.Equal(CpuVoltageSourceKind.MeasuredCoreRail, CpuVoltageResolver.Classify(CpuVoltageHardwareLevel.Cpu, "CPU Core", out var g1));
        Assert.Equal(CpuVoltageGranularity.Rail, g1);

        Assert.Equal(CpuVoltageSourceKind.MeasuredCoreRail, CpuVoltageResolver.Classify(CpuVoltageHardwareLevel.Cpu, "CPU Core #3", out var g2));
        Assert.Equal(CpuVoltageGranularity.PerCore, g2);

        Assert.Equal(CpuVoltageSourceKind.MotherboardVcore, CpuVoltageResolver.Classify(CpuVoltageHardwareLevel.SuperIO, "Vcore", out _));
        Assert.Equal(CpuVoltageSourceKind.RequestedVid, CpuVoltageResolver.Classify(CpuVoltageHardwareLevel.Cpu, "Core #1 VID", out var g3));
        Assert.Equal(CpuVoltageGranularity.PerCore, g3);
        Assert.Equal(CpuVoltageSourceKind.RequestedVid, CpuVoltageResolver.Classify(CpuVoltageHardwareLevel.Cpu, "Core (SVI2 TFN)", out _));
        Assert.Equal(CpuVoltageSourceKind.Ambiguous, CpuVoltageResolver.Classify(CpuVoltageHardwareLevel.Cpu, "CPU", out _));
        Assert.Equal(CpuVoltageSourceKind.Excluded, CpuVoltageResolver.Classify(CpuVoltageHardwareLevel.Cpu, "SoC (SVI2 TFN)", out _));
        Assert.Equal(CpuVoltageSourceKind.Excluded, CpuVoltageResolver.Classify(CpuVoltageHardwareLevel.SuperIO, "VCCSA", out _));
        Assert.Equal(CpuVoltageSourceKind.Excluded, CpuVoltageResolver.Classify(CpuVoltageHardwareLevel.SuperIO, "VIN2", out _));
        Assert.Equal(CpuVoltageSourceKind.Excluded, CpuVoltageResolver.Classify(CpuVoltageHardwareLevel.SuperIO, "DIMM", out _));
        Assert.Equal(CpuVoltageSourceKind.Excluded, CpuVoltageResolver.Classify(CpuVoltageHardwareLevel.Other, "CPU Core", out _));

        CpuVoltageResolver resolver = new();

        // 1. Priority: MeasuredCoreRail > MotherboardVcore > RequestedVid, independent of list order.
        CpuVoltageCandidate[] mixed =
        [
            new("Core #1 VID", "/amdcpu/0/voltage/1", "/amdcpu/0", "CPU", CpuVoltageHardwareLevel.Cpu, 1.38),
            new("Vcore", "/lpc/0/voltage/0", "/lpc/0", "SuperIO", CpuVoltageHardwareLevel.SuperIO, 1.26),
            new("CPU Core", "/intelcpu/0/voltage/0", "/intelcpu/0", "CPU", CpuVoltageHardwareLevel.Cpu, 1.22),
            new("SoC (SVI2 TFN)", "/amdcpu/0/voltage/9", "/amdcpu/0", "CPU", CpuVoltageHardwareLevel.Cpu, 1.15)
        ];
        CpuVoltageResolution r1 = resolver.Resolve(new CpuVoltageQuery(mixed, Generation: 1));
        Assert.Equal(CpuVoltageSourceKind.MeasuredCoreRail, r1.SourceKind);
        Assert.Equal(1.22, r1.Value);

        // Without MeasuredCoreRail -> MotherboardVcore beats RequestedVid.
        CpuVoltageResolution r2 = resolver.Resolve(new CpuVoltageQuery(mixed.Where(c => c.SensorName != "CPU Core").ToArray(), Generation: 2));
        Assert.Equal(CpuVoltageSourceKind.MotherboardVcore, r2.SourceKind);
        Assert.Equal(1.26, r2.Value);
        Assert.True(r2.NeedsMotherboardSlowScan);

        // Multi-core VID picks highest core deterministically and marks IsReferenceOnly.
        CpuVoltageCandidate[] vidCores =
        [
            new("Core #2 VID", "/amdcpu/0/voltage/2", "/amdcpu/0", "Ryzen", CpuVoltageHardwareLevel.Cpu, 1.31),
            new("Core #1 VID", "/amdcpu/0/voltage/1", "/amdcpu/0", "Ryzen", CpuVoltageHardwareLevel.Cpu, 1.39),
            new("Core #3 VID", "/amdcpu/0/voltage/3", "/amdcpu/0", "Ryzen", CpuVoltageHardwareLevel.Cpu, 1.28)
        ];
        CpuVoltageResolution r3 = resolver.Resolve(new CpuVoltageQuery(vidCores, Generation: 3));
        Assert.Equal(CpuVoltageSourceKind.RequestedVid, r3.SourceKind);
        Assert.True(r3.IsReferenceOnly);
        Assert.Equal(1.39, r3.Value);

        // Ambiguous-only candidates must NEVER be auto-selected.
        CpuVoltageResolution rAmbig = resolver.Resolve(new CpuVoltageQuery(
            [new("CPU", "/cpu/0/voltage/0", "/cpu/0", "CPU", CpuVoltageHardwareLevel.Cpu, 1.20)],
            Generation: 4));
        Assert.False(rAmbig.IsAvailable);
        Assert.Null(rAmbig.Value);

        // 2. End-to-end LhmSensorProvider: VID sets Reason == "reference:cpu_vid", and selecting motherboard Vcore pulls up motherboard 3s slow scan!
        FakeLhmHardware cpuHw = new("AMD Ryzen 9", "/amdcpu/0", HardwareType.Cpu,
        [
            new FakeLhmSensor("Core #1 VID", "/amdcpu/0/voltage/1", SensorType.Voltage, 1.325f),
            new FakeLhmSensor("Core #2 VID", "/amdcpu/0/voltage/2", SensorType.Voltage, 1.385f)
        ]);
        FakeLhmHardware moboHw = new("ASUS X670E", "/lpc/0", HardwareType.Motherboard,
        [
            new FakeLhmSensor("Vcore", "/lpc/0/voltage/0", SensorType.Voltage, 1.248f)
        ]);

        using LibreHardwareMonitorReader reader = new(
            sessionFactory: () => new FakeLhmSession([cpuHw, moboHw]),
            gpuPowerStateProbe: new FakeGpuPowerProbe());
        using LhmSensorProvider provider = new(
            new PawnIoDetector(new FakePawnIoBackend(installed: true)),
            reader,
            hasElevatedDriverPrivilege: () => true);

        // Restrict to CPU only first to verify VID emits "reference:cpu_vid"
        provider.ApplyProbePolicy(new SensorProbePolicyDto(
            PreferredSensors: new Dictionary<string, string> { ["cpu.voltage"] = "/amdcpu/0/voltage/2" },
            ActiveSubsystems: ["cpu"]));
        ProviderSampleSnapshot vidSnap = provider.ReadSamples([SensorMetricCatalog.CpuVoltage], 1000);
        MetricSample vidSample = vidSnap.Samples.Single();
        Assert.Equal(1.385, vidSample.Value);
        Assert.Equal(CpuVoltageResolver.ReferenceCpuVidReason, vidSample.Reason);

        // Switch PreferredSensors["cpu.voltage"] to Motherboard Vcore -> automatically pulls up Motherboard slow scan!
        provider.ApplyProbePolicy(new SensorProbePolicyDto(
            PreferredSensors: new Dictionary<string, string> { ["cpu.voltage"] = "/lpc/0/voltage/0" },
            ActiveSubsystems: ["cpu"]));
        ProviderSampleSnapshot vcoreSnap = provider.ReadSamples([SensorMetricCatalog.CpuVoltage], 2000);
        MetricSample vcoreSample = vcoreSnap.Samples.Single();
        Assert.Equal(1.248, vcoreSample.Value);
        Assert.Null(vcoreSample.Reason);
        Assert.True(moboHw.UpdateCount >= 1);
        Assert.True(provider.CpuVoltageNeedsMotherboardSlowScan);
    }

    [Fact]
    public void PawnIoDetector_ChecksMinimum2200_AndDetectsLegacyBelow2100OverwriteConflict()
    {
        PawnIoDetectionResult supported = new PawnIoDetector(new FakePawnIoBackend(installed: true, version: "2.2.0.0")).Detect();
        Assert.True(supported.DriverInstalled);
        Assert.True(supported.VersionSupported);
        Assert.False(supported.LegacyUpgradeConflict);
        Assert.Equal("OK", supported.StatusCode);
        Assert.Equal("2.2.0.0", supported.DriverVersion);

        PawnIoDetectionResult newer = new PawnIoDetector(new FakePawnIoBackend(installed: true, version: "2.3.1.0")).Detect();
        Assert.True(newer.VersionSupported);
        Assert.False(newer.LegacyUpgradeConflict);
        Assert.Equal("OK", newer.StatusCode);

        // 2.1.5.0: below 2.2.0.0 (unsupported), but >= 2.1.0.0 (no legacy overwrite conflict)
        PawnIoDetectionResult outdated = new PawnIoDetector(new FakePawnIoBackend(installed: true, version: "2.1.5.0")).Detect();
        Assert.True(outdated.DriverInstalled);
        Assert.False(outdated.VersionSupported);
        Assert.False(outdated.LegacyUpgradeConflict);
        Assert.Equal(PawnIoDetector.StatusCodeVersionUnsupported, outdated.StatusCode);
        Assert.Equal("UPGRADE_PAWNIO_TO_SUPPORTED_VERSION", outdated.Guidance.RecommendedActionCode);

        // 2.0.4.0: below 2.1.0.0 -> legacy overwrite conflict requiring clean uninstall before upgrade
        PawnIoDetectionResult legacy = new PawnIoDetector(new FakePawnIoBackend(installed: true, version: "2.0.4.0")).Detect();
        Assert.True(legacy.DriverInstalled);
        Assert.False(legacy.VersionSupported);
        Assert.True(legacy.LegacyUpgradeConflict);
        Assert.Equal(PawnIoDetector.StatusCodeLegacyUpgradeConflict, legacy.StatusCode);
        Assert.Equal("UNINSTALL_LEGACY_PAWNIO_BEFORE_UPGRADE", legacy.Guidance.RecommendedActionCode);
        Assert.True(legacy.Guidance.RebootRequired);
        Assert.Contains("Keep Core Isolation, HVCI", legacy.Guidance.SecurityNote);
    }

    [Fact]
    public void SelfHealingRebuild_RebuildsComputerAfter3ConsecutiveUpdateExceptions_WithBoundedCooldown()
    {
        int sessionIdx = 0;
        FakeLhmSession BuildSession()
        {
            int id = ++sessionIdx;
            FakeLhmHardware cpu = new(
                "Test CPU",
                "/cpu/0",
                HardwareType.Cpu,
                [new FakeLhmSensor("CPU Package", "/cpu/0/temperature/0", SensorType.Temperature, 58.0f)],
                onUpdate: _ =>
                {
                    if (id == 1)
                    {
                        throw new InvalidOperationException("Simulated transient bus hang");
                    }
                });
            return new FakeLhmSession([cpu]);
        }

        using LibreHardwareMonitorReader reader = new(
            sessionFactory: BuildSession,
            gpuPowerStateProbe: new FakeGpuPowerProbe(),
            consecutiveFailureRebuildThreshold: 3,
            minAutoRebuildIntervalMs: 5000);
        using LhmSensorProvider provider = new(
            new PawnIoDetector(new FakePawnIoBackend(installed: true)),
            reader,
            hasElevatedDriverPrivilege: () => true);

        // Failures 1 and 2: below threshold -> no rebuild yet.
        _ = provider.ReadSamples([SensorMetricCatalog.CpuTemperaturePackage], 1000);
        Assert.Equal(0, provider.RebuildCount);
        _ = provider.ReadSamples([SensorMetricCatalog.CpuTemperaturePackage], 2000);
        Assert.Equal(0, provider.RebuildCount);

        // Failure 3: reaches threshold -> triggers bounded rebuild!
        _ = provider.ReadSamples([SensorMetricCatalog.CpuTemperaturePackage], 3000);
        Assert.Equal(1, provider.RebuildCount);

        // Next poll uses the rebuilt session and recovers with valid reading!
        ProviderSampleSnapshot recovered = provider.ReadSamples([SensorMetricCatalog.CpuTemperaturePackage], 4000);
        Assert.Equal(58.0, recovered.Samples.Single().Value);
        Assert.Equal(MetricAvailability.Available, recovered.Samples.Single().Availability);
    }

    [Fact]
    public void CpuVoltageResolver_IsDeterministicAcrossEnumerationOrders_AndCoolerKeywordsPrioritizeAioFans()
    {
        CpuVoltageResolver resolver = new();
        CpuVoltageCandidate railB = new("Vcore", "/lpc/b/voltage/0", "/lpc/b", "Board B", CpuVoltageHardwareLevel.SuperIO, 1.29);
        CpuVoltageCandidate railA = new("Vcore", "/lpc/a/voltage/0", "/lpc/a", "Board A", CpuVoltageHardwareLevel.SuperIO, 1.25);

        CpuVoltageResolution forward = resolver.Resolve(new CpuVoltageQuery([railA, railB], Generation: 1));
        CpuVoltageResolution reversed = resolver.Resolve(new CpuVoltageQuery([railB, railA], Generation: 2));
        Assert.Equal("/lpc/a/voltage/0", forward.SensorIdentifier);
        Assert.Equal("/lpc/a/voltage/0", reversed.SensorIdentifier);

        // Cooler keyword ("Kraken") on non-Cooler HardwareType still gets prioritized as liquid cooler hardware.
        RawHardwareSensorReading[] coolerByName =
        [
            new(HardwareType.SuperIO, "Nuvoton NCT6798D", "/lpc/0", SensorType.Fan, "CPU Fan", 1100.0f),
            new(HardwareType.EmbeddedController, "NZXT Kraken Elite", "/ec/0", SensorType.Fan, "Radiator Fan", 1500.0f),
            new(HardwareType.EmbeddedController, "NZXT Kraken Elite", "/ec/0", SensorType.Fan, "Pump Speed", 2500.0f)
        ];
        FanResolution fanRes = LhmSensorProvider.ResolveFans(coolerByName, null);
        Assert.Equal(1500.0f, fanRes.CpuFan?.Value);
        Assert.Equal(2500.0f, fanRes.PumpFan?.Value);
        Assert.Equal(1100.0f, fanRes.CaseFan?.Value);
    }

    [Fact]
    public void DynamicGpuSessionGuard_BlocksOpenInD3_HealsOnD0_ReleasesOnReturnToD3_AndRespectsActiveSubsystems()
    {
        const string dgpuPnp = @"PCI\VEN_10DE&DEV_2820&SUBSYS_12341043\4&abc";
        const string igpuPnp = @"PCI\VEN_8086&DEV_A780&SUBSYS_12341043\3&def";

        List<(bool GpuFlagAtOpen, FakeLhmSession Session)> openLog = [];
        FakeLhmHardware dgpu = new(
            "NVIDIA GeForce RTX 4070 Laptop GPU",
            "/gpu-nvidia/0",
            HardwareType.GpuNvidia,
            [
                new FakeLhmSensor("GPU Core", "/gpu-nvidia/0/temperature/0", SensorType.Temperature, 68.5f),
                new FakeLhmSensor("GPU Hot Spot", "/gpu-nvidia/0/temperature/1", SensorType.Temperature, 81.0f)
            ],
            deviceId: dgpuPnp);

        FakeLhmHardware intelIgpu = new(
            "Intel(R) Iris(R) Xe Graphics",
            "/gpu-intel/0",
            HardwareType.GpuIntel,
            [new FakeLhmSensor("GPU Package", "/gpu-intel/0/temperature/0", SensorType.Temperature, 45.0f)],
            deviceId: igpuPnp,
            onUpdate: hw =>
            {
                if (!hw.MutableSensors.Any(s => s.SensorType == SensorType.Load))
                {
                    hw.MutableSensors.Add(new FakeLhmSensor("D3D 3D", "/gpu-intel/0/load/0", SensorType.Load, 14.0f, TimeSpan.FromHours(24)));
                }
            });

        FakeLhmHardware cpu = new(
            "Intel Core i7-13700H",
            "/cpu/0",
            HardwareType.Cpu,
            [new FakeLhmSensor("CPU Package", "/cpu/0/temperature/0", SensorType.Temperature, 54.0f)]);

        FakeGpuPowerProbe powerProbe = new();
        powerProbe.RegisterGpu(dgpuPnp, "NVIDIA GeForce RTX 4070 Laptop GPU", isDiscrete: true, powerState: "D3", pciBus: 1, pciDevice: 0, pciFunction: 0);
        powerProbe.RegisterGpu(igpuPnp, "Intel(R) Iris(R) Xe Graphics", isDiscrete: false, powerState: "D0", pciBus: 0, pciDevice: 2, pciFunction: 0);

        FakeLhmSession BuildRealisticSession()
        {
            FakeLhmSession session = new(
                [cpu, dgpu, intelIgpu],
                onOpen: s => openLog.Add((s.IsGpuEnabled, s)),
                respectSubsystemFlags: true);
            return session;
        }

        using LibreHardwareMonitorReader reader = new(
            sessionFactory: BuildRealisticSession,
            gpuPowerStateProbe: powerProbe);
        using LhmSensorProvider provider = new(
            new PawnIoDetector(new FakePawnIoBackend(installed: true)),
            reader,
            hasElevatedDriverPrivilege: () => true);

        string[] requested =
        [
            SensorMetricCatalog.CpuTemperaturePackage,
            SensorMetricCatalog.GpuTemperatureCore,
            SensorMetricCatalog.GpuTemperatureHotspot
        ];

        // 1. Initial D3 state with AllowWakeDiscreteGpu = false -> session opens with IsGpuEnabled == false,
        //    zero GPU Update() calls, and synthesizes SkippedSleepingDevice from InspectPresentGpus().
        ProviderSampleSnapshot d3Initial = provider.ReadSamples(requested, 1_000);
        Assert.Single(openLog);
        Assert.False(openLog[0].GpuFlagAtOpen);
        Assert.False(provider.IsGpuEnabled);
        Assert.Equal(0, dgpu.UpdateCount);

        DeviceDescriptor sleepingDesc = d3Initial.Devices.Single(d => d.Kind == "gpu" && d.IsDiscrete);
        Assert.Contains("RTX 4070", sleepingDesc.Name, StringComparison.Ordinal);
        Assert.Equal("D3", sleepingDesc.PowerState);
        Assert.Equal(1, sleepingDesc.PciBus);

        MetricSample sleepingCore = d3Initial.Samples.Single(s => s.MetricId == SensorMetricCatalog.GpuTemperatureCore && s.DeviceId == sleepingDesc.DeviceId);
        MetricSample sleepingHotspot = d3Initial.Samples.Single(s => s.MetricId == SensorMetricCatalog.GpuTemperatureHotspot && s.DeviceId == sleepingDesc.DeviceId);
        Assert.Equal(MetricAvailability.SkippedSleepingDevice, sleepingCore.Availability);
        Assert.Equal(MetricAvailability.SkippedSleepingDevice, sleepingHotspot.Availability);
        Assert.Null(sleepingCore.Value);

        // 2. Discrete GPU wakes to D0 (e.g. game launched) -> session rebuilds with IsGpuEnabled == true,
        //    warms Intel iGPU with zeroed history window, and reads live core & hotspot temperatures.
        powerProbe.SetState(dgpuPnp, "D0");
        ProviderSampleSnapshot d0Awake = provider.ReadSamples(requested, 2_000);
        Assert.Equal(2, openLog.Count);
        Assert.True(openLog[0].Session.Closed);
        Assert.True(openLog[1].GpuFlagAtOpen);
        Assert.True(provider.IsGpuEnabled);
        Assert.Equal(1, reader.GpuWarmupCount);
        Assert.Contains(intelIgpu.MutableSensors, s => s.SensorType == SensorType.Load && s.ValuesTimeWindow == TimeSpan.Zero);
        Assert.Equal(1, dgpu.UpdateCount);

        DeviceDescriptor awakeDesc = d0Awake.Devices.Single(d => d.Kind == "gpu" && d.IsDiscrete);
        Assert.Equal("D0", awakeDesc.PowerState);
        Assert.Equal(68.5, d0Awake.Samples.Single(s => s.MetricId == SensorMetricCatalog.GpuTemperatureCore && s.DeviceId == awakeDesc.DeviceId).Value);
        Assert.Equal(81.0, d0Awake.Samples.Single(s => s.MetricId == SensorMetricCatalog.GpuTemperatureHotspot && s.DeviceId == awakeDesc.DeviceId).Value);

        // 3. Discrete GPU returns to D3 -> session closes NVAPI/ADL handles and rebuilds with IsGpuEnabled == false,
        //    restoring synthesized SkippedSleepingDevice output without touching dgpu.Update().
        powerProbe.SetState(dgpuPnp, "D3");
        ProviderSampleSnapshot d3Returned = provider.ReadSamples(requested, 3_000);
        Assert.Equal(3, openLog.Count);
        Assert.True(openLog[1].Session.Closed);
        Assert.False(openLog[2].GpuFlagAtOpen);
        Assert.False(provider.IsGpuEnabled);
        Assert.Equal(1, dgpu.UpdateCount);

        DeviceDescriptor returnedDesc = d3Returned.Devices.Single(d => d.Kind == "gpu" && d.IsDiscrete);
        Assert.Equal("D3", returnedDesc.PowerState);
        Assert.Equal(
            MetricAvailability.SkippedSleepingDevice,
            d3Returned.Samples.Single(s => s.MetricId == SensorMetricCatalog.GpuTemperatureCore && s.DeviceId == returnedDesc.DeviceId).Availability);

        // 4. Non-empty ActiveSubsystems without "Gpu" forces IsGpuEnabled == false even when discrete GPU is D0.
        powerProbe.SetState(dgpuPnp, "D0");
        _ = provider.ReadSamples(requested, 4_000);
        Assert.True(provider.IsGpuEnabled);

        provider.ApplyProbePolicy(new SensorProbePolicyDto(ActiveSubsystems: ["Cpu"]));
        Assert.False(provider.IsGpuEnabled);
        Assert.False(openLog[^1].GpuFlagAtOpen);
    }

    [Fact]
    public void DiskProbeMode_AndExcludeUsbStorage_GatesStorageSession_AndPreferredSensorsCoverAllLhmMetrics()
    {
        List<(bool StorageFlagAtOpen, FakeLhmSession Session)> openLog = [];

        FakeLhmHardware cpu = new("AMD Ryzen 9", "/amdcpu/0", HardwareType.Cpu,
        [
            new FakeLhmSensor("Core (Tctl/Tdie)", "/amdcpu/0/temperature/0", SensorType.Temperature, 68.0f),
            new FakeLhmSensor("CCD1 (Tdie)", "/amdcpu/0/temperature/1", SensorType.Temperature, 59.5f),
            new FakeLhmSensor("Package", "/amdcpu/0/power/0", SensorType.Power, 95.0f),
            new FakeLhmSensor("Cores", "/amdcpu/0/power/1", SensorType.Power, 74.2f),
            new FakeLhmSensor("Core #1", "/amdcpu/0/clock/1", SensorType.Clock, 4800.0f),
            new FakeLhmSensor("Core #2", "/amdcpu/0/clock/2", SensorType.Clock, 5250.0f)
        ]);

        FakeLhmHardware mobo = new("ASUS X670E", "/lpc/0", HardwareType.Motherboard,
        [
            new FakeLhmSensor("VRM", "/lpc/0/temperature/0", SensorType.Temperature, 51.0f),
            new FakeLhmSensor("Temperature #4", "/lpc/0/temperature/3", SensorType.Temperature, 56.5f),
            new FakeLhmSensor("Chipset", "/lpc/0/temperature/1", SensorType.Temperature, 48.0f),
            new FakeLhmSensor("Temperature #6", "/lpc/0/temperature/5", SensorType.Temperature, 44.5f)
        ]);

        FakeLhmHardware cooler = new("AquaComputer Quadro", "/cooler/0", HardwareType.Cooler,
        [
            new FakeLhmSensor("Coolant", "/cooler/0/temperature/0", SensorType.Temperature, 31.0f),
            new FakeLhmSensor("Sensor In", "/cooler/0/temperature/1", SensorType.Temperature, 33.4f),
            new FakeLhmSensor("Flow", "/cooler/0/flow/0", SensorType.Flow, 145.0f),
            new FakeLhmSensor("Loop 2", "/cooler/0/flow/1", SensorType.Flow, 182.5f)
        ]);

        FakeLhmHardware gpu = new("NVIDIA GeForce RTX 4080", "/gpu-nvidia/0", HardwareType.GpuNvidia,
        [
            new FakeLhmSensor("GPU Core", "/gpu-nvidia/0/temperature/0", SensorType.Temperature, 60.0f),
            new FakeLhmSensor("GPU Core Alt", "/gpu-nvidia/0/temperature/3", SensorType.Temperature, 61.5f),
            new FakeLhmSensor("GPU Hot Spot", "/gpu-nvidia/0/temperature/1", SensorType.Temperature, 72.0f),
            new FakeLhmSensor("GPU Hot Spot Alt", "/gpu-nvidia/0/temperature/4", SensorType.Temperature, 74.5f),
            new FakeLhmSensor("GPU Memory Junction", "/gpu-nvidia/0/temperature/2", SensorType.Temperature, 66.0f),
            new FakeLhmSensor("GPU Memory Alt", "/gpu-nvidia/0/temperature/5", SensorType.Temperature, 68.0f),
            new FakeLhmSensor("GPU Fan 1", "/gpu-nvidia/0/fan/0", SensorType.Fan, 1350.0f),
            new FakeLhmSensor("GPU Fan 2", "/gpu-nvidia/0/fan/1", SensorType.Fan, 1620.0f)
        ], deviceId: @"PCI\VEN_10DE&DEV_2704\4&1");

        FakeLhmHardware nvme0 = new("Samsung 990 PRO 2TB", "/nvme/0", HardwareType.Storage,
        [
            new FakeLhmSensor("Temperature", "/nvme/0/temperature/0", SensorType.Temperature, 42.0f),
            new FakeLhmSensor("Temperature 2", "/nvme/0/temperature/1", SensorType.Temperature, 47.5f)
        ]);

        FakeLhmHardware usbDisk = new("External USB HDD", "/usb/storage/1", HardwareType.Storage,
        [
            new FakeLhmSensor("Temperature", "/usb/storage/1/temperature/0", SensorType.Temperature, 36.0f)
        ]);
        usbDisk.Properties["BusType"] = "USB";

        FakeGpuPowerProbe powerProbe = new(new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [@"PCI\VEN_10DE&DEV_2704\4&1"] = "D0"
        });

        using LibreHardwareMonitorReader reader = new(
            sessionFactory: () => new FakeLhmSession(
                [cpu, mobo, cooler, gpu, nvme0, usbDisk],
                onOpen: s => openLog.Add((s.IsStorageEnabled, s)),
                respectSubsystemFlags: true),
            gpuPowerStateProbe: powerProbe);
        using LhmSensorProvider provider = new(
            new PawnIoDetector(new FakePawnIoBackend(installed: true)),
            reader,
            hasElevatedDriverPrivilege: () => true);

        // 1. Default policy (CountersOnly / null) keeps IsStorageEnabled == false.
        ProviderSampleSnapshot defaultSnap = provider.ReadSamples(
            [SensorMetricCatalog.CpuTemperaturePackage, SensorMetricCatalog.DiskTemperature],
            1_000);
        Assert.Single(openLog);
        Assert.False(openLog[0].StorageFlagAtOpen);
        Assert.False(provider.IsStorageEnabled);
        Assert.Equal(0, nvme0.UpdateCount);
        Assert.Equal(0, usbDisk.UpdateCount);
        Assert.Equal(
            MetricAvailability.Unavailable,
            defaultSnap.Samples.Single(s => s.MetricId == SensorMetricCatalog.DiskTemperature).Availability);

        // 2. SmartAllowed + ExcludeUsbStorage == true rebuilds with IsStorageEnabled == true,
        //    updates internal NVMe while skipping USB/Removable storage Update(), and honors all PreferredSensors overrides.
        Dictionary<string, string> preferred = new(StringComparer.OrdinalIgnoreCase)
        {
            [SensorMetricCatalog.CpuTemperaturePackage] = "/amdcpu/0/temperature/1",
            [SensorMetricCatalog.CpuPowerPackage] = "/amdcpu/0/power/1",
            [SensorMetricCatalog.CpuClockLhm] = "/amdcpu/0/clock/2",
            [SensorMetricCatalog.MotherboardTemperatureVrm] = "/lpc/0/temperature/3",
            [SensorMetricCatalog.MotherboardTemperatureChipset] = "/lpc/0/temperature/5",
            [SensorMetricCatalog.LiquidTemperatureCoolant] = "/cooler/0/temperature/1",
            [SensorMetricCatalog.LiquidFlowRate] = "/cooler/0/flow/1",
            [SensorMetricCatalog.GpuTemperatureCore] = "/gpu-nvidia/0/temperature/3",
            [SensorMetricCatalog.GpuTemperatureHotspot] = "/gpu-nvidia/0/temperature/4",
            [SensorMetricCatalog.GpuTemperatureMemory] = "/gpu-nvidia/0/temperature/5",
            [SensorMetricCatalog.GpuFanSpeed] = "/gpu-nvidia/0/fan/1",
            [SensorMetricCatalog.DiskTemperature] = "/nvme/0/temperature/1"
        };

        provider.ApplyProbePolicy(new SensorProbePolicyDto(
            ControllerProbeMode: "On",
            PreferredSensors: preferred,
            DiskProbeMode: "SmartAllowed",
            ExcludeUsbStorage: true));

        Assert.True(provider.IsStorageEnabled);
        Assert.True(openLog[^1].StorageFlagAtOpen);

        ProviderSampleSnapshot smartSnap = provider.ReadSamples(preferred.Keys.ToArray(), 5_000);
        Assert.Equal(1, nvme0.UpdateCount);
        Assert.Equal(0, usbDisk.UpdateCount);

        double Val(string id) => smartSnap.Samples.Single(s => s.MetricId == id).Value!.Value;
        Assert.Equal(59.5, Val(SensorMetricCatalog.CpuTemperaturePackage));
        Assert.Equal(74.2, Val(SensorMetricCatalog.CpuPowerPackage));
        Assert.Equal(5250.0, Val(SensorMetricCatalog.CpuClockLhm));
        Assert.Equal(56.5, Val(SensorMetricCatalog.MotherboardTemperatureVrm));
        Assert.Equal(44.5, Val(SensorMetricCatalog.MotherboardTemperatureChipset));
        Assert.Equal(33.4, Val(SensorMetricCatalog.LiquidTemperatureCoolant));
        Assert.Equal(182.5, Val(SensorMetricCatalog.LiquidFlowRate));
        Assert.Equal(61.5, Val(SensorMetricCatalog.GpuTemperatureCore));
        Assert.Equal(74.5, Val(SensorMetricCatalog.GpuTemperatureHotspot));
        Assert.Equal(68.0, Val(SensorMetricCatalog.GpuTemperatureMemory));
        Assert.Equal(1620.0, Val(SensorMetricCatalog.GpuFanSpeed));
        Assert.Equal(47.5, Val(SensorMetricCatalog.DiskTemperature));

        // 3. SmartAllowed when ActiveSubsystems excludes Storage/Disk disables IsStorageEnabled via session rebuild.
        provider.ApplyProbePolicy(new SensorProbePolicyDto(
            ActiveSubsystems: ["Cpu"],
            DiskProbeMode: "SmartAllowed",
            ExcludeUsbStorage: true));
        Assert.False(provider.IsStorageEnabled);
        Assert.False(openLog[^1].StorageFlagAtOpen);
    }

    [Fact]
    public void LhmSensorClassifier_InferIsDiscreteGpu_HandlesIntelArcDiscreteVsIntegrated()
    {
        Assert.True(LhmSensorClassifier.InferIsDiscreteGpu(LibreHardwareMonitor.Hardware.HardwareType.GpuIntel, "Intel(R) Arc(TM) A770 Graphics"));
        Assert.True(LhmSensorClassifier.InferIsDiscreteGpu(LibreHardwareMonitor.Hardware.HardwareType.GpuIntel, "Intel(R) Arc(TM) B580 Graphics"));
        Assert.True(LhmSensorClassifier.InferIsDiscreteGpu(LibreHardwareMonitor.Hardware.HardwareType.GpuIntel, "Intel(R) Arc(TM) Pro A60"));
        Assert.False(LhmSensorClassifier.InferIsDiscreteGpu(LibreHardwareMonitor.Hardware.HardwareType.GpuIntel, "Intel(R) Arc(TM) Graphics"));
        Assert.False(LhmSensorClassifier.InferIsDiscreteGpu(LibreHardwareMonitor.Hardware.HardwareType.GpuIntel, "Intel(R) UHD Graphics 770"));
    }

    [Theory]
    [InlineData("D0", "D0")]
    [InlineData("d0", "D0")]
    [InlineData(" d1 ", "D1")]
    [InlineData("D2", "D2")]
    [InlineData("d3", "D3")]
    [InlineData(null, "Unknown")]
    [InlineData("", "Unknown")]
    [InlineData("   ", "Unknown")]
    [InlineData("Unknown", "Unknown")]
    [InlineData("Unspecified", "Unknown")]
    [InlineData("State_99", "Unknown")]
    [InlineData("D4", "Unknown")]
    public void GpuPowerStateProbe_NormalizePowerState_CanonicalizesDStatesAndMapsUnrecognizedToUnknown(
        string? raw,
        string expected)
    {
        Assert.Equal(expected, GpuPowerStateProbe.NormalizePowerState(raw));
    }

    [Fact]
    public void GpuPowerStateProbe_ShouldSkipDiscreteGpuUpdate_RespectsHybridVsStandaloneUnknownAndAllSleepStates()
    {
        // Hybrid system (hasOtherIntegratedGpu = true): skip D1/D2/D3 and any Unknown/unrecognized state; allow D0.
        Assert.False(GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(false, isDiscrete: true, "D0", hasOtherIntegratedGpu: true));
        Assert.False(GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(false, isDiscrete: true, "d0", hasOtherIntegratedGpu: true));
        Assert.True(GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(false, isDiscrete: true, "D1", hasOtherIntegratedGpu: true));
        Assert.True(GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(false, isDiscrete: true, "D2", hasOtherIntegratedGpu: true));
        Assert.True(GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(false, isDiscrete: true, "D3", hasOtherIntegratedGpu: true));
        Assert.True(GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(false, isDiscrete: true, "Unknown", hasOtherIntegratedGpu: true));
        Assert.True(GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(false, isDiscrete: true, "", hasOtherIntegratedGpu: true));
        Assert.True(GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(false, isDiscrete: true, null, hasOtherIntegratedGpu: true));
        Assert.True(GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(false, isDiscrete: true, "Unspecified", hasOtherIntegratedGpu: true));
        Assert.True(GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(false, isDiscrete: true, "State_99", hasOtherIntegratedGpu: true));

        // Standalone discrete GPU (hasOtherIntegratedGpu = false): allow D0 and Unknown/unrecognized; skip D1/D2/D3.
        Assert.False(GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(false, isDiscrete: true, "D0", hasOtherIntegratedGpu: false));
        Assert.True(GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(false, isDiscrete: true, "D1", hasOtherIntegratedGpu: false));
        Assert.True(GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(false, isDiscrete: true, "D2", hasOtherIntegratedGpu: false));
        Assert.True(GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(false, isDiscrete: true, "D3", hasOtherIntegratedGpu: false));
        Assert.False(GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(false, isDiscrete: true, "Unknown", hasOtherIntegratedGpu: false));
        Assert.False(GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(false, isDiscrete: true, "", hasOtherIntegratedGpu: false));
        Assert.False(GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(false, isDiscrete: true, null, hasOtherIntegratedGpu: false));
        Assert.False(GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(false, isDiscrete: true, "Unspecified", hasOtherIntegratedGpu: false));
        Assert.False(GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(false, isDiscrete: true, "State_99", hasOtherIntegratedGpu: false));

        // AllowWakeDiscreteGpu = true or integrated GPU (!isDiscrete) always allows updates.
        Assert.False(GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(true, isDiscrete: true, "D3", hasOtherIntegratedGpu: true));
        Assert.False(GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(true, isDiscrete: true, "Unknown", hasOtherIntegratedGpu: true));
        Assert.False(GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(false, isDiscrete: false, "D3", hasOtherIntegratedGpu: true));
        Assert.False(GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(false, isDiscrete: false, "Unknown", hasOtherIntegratedGpu: true));
    }
}
