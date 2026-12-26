using System.Buffers.Binary;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using LibreHardwareMonitor.Hardware;
using Microsoft.Win32.SafeHandles;
using NeonCat.Contracts;
using NeonCat.Protocol;
using NeonCat.SensorHost.Hosting;
using NeonCat.SensorHost.Providers;
using NeonCat.SensorHost.Security;
using NeonCat.SensorHost.Server;
using Xunit;

namespace NeonCat.SensorHost.Tests;

public sealed class HardwareAccuracyAndProtocolV11Tests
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

        LhmSensorProvider.FanResolution autoRes = LhmSensorProvider.ResolveFans(readings, preferredSensors: null);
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
        LhmSensorProvider.FanResolution manualRes = LhmSensorProvider.ResolveFans(readings, preferred);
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
        LhmSensorProvider.FanResolution fallbackRes = LhmSensorProvider.ResolveFans(unnamedFans, null);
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
    public async Task WindowsServicePowerEvents_AcceptsPowerEvent_PausesOnSuspend_AndDebouncesResumeRebuild()
    {
        uint runningControls = WindowsServiceRunner.BuildAcceptedControls(Win32PipeInterop.ServiceRunning);
        Assert.NotEqual(0u, runningControls & ServicePowerEventCoordinator.ServiceAcceptPowerEvent);
        Assert.NotEqual(0u, runningControls & Win32PipeInterop.ServiceAcceptStop);
        Assert.NotEqual(0u, runningControls & Win32PipeInterop.ServiceAcceptShutdown);
        Assert.Equal(0u, WindowsServiceRunner.BuildAcceptedControls(Win32PipeInterop.ServiceStopPending));

        int suspendCount = 0;
        int resumeRebuildCount = 0;
        using ManualResetEventSlim suspendSignal = new(false);
        using ManualResetEventSlim resumeSignal = new(false);

        using ServicePowerEventCoordinator coordinator = new(
            onSuspend: () =>
            {
                Interlocked.Increment(ref suspendCount);
                suspendSignal.Set();
            },
            onResumeRebuild: () =>
            {
                Interlocked.Increment(ref resumeRebuildCount);
                resumeSignal.Set();
            },
            resumeDelayMs: 60);

        coordinator.HandlePowerEvent(ServicePowerEventCoordinator.PbtApmSuspend);
        Assert.True(suspendSignal.Wait(2000));
        Assert.Equal(1, Volatile.Read(ref suspendCount));

        // Burst of PBT_APMRESUMEAUTOMATIC + PBT_APMRESUMESUSPEND must coalesce into ONE delayed rebuild.
        coordinator.HandlePowerEvent(ServicePowerEventCoordinator.PbtApmResumeAutomatic);
        coordinator.HandlePowerEvent(ServicePowerEventCoordinator.PbtApmResumeSuspend);
        Assert.True(resumeSignal.Wait(2000));
        await Task.Delay(120);
        Assert.Equal(1, Volatile.Read(ref resumeRebuildCount));

        // Also verify LhmSensorProvider suspend pause & resume rebuild lifecycle.
        FakeLhmHardware cpu = new("CPU", "/cpu/0", HardwareType.Cpu,
            [new FakeLhmSensor("CPU Package", "/cpu/0/temperature/0", SensorType.Temperature, 50.0f)]);
        using LibreHardwareMonitorReader reader = new(
            sessionFactory: () => new FakeLhmSession([cpu]),
            gpuPowerStateProbe: new FakeGpuPowerProbe());
        using LhmSensorProvider provider = new(
            new PawnIoDetector(new FakePawnIoBackend(installed: true)),
            reader,
            hasElevatedDriverPrivilege: () => true);

        _ = provider.ReadSamples([SensorMetricCatalog.CpuTemperaturePackage], 1000);
        long verBefore = provider.CatalogVersion;
        Assert.True(reader.IsOpen);

        provider.OnSystemPowerSuspend();
        Assert.True(provider.IsPowerSuspended);
        Assert.False(reader.IsOpen);
        ProviderSampleSnapshot suspendedSnap = provider.ReadSamples([SensorMetricCatalog.CpuTemperaturePackage], 2000);
        Assert.Equal("SYSTEM_POWER_SUSPENDED", suspendedSnap.Samples.Single().Reason);

        provider.OnSystemPowerResumeRebuild(5000);
        Assert.False(provider.IsPowerSuspended);
        Assert.True(reader.IsOpen);
        Assert.Equal(1, provider.RebuildCount);
        Assert.True(provider.CatalogVersion > verBefore);
    }

    [Fact]
    public async Task ProtocolV11Server_SupportsBoundedCatalogPagination_RescanCooldown_ProgressSeq_NetworkPlaceholder_AndEnum99Rejection()
    {
        long clockMs = 10_000;
        string pipeName = $"NeonCat.Test.V11.{Guid.NewGuid():N}";

        // Build 150 flat sensors across root hardware + subhardware with realistic verbose names to verify both 64-entry and 48 KiB limits.
        List<FakeLhmSensor> superIoSensors = [];
        for (int i = 0; i < 140; i++)
        {
            superIoSensors.Add(new FakeLhmSensor(
                name: $"SuperIO Thermal & Voltage Telemetry Channel #{i:D3} Long Descriptor Label",
                identifier: $"/lpc/nct6798d/sensor/{i:D3}",
                sensorType: i % 2 == 0 ? SensorType.Temperature : SensorType.Voltage,
                value: i % 2 == 0 ? 35.0f + (i % 25) : 1.15f));
        }

        List<FakeLhmSensor> cpuSensors = [];
        for (int i = 0; i < 10; i++)
        {
            cpuSensors.Add(new FakeLhmSensor(
                name: i == 0 ? "CPU Package" : $"Core #{i} Clock",
                identifier: $"/amdcpu/0/sensor/{i}",
                sensorType: i == 0 ? SensorType.Temperature : SensorType.Clock,
                value: i == 0 ? 61.5f : 4800.0f));
        }

        FakeLhmSession BuildSession()
        {
            FakeLhmHardware superIo = new("Nuvoton NCT6798D SuperIO Sensor Hub", "/lpc/nct6798d", HardwareType.SuperIO, superIoSensors);
            FakeLhmHardware mobo = new("ASUS ROG CROSSHAIR X670E HERO", "/lpc/0", HardwareType.Motherboard, [], [superIo]);
            FakeLhmHardware cpu = new("AMD Ryzen 9 9950X", "/amdcpu/0", HardwareType.Cpu, cpuSensors);
            return new FakeLhmSession([cpu, mobo]);
        }

        using LibreHardwareMonitorReader reader = new(
            sessionFactory: BuildSession,
            gpuPowerStateProbe: new FakeGpuPowerProbe());
        using LhmSensorProvider lhmProvider = new(
            new PawnIoDetector(new FakePawnIoBackend(installed: true, version: "2.1.5.0")),
            reader,
            hasElevatedDriverPrivilege: () => true);
        using PresentMonFpsProvider fpsProvider = new(
            etwFpsAuthorized: false,
            presentMonExecutablePath: @"C:\fake\PresentMon.exe",
            etwController: new FakeEtwController(),
            sessionFilter: new FakeInteractiveFilter(true),
            processRunner: new FakePresentMonRunner(binaryAvailable: false),
            monotonicClockMs: () => clockMs);

        SensorHostConfiguration config = new()
        {
            PipeName = pipeName,
            HostIdentityMode = "TestV11Host",
            AuthorizedCapabilities = [SensorCapabilityKind.AdvancedHardwareSensors],
            RequireIdentificationSqos = true,
            MaxPipeInstances = 2
        };

        await using HardenedSensorPipeServer server = new(
            config,
            lhmProvider,
            fpsProvider,
            monotonicClockMs: () => clockMs,
            rescanCooldownMs: 5_000);
        server.Start();

        (SafePipeHandle? h, int err) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
        Assert.Equal(Win32PipeInterop.ErrorSuccess, err);
        using NamedPipeClientStream client = new(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h!);

        // 1. Hello with ProbePolicy updates provider policy and returns PawnIO v2.1.5.0 unsupported flag in diagnostics.
        SensorPipeResponse hello = await SendRequestAsync(client, new SensorPipeRequest(
            SensorProtocolConstants.ProtocolMajor,
            SensorProtocolConstants.ProtocolMinor,
            "req-hello",
            SensorPipeOperation.Hello,
            ProbePolicy: new SensorProbePolicyDto(AllowWakeDiscreteGpu: false, ControllerProbeMode: "Off")));
        Assert.True(hello.Ok);
        Assert.NotNull(hello.Diagnostics);
        Assert.Equal("2.1.5.0", hello.Diagnostics!.PawnIoVersion);
        Assert.False(hello.Diagnostics.PawnIoVersionSupported);
        Assert.Equal(0, hello.Diagnostics.ProgressSeq);
        Assert.Equal("Disabled", hello.Diagnostics.FpsBackend);
        Assert.True(hello.Diagnostics.CatalogVersion >= 1);

        // 2. GetCatalogPage: iterate every page, verifying <= 64 entries, <= 48 KiB serialized response, JSON depth <= 4 (<= 8), and ParentHardwareId fidelity.
        List<SensorCatalogEntry> collected = [];
        int offset = 0;
        int pageCount = 0;
        while (true)
        {
            SensorPipeResponse pageResp = await SendRequestAsync(client, new SensorPipeRequest(
                SensorProtocolConstants.ProtocolMajor,
                SensorProtocolConstants.ProtocolMinor,
                $"req-cat-{pageCount}",
                SensorPipeOperation.GetCatalogPage,
                CatalogPageOffset: offset,
                CatalogPageLimit: 64));

            Assert.True(pageResp.Ok);
            Assert.NotNull(pageResp.CatalogPage);
            SensorCatalogPage page = pageResp.CatalogPage!;

            byte[] serialized = JsonSerializer.SerializeToUtf8Bytes(pageResp, SensorProtocolJsonContext.Default.SensorPipeResponse);
            Assert.True(serialized.Length <= SensorProtocolConstants.MaxCatalogPageBytes,
                $"Catalog page frame {serialized.Length} bytes exceeded 48 KiB limit.");
            Assert.True(serialized.Length <= SensorProtocolConstants.MaxFrameBytes);

            int jsonDepth = MeasureMaxJsonDepth(serialized);
            Assert.True(jsonDepth <= 4, $"Expected flat catalog JSON depth <= 4, measured {jsonDepth}.");
            Assert.True(jsonDepth <= SensorProtocolConstants.MaxJsonDepth);

            Assert.True(page.Entries.Count <= SensorProtocolConstants.MaxCatalogPageEntries);
            Assert.Equal(150, page.TotalEntries);
            Assert.Equal(offset, page.Offset);

            collected.AddRange(page.Entries);
            pageCount++;
            if (!page.HasMore)
            {
                break;
            }

            offset += page.Entries.Count;
            Assert.True(pageCount < 20, "Pagination did not terminate as expected.");
        }

        Assert.Equal(150, collected.Count);
        Assert.Contains(collected, e => e.HardwareId == "/lpc/nct6798d" && e.ParentHardwareId == "/lpc/0");
        Assert.Contains(collected, e => e.HardwareId == "/amdcpu/0" && e.ParentHardwareId is null);

        // 3. RequestRescan: 5s cooldown rate limit + CatalogVersion increment.
        long versionBeforeRescan = hello.Diagnostics.CatalogVersion;
        SensorPipeResponse rescan1 = await SendRequestAsync(client, new SensorPipeRequest(
            1, 1, "req-rescan-1", SensorPipeOperation.RequestRescan));
        Assert.True(rescan1.Ok);
        Assert.True(rescan1.RescanAccepted);
        Assert.True(rescan1.Diagnostics!.CatalogVersion > versionBeforeRescan);
        long versionAfterRescan1 = rescan1.Diagnostics.CatalogVersion;

        // Second rescan within 5s cooldown -> RescanAccepted == false, CatalogVersion unchanged.
        clockMs += 1_500;
        SensorPipeResponse rescan2 = await SendRequestAsync(client, new SensorPipeRequest(
            1, 1, "req-rescan-2", SensorPipeOperation.RequestRescan));
        Assert.True(rescan2.Ok);
        Assert.False(rescan2.RescanAccepted);
        Assert.Equal(versionAfterRescan1, rescan2.Diagnostics!.CatalogVersion);

        // Third rescan after 5s cooldown elapsed -> RescanAccepted == true, CatalogVersion increments again.
        clockMs += 3_500;
        SensorPipeResponse rescan3 = await SendRequestAsync(client, new SensorPipeRequest(
            1, 1, "req-rescan-3", SensorPipeOperation.RequestRescan));
        Assert.True(rescan3.Ok);
        Assert.True(rescan3.RescanAccepted);
        Assert.True(rescan3.Diagnostics!.CatalogVersion > versionAfterRescan1);

        // 4. ProgressSeq strictly monotonically increments on valid Subscribe batches.
        for (long expectedSeq = 1; expectedSeq <= 3; expectedSeq++)
        {
            clockMs += 1_000;
            SensorPipeResponse sub = await SendRequestAsync(client, new SensorPipeRequest(
                1, 1, $"req-sub-{expectedSeq}", SensorPipeOperation.Subscribe,
                MetricIds: [SensorMetricCatalog.CpuTemperaturePackage, SensorMetricCatalog.CpuClockLhm]));
            Assert.True(sub.Ok);
            Assert.NotNull(sub.Batch);

            SensorPipeResponse diag = await SendRequestAsync(client, new SensorPipeRequest(
                1, 1, $"req-diag-{expectedSeq}", SensorPipeOperation.GetDiagnostics));
            Assert.True(diag.Ok);
            Assert.Equal(expectedSeq, diag.Diagnostics!.ProgressSeq);
            Assert.True(diag.Diagnostics.SamplingDurationMs >= 0);
            Assert.True(diag.Diagnostics.MaxSampleAgeMs >= 0);
        }

        // 5. ConfigureNetworkExclusion = 7 placeholder returns CAPABILITY_NOT_AUTHORIZED.
        SensorPipeResponse netExcl = await SendRequestAsync(client, new SensorPipeRequest(
            1, 1, "req-net-excl", SensorPipeOperation.ConfigureNetworkExclusion,
            NetworkExclusionConfig: new NetworkExclusionConfigDto(Enabled: true, Rules: ["10.0.0.0/8"])));
        Assert.False(netExcl.Ok);
        Assert.Equal("CAPABILITY_NOT_AUTHORIZED", netExcl.ErrorCode);

        // 6. Enum99Rejection invariant MUST still reject undefined enum operation 99.
        string enum99Json = """{"protocolMajor":1,"protocolMinor":1,"requestId":"req-enum99","operation":99}""";
        await WriteRawFrameAsync(client, Encoding.UTF8.GetBytes(enum99Json));
        SensorPipeResponse? enum99Resp = await LengthPrefixedFrameCodec.ReadFrameAsync(
            client, SensorProtocolJsonContext.Default.SensorPipeResponse, CancellationToken.None);
        Assert.NotNull(enum99Resp);
        Assert.False(enum99Resp!.Ok);
        Assert.Equal("OPERATION_NOT_ALLOWED", enum99Resp.ErrorCode);
    }

    [Fact]
    public void BuildCatalogPageResponse_StrictlyCapsOversizedEntriesAt48KiB()
    {
        // Even with maximum-length 160-char redacted fields, a single page must never exceed MaxCatalogPageBytes (48 KiB).
        string longName = new('X', 150);
        List<SensorCatalogEntry> hugeCatalog = [];
        for (int i = 0; i < 120; i++)
        {
            hugeCatalog.Add(new SensorCatalogEntry(
                HardwareId: $"/hw/{i}/{longName}",
                ParentHardwareId: $"/parent/{i}/{longName}",
                HardwareName: $"HW-{i}-{longName}",
                HardwareType: "SuperIO",
                SensorId: $"/hw/{i}/sensor/{longName}",
                SensorName: $"Sensor-{i}-{longName}",
                SensorType: "Temperature",
                Value: 42.5,
                MaxValue: 88.25,
                Unit: "C"));
        }

        SensorPipeResponse resp = HardenedSensorPipeServer.BuildCatalogPageResponse("req-huge", 7, hugeCatalog, 0, 64);
        Assert.True(resp.Ok);
        Assert.NotNull(resp.CatalogPage);
        Assert.True(resp.CatalogPage!.Entries.Count > 0);
        Assert.True(resp.CatalogPage.Entries.Count < 64); // Byte cap engaged before 64 entries!
        Assert.True(resp.CatalogPage.HasMore);

        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(resp, SensorProtocolJsonContext.Default.SensorPipeResponse);
        Assert.True(bytes.Length <= SensorProtocolConstants.MaxCatalogPageBytes);
        Assert.Equal(4, MeasureMaxJsonDepth(bytes));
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
        LhmSensorProvider.FanResolution fanRes = LhmSensorProvider.ResolveFans(coolerByName, null);
        Assert.Equal(1500.0f, fanRes.CpuFan?.Value);
        Assert.Equal(2500.0f, fanRes.PumpFan?.Value);
        Assert.Equal(1100.0f, fanRes.CaseFan?.Value);
    }

    [Fact]
    public async Task ProtocolV11Server_EnforcesCapabilityGateOnCatalogAndRescan_AndAppliesProbePolicyOnSubscribe()
    {
        string pipeName = $"NeonCat.Test.V11Gate.{Guid.NewGuid():N}";

        // 1. Unauthorized AdvancedHardwareSensors -> GetCatalogPage and RequestRescan MUST return CAPABILITY_NOT_AUTHORIZED.
        SensorHostConfiguration restrictedConfig = new()
        {
            PipeName = pipeName,
            HostIdentityMode = "TestRestrictedV11",
            AuthorizedCapabilities = [SensorCapabilityKind.BaselineUserMode],
            RequireIdentificationSqos = true,
            MaxPipeInstances = 2
        };

        await using (HardenedSensorPipeServer restrictedServer = new(restrictedConfig))
        {
            restrictedServer.Start();
            (SafePipeHandle? h, int err) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
            Assert.Equal(Win32PipeInterop.ErrorSuccess, err);
            using NamedPipeClientStream client = new(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h!);

            SensorPipeResponse catDenied = await SendRequestAsync(client, new SensorPipeRequest(1, 1, "r1", SensorPipeOperation.GetCatalogPage));
            Assert.False(catDenied.Ok);
            Assert.Equal("CAPABILITY_NOT_AUTHORIZED", catDenied.ErrorCode);

            SensorPipeResponse rescanDenied = await SendRequestAsync(client, new SensorPipeRequest(1, 1, "r2", SensorPipeOperation.RequestRescan));
            Assert.False(rescanDenied.Ok);
            Assert.Equal("CAPABILITY_NOT_AUTHORIZED", rescanDenied.ErrorCode);
        }

        // 2. Subscribe with inline ProbePolicy.PreferredSensors applies immediately on the same batch.
        string pipeName2 = $"NeonCat.Test.V11Policy.{Guid.NewGuid():N}";
        FakeLhmReader fakeReader = new(
        [
            new(HardwareType.SuperIO, "Nuvoton", "/lpc/0", SensorType.Temperature, "Temperature #1", 40.0f, SensorIdentifier: "/lpc/0/temperature/0"),
            new(HardwareType.SuperIO, "Nuvoton", "/lpc/0", SensorType.Temperature, "Temperature #2", 74.0f, SensorIdentifier: "/lpc/0/temperature/1")
        ]);
        using LhmSensorProvider lhmProvider = new(
            new PawnIoDetector(new FakePawnIoBackend(installed: true)),
            fakeReader,
            hasElevatedDriverPrivilege: () => true);

        SensorHostConfiguration allowedConfig = new()
        {
            PipeName = pipeName2,
            HostIdentityMode = "TestPolicyV11",
            AuthorizedCapabilities = [SensorCapabilityKind.AdvancedHardwareSensors],
            RequireIdentificationSqos = true,
            MaxPipeInstances = 2
        };

        await using HardenedSensorPipeServer server = new(allowedConfig, lhmProvider);
        server.Start();

        (SafePipeHandle? h2, int err2) = SecurePipeFactory.TryConnectHardenedClient(pipeName2);
        Assert.Equal(Win32PipeInterop.ErrorSuccess, err2);
        using NamedPipeClientStream client2 = new(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h2!);

        SensorPipeResponse sub = await SendRequestAsync(client2, new SensorPipeRequest(
            1, 1, "req-sub-policy", SensorPipeOperation.Subscribe,
            MetricIds: [SensorMetricCatalog.MotherboardTemperaturePrimary],
            ProbePolicy: new SensorProbePolicyDto(
                PreferredSensors: new Dictionary<string, string> { ["mobo.temp"] = "/lpc/0/temperature/1" })));

        Assert.True(sub.Ok);
        Assert.NotNull(sub.Batch);
        Assert.Equal(74.0, sub.Batch!.Samples.Single().Value);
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
    public async Task HandleRequestRescan_AppliesInlineProbePolicyBeforeRebuildingCatalog()
    {
        string pipeName = $"NeonCat.Test.RescanPolicy.{Guid.NewGuid():N}";
        long clockMs = 20_000;

        FakeLhmHardware cpu = new("Test CPU", "/cpu/0", HardwareType.Cpu,
            [new FakeLhmSensor("CPU Package", "/cpu/0/temperature/0", SensorType.Temperature, 51.0f)]);
        FakeLhmHardware nvme = new("Internal NVMe", "/nvme/0", HardwareType.Storage,
            [new FakeLhmSensor("Composite Temperature", "/nvme/0/temperature/0", SensorType.Temperature, 41.0f)]);
        FakeLhmHardware usb = new("Portable USB SSD", "/usb/0", HardwareType.Storage,
            [new FakeLhmSensor("Temperature", "/usb/0/temperature/0", SensorType.Temperature, 38.0f)]);
        usb.Properties["IsRemovable"] = "true";

        using LibreHardwareMonitorReader reader = new(
            sessionFactory: () => new FakeLhmSession([cpu, nvme, usb], respectSubsystemFlags: true),
            gpuPowerStateProbe: new FakeGpuPowerProbe());
        using LhmSensorProvider lhmProvider = new(
            new PawnIoDetector(new FakePawnIoBackend(installed: true)),
            reader,
            hasElevatedDriverPrivilege: () => true);

        SensorHostConfiguration config = new()
        {
            PipeName = pipeName,
            HostIdentityMode = "TestRescanPolicyHost",
            AuthorizedCapabilities = [SensorCapabilityKind.AdvancedHardwareSensors],
            RequireIdentificationSqos = true,
            MaxPipeInstances = 2
        };

        await using HardenedSensorPipeServer server = new(
            config,
            lhmProvider,
            monotonicClockMs: () => clockMs,
            rescanCooldownMs: 5_000);
        server.Start();

        (SafePipeHandle? h, int err) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
        Assert.Equal(Win32PipeInterop.ErrorSuccess, err);
        using NamedPipeClientStream client = new(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h!);

        // Initial catalog under CountersOnly has no storage entries.
        SensorPipeResponse catBefore = await SendRequestAsync(client, new SensorPipeRequest(
            1, 1, "cat-before", SensorPipeOperation.GetCatalogPage));
        Assert.True(catBefore.Ok);
        Assert.DoesNotContain(catBefore.CatalogPage!.Entries, e => e.HardwareId == "/nvme/0");
        Assert.False(lhmProvider.IsStorageEnabled);

        // RequestRescan carrying ProbePolicy(DiskProbeMode: "SmartAllowed", ExcludeUsbStorage: true) applies policy before rebuild.
        clockMs += 6_000;
        SensorPipeResponse rescan = await SendRequestAsync(client, new SensorPipeRequest(
            1, 1, "rescan-with-policy", SensorPipeOperation.RequestRescan,
            ProbePolicy: new SensorProbePolicyDto(
                ControllerProbeMode: "On",
                DiskProbeMode: "SmartAllowed",
                ExcludeUsbStorage: true)));
        Assert.True(rescan.Ok);
        Assert.True(rescan.RescanAccepted);
        Assert.Equal("SmartAllowed", lhmProvider.CurrentProbePolicy.DiskProbeMode);
        Assert.True(lhmProvider.IsControllerEnabled);
        Assert.True(lhmProvider.IsStorageEnabled);

        SensorPipeResponse catAfter = await SendRequestAsync(client, new SensorPipeRequest(
            1, 1, "cat-after", SensorPipeOperation.GetCatalogPage));
        Assert.True(catAfter.Ok);
        Assert.Contains(catAfter.CatalogPage!.Entries, e => e.HardwareId == "/nvme/0");
        Assert.DoesNotContain(catAfter.CatalogPage.Entries, e => e.HardwareId == "/usb/0");
    }

    [Fact]
    public void LhmSensorProvider_InferIsDiscreteGpu_HandlesIntelArcDiscreteVsIntegrated()
    {
        Assert.True(LhmSensorProvider.InferIsDiscreteGpu(LibreHardwareMonitor.Hardware.HardwareType.GpuIntel, "Intel(R) Arc(TM) A770 Graphics"));
        Assert.True(LhmSensorProvider.InferIsDiscreteGpu(LibreHardwareMonitor.Hardware.HardwareType.GpuIntel, "Intel(R) Arc(TM) B580 Graphics"));
        Assert.True(LhmSensorProvider.InferIsDiscreteGpu(LibreHardwareMonitor.Hardware.HardwareType.GpuIntel, "Intel(R) Arc(TM) Pro A60"));
        Assert.False(LhmSensorProvider.InferIsDiscreteGpu(LibreHardwareMonitor.Hardware.HardwareType.GpuIntel, "Intel(R) Arc(TM) Graphics"));
        Assert.False(LhmSensorProvider.InferIsDiscreteGpu(LibreHardwareMonitor.Hardware.HardwareType.GpuIntel, "Intel(R) UHD Graphics 770"));
    }

    private static int MeasureMaxJsonDepth(ReadOnlySpan<byte> utf8Json)
    {
        Utf8JsonReader reader = new(utf8Json);
        int maxDepth = 0;
        while (reader.Read())
        {
            int depth = reader.CurrentDepth;
            if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
            {
                depth++;
            }

            if (depth > maxDepth)
            {
                maxDepth = depth;
            }
        }

        return maxDepth;
    }

    private static async Task<SensorPipeResponse> SendRequestAsync(Stream stream, SensorPipeRequest req)
    {
        await LengthPrefixedFrameCodec.WriteFrameAsync(stream, req, SensorProtocolJsonContext.Default.SensorPipeRequest, CancellationToken.None);
        SensorPipeResponse? resp = await LengthPrefixedFrameCodec.ReadFrameAsync(stream, SensorProtocolJsonContext.Default.SensorPipeResponse, CancellationToken.None);
        return resp ?? throw new EndOfStreamException();
    }

    private static async Task WriteRawFrameAsync(Stream stream, byte[] payload)
    {
        byte[] header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);
        await stream.WriteAsync(header);
        await stream.WriteAsync(payload);
        await stream.FlushAsync();
    }
}

internal sealed class FakeGpuPowerProbe : IGpuPowerStateProbe
{
    private readonly Dictionary<string, string> _states;
    private readonly Dictionary<string, SleepingGpuInfo> _metadata = new(StringComparer.OrdinalIgnoreCase);

    public FakeGpuPowerProbe(Dictionary<string, string>? states = null)
    {
        _states = states is null
            ? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, string>(states, StringComparer.OrdinalIgnoreCase);
    }

    public void SetState(string pnpId, string state) => _states[pnpId] = state;

    public void RegisterGpu(
        string pnpId,
        string deviceName,
        bool isDiscrete,
        string powerState,
        int? pciBus = null,
        int? pciDevice = null,
        int? pciFunction = null)
    {
        string normalized = GpuPowerStateProbe.NormalizePnpInstanceId(pnpId) ?? pnpId;
        (uint ven, uint dev) = GpuPowerStateProbe.ParsePciVenDev(normalized);
        (string vendor, _) = GpuPowerStateProbe.InferVendorAndDiscrete(ven, deviceName);
        _states[normalized] = powerState;
        _metadata[normalized] = new SleepingGpuInfo(
            PnpInstanceId: normalized,
            DeviceName: deviceName,
            Vendor: vendor,
            VendorId: ven,
            DeviceIdHex: dev,
            PciBus: pciBus,
            PciDevice: pciDevice,
            PciFunction: pciFunction,
            IsDiscrete: isDiscrete,
            PowerState: powerState);
    }

    public string QueryPowerState(string? rawOrNormalizedPnpInstanceId)
    {
        if (string.IsNullOrWhiteSpace(rawOrNormalizedPnpInstanceId))
        {
            return GpuPowerStateProbe.PowerStateUnknown;
        }

        string normalized = GpuPowerStateProbe.NormalizePnpInstanceId(rawOrNormalizedPnpInstanceId) ?? rawOrNormalizedPnpInstanceId;
        return _states.TryGetValue(normalized, out string? state) || _states.TryGetValue(rawOrNormalizedPnpInstanceId, out state)
            ? state
            : GpuPowerStateProbe.PowerStateUnknown;
    }

    public IReadOnlyList<SleepingGpuInfo> InspectPresentGpus()
    {
        if (_states.Count == 0)
        {
            return Array.Empty<SleepingGpuInfo>();
        }

        List<SleepingGpuInfo> list = new(_states.Count);
        foreach ((string rawKey, string state) in _states)
        {
            string normalized = GpuPowerStateProbe.NormalizePnpInstanceId(rawKey) ?? rawKey;
            if (_metadata.TryGetValue(normalized, out SleepingGpuInfo? meta))
            {
                list.Add(meta with { PowerState = state });
                continue;
            }

            (uint ven, uint dev) = GpuPowerStateProbe.ParsePciVenDev(normalized);
            (string vendor, bool isDiscrete) = GpuPowerStateProbe.InferVendorAndDiscrete(ven, deviceName: null);
            string fallbackName = ven switch
            {
                0x10DE => $"NVIDIA GeForce GPU ({dev:X4})",
                0x1002 => $"AMD Radeon RX GPU ({dev:X4})",
                0x8086 => $"Intel(R) Graphics ({dev:X4})",
                _ => $"Display Adapter ({dev:X4})"
            };

            list.Add(new SleepingGpuInfo(
                PnpInstanceId: normalized,
                DeviceName: fallbackName,
                Vendor: vendor,
                VendorId: ven,
                DeviceIdHex: dev,
                PciBus: null,
                PciDevice: null,
                PciFunction: null,
                IsDiscrete: isDiscrete,
                PowerState: state));
        }

        return list;
    }
}

internal sealed class FakeLhmSession : ILhmComputerSession
{
    private readonly IReadOnlyList<IHardware> _hardware;
    private readonly Action<FakeLhmSession>? _onOpen;
    private readonly bool _respectSubsystemFlags;

    public bool IsCpuEnabled { get; set; }
    public bool IsMotherboardEnabled { get; set; }
    public bool IsControllerEnabled { get; set; }
    public bool IsGpuEnabled { get; set; }
    public bool IsStorageEnabled { get; set; }
    public bool Opened { get; private set; }
    public bool Closed { get; private set; }

    public IReadOnlyList<IHardware> Hardware => !_respectSubsystemFlags
        ? _hardware
        : _hardware.Where(hw =>
            (!LhmSensorProvider.IsGpuHardwareType(hw.HardwareType) || IsGpuEnabled) &&
            (hw.HardwareType != HardwareType.Storage || IsStorageEnabled) &&
            (hw.HardwareType != HardwareType.Cooler || IsControllerEnabled) &&
            (hw.HardwareType != HardwareType.Cpu || IsCpuEnabled) &&
            (hw.HardwareType is not (HardwareType.Motherboard or HardwareType.SuperIO or HardwareType.EmbeddedController) || IsMotherboardEnabled))
            .ToArray();

    public IEnumerable<FakeLhmSensor> AllSensors => EnumerateSensors(Hardware);

    public FakeLhmSession(
        IReadOnlyList<IHardware> hardware,
        Action<FakeLhmSession>? onOpen = null,
        bool respectSubsystemFlags = false)
    {
        _hardware = hardware;
        _onOpen = onOpen;
        _respectSubsystemFlags = respectSubsystemFlags;
    }

    public void Open()
    {
        Opened = true;
        _onOpen?.Invoke(this);
    }

    public void Close() => Closed = true;

    public void Accept(IVisitor visitor)
    {
        foreach (IHardware hw in _hardware)
        {
            hw.Accept(visitor);
        }
    }

    public void Dispose() => Close();

    private static IEnumerable<FakeLhmSensor> EnumerateSensors(IEnumerable<IHardware> hardwareList)
    {
        foreach (IHardware hw in hardwareList)
        {
            foreach (ISensor s in hw.Sensors)
            {
                if (s is FakeLhmSensor fs)
                {
                    yield return fs;
                }
            }

            foreach (FakeLhmSensor sub in EnumerateSensors(hw.SubHardware))
            {
                yield return sub;
            }
        }
    }
}

internal sealed class FakeLhmHardware : IHardware
{
    private readonly Action<FakeLhmHardware>? _onUpdate;
    private readonly IHardware[] _subHardware;

    public string Name { get; set; }
    public Identifier Identifier { get; }
    public HardwareType HardwareType { get; }
    public IHardware? Parent { get; private set; }
    public IDictionary<string, string> Properties { get; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    public List<FakeLhmSensor> MutableSensors { get; }
    public ISensor[] Sensors => MutableSensors.Cast<ISensor>().ToArray();
    public IHardware[] SubHardware => _subHardware;
    public int UpdateCount { get; private set; }

    public event SensorEventHandler? SensorAdded { add { } remove { } }
    public event SensorEventHandler? SensorRemoved { add { } remove { } }

    public FakeLhmHardware(
        string name,
        string identifier,
        HardwareType hardwareType,
        IEnumerable<FakeLhmSensor> sensors,
        IEnumerable<FakeLhmHardware>? subHardware = null,
        string? deviceId = null,
        Action<FakeLhmHardware>? onUpdate = null)
    {
        Name = name;
        Identifier = ParseIdentifier(identifier);
        HardwareType = hardwareType;
        MutableSensors = [.. sensors];
        foreach (FakeLhmSensor s in MutableSensors)
        {
            s.AttachHardware(this);
        }

        FakeLhmHardware[] subs = subHardware?.ToArray() ?? [];
        foreach (FakeLhmHardware sub in subs)
        {
            sub.Parent = this;
        }
        _subHardware = subs;

        if (!string.IsNullOrWhiteSpace(deviceId))
        {
            Properties["DeviceId"] = deviceId;
        }

        _onUpdate = onUpdate;
    }

    public void Update()
    {
        UpdateCount++;
        _onUpdate?.Invoke(this);
    }

    public string GetReport() => string.Empty;

    public void Accept(IVisitor visitor) => visitor.VisitHardware(this);

    public void Traverse(IVisitor visitor)
    {
        foreach (ISensor s in Sensors)
        {
            s.Accept(visitor);
        }

        foreach (IHardware sub in _subHardware)
        {
            sub.Accept(visitor);
        }
    }

    private static Identifier ParseIdentifier(string id)
    {
        string[] parts = id.Trim('/').Split('/', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length > 0 ? new Identifier(parts) : new Identifier("hw");
    }
}

internal sealed class FakeLhmSensor : ISensor
{
    public IHardware Hardware { get; private set; } = null!;
    public IControl Control => null!;
    public Identifier Identifier { get; }
    public int Index { get; }
    public bool IsDefaultHidden => false;
    public float? Max { get; set; }
    public float? Min { get; set; }
    public string Name { get; set; }
    public IReadOnlyList<IParameter> Parameters => Array.Empty<IParameter>();
    public SensorType SensorType { get; }
    public float? Value { get; set; }
    public IEnumerable<SensorValue> Values => Array.Empty<SensorValue>();
    public TimeSpan ValuesTimeWindow { get; set; }

    public FakeLhmSensor(
        string name,
        string identifier,
        SensorType sensorType,
        float? value,
        TimeSpan? valuesTimeWindow = null)
    {
        Name = name;
        Identifier = ParseIdentifier(identifier);
        SensorType = sensorType;
        Value = value;
        Max = value;
        Min = value;
        ValuesTimeWindow = valuesTimeWindow ?? TimeSpan.FromHours(24);
    }

    internal void AttachHardware(IHardware hw) => Hardware = hw;
    public void ResetMin() => Min = Value;
    public void ResetMax() => Max = Value;
    public void ClearValues() { }
    public void Accept(IVisitor visitor) => visitor.VisitSensor(this);
    public void Traverse(IVisitor visitor) { }

    private static Identifier ParseIdentifier(string id)
    {
        string[] parts = id.Trim('/').Split('/', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length > 0 ? new Identifier(parts) : new Identifier("sensor");
    }
}
