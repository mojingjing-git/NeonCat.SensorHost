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

public sealed class ProtocolV11AndServiceLifecycleTests
{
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
        using NativeEtwFpsProvider fpsProvider = new(
            etwFpsAuthorized: false,
            etwController: new FakeEtwController(),
            sessionFilter: new FakeInteractiveFilter(true),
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
