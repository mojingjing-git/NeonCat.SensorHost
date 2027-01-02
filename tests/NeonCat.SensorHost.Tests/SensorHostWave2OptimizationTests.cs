using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using LibreHardwareMonitor.Hardware;
using Microsoft.Win32.SafeHandles;
using NeonCat.Contracts;
using NeonCat.Protocol;
using NeonCat.SensorHost.Providers;
using NeonCat.SensorHost.Security;
using NeonCat.SensorHost.Server;
using Xunit;

namespace NeonCat.SensorHost.Tests;

public sealed class SensorHostWave2OptimizationTests
{
    private sealed class FakePawnIoBackend : IPawnIoProbeBackend
    {
        public bool Installed { get; set; } = true;
        public string Version { get; set; } = "2.2.0.0";
        public int ProbeCalls;
        public Func<PawnIoRegistrySnapshot>? OnReadRegistry { get; set; }

        public PawnIoRegistrySnapshot ReadServiceRegistry()
        {
            Interlocked.Increment(ref ProbeCalls);
            if (OnReadRegistry is not null)
            {
                return OnReadRegistry();
            }

            return new PawnIoRegistrySnapshot(Installed, Installed ? @"C:\Program Files\PawnIO\PawnIO.sys" : null, 2, "PawnIO");
        }

        public PawnIoServiceStatus QueryServiceStatus() =>
            Installed ? PawnIoServiceStatus.Running : PawnIoServiceStatus.NotInstalled;

        public (bool IsInstalled, Version? Version) QueryLhmPawnIoStatus() =>
            (Installed, Installed ? System.Version.Parse(Version) : null);

        public string? ReadDriverFileVersion(string? imagePath) => Installed ? Version : null;
        public string? ReadUninstallDisplayVersion() => Installed ? Version : null;
        public bool IsHvciEnabled() => true;
        public bool IsWingetAvailable() => true;
    }

    private sealed class FakeCfgMgrBackend : CfgMgr32GpuPowerStateProbe.ICfgMgrBackend
    {
        public List<string> PnpIds { get; set; } = [];
        public Dictionary<string, uint> DevInstMap { get; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<uint, string> PowerStates { get; } = new();
        public Dictionary<uint, (int? Bus, int? Dev, int? Func)> BdfMap { get; } = new();
        public Dictionary<uint, string?> Names { get; } = new();

        public int EnumerateCalls;
        public int LocateCalls;
        public int PowerReadCalls;
        public int BdfReadCalls;
        public int NameReadCalls;

        public IReadOnlyList<string> EnumeratePresentDisplayPnpIds()
        {
            Interlocked.Increment(ref EnumerateCalls);
            return PnpIds.ToArray();
        }

        public bool TryLocateDevNode(string pnpInstanceId, out uint devInst)
        {
            Interlocked.Increment(ref LocateCalls);
            return DevInstMap.TryGetValue(pnpInstanceId, out devInst);
        }

        public string ReadPowerState(uint devInst)
        {
            Interlocked.Increment(ref PowerReadCalls);
            return PowerStates.TryGetValue(devInst, out string? state) ? state : "Unknown";
        }

        public bool TryReadPciBdf(uint devInst, out int? pciBus, out int? pciDevice, out int? pciFunction)
        {
            Interlocked.Increment(ref BdfReadCalls);
            if (BdfMap.TryGetValue(devInst, out var bdf))
            {
                pciBus = bdf.Bus;
                pciDevice = bdf.Dev;
                pciFunction = bdf.Func;
                return bdf.Bus.HasValue;
            }

            pciBus = null;
            pciDevice = null;
            pciFunction = null;
            return false;
        }

        public string? ReadFriendlyOrDescName(uint devInst)
        {
            Interlocked.Increment(ref NameReadCalls);
            return Names.TryGetValue(devInst, out string? n) ? n : null;
        }
    }

    private sealed class CountingAdvancedLhmReader : IAdvancedLhmHardwareReader
    {
        public bool IsOpen { get; private set; }
        public bool IsControllerEnabled { get; private set; }
        public bool IsGpuEnabled { get; private set; }
        public bool IsStorageEnabled { get; private set; }
        public int RebuildCount { get; private set; }
        public int HistoryDisabledSensorCount => 0;
        public int GpuWarmupCount => 0;
        public int ConsecutiveUpdateFailureCount => 0;

        public int ReadCatalogEntriesCalls { get; private set; }
        public int UpdateAndReadFilteredCalls { get; private set; }
        public float CpuPackageTempC { get; set; } = 50.0f;

        public void Open() => IsOpen = true;
        public void Close() => IsOpen = false;
        public void Dispose() => Close();

        public IReadOnlyList<RawHardwareSensorReading> UpdateAndReadAll() =>
            UpdateAndReadFiltered(
                new LhmPollContext(LhmHardwareSubsystems.All, false, false, new ControllerDeviceExclusion(), true, false, true),
                0);

        public void Rebuild(bool controllerEnabled, long monotonicTimestampMs) =>
            Rebuild(controllerEnabled, true, false, false, monotonicTimestampMs);

        public void Rebuild(bool controllerEnabled, bool policyAllowsGpu, bool allowWakeDiscreteGpu, bool storageEnabled, long monotonicTimestampMs)
        {
            IsOpen = true;
            IsControllerEnabled = controllerEnabled;
            IsGpuEnabled = policyAllowsGpu;
            IsStorageEnabled = storageEnabled;
            RebuildCount++;
        }

        public bool NeedsSessionRebuild(bool controllerEnabled, bool policyAllowsGpu, bool allowWakeDiscreteGpu, bool storageEnabled) =>
            IsControllerEnabled != controllerEnabled || IsGpuEnabled != policyAllowsGpu || IsStorageEnabled != storageEnabled;

        public IReadOnlyList<RawHardwareSensorReading> UpdateAndReadFiltered(LhmPollContext context, long monotonicTimestampMs)
        {
            if (!IsOpen)
            {
                IsOpen = true;
                IsControllerEnabled = context.EnableControllers;
                IsGpuEnabled = context.PolicyAllowsGpu;
                IsStorageEnabled = context.EnableStorage;
            }

            UpdateAndReadFilteredCalls++;
            return
            [
                new RawHardwareSensorReading(
                    HardwareType.Cpu,
                    "Test Ryzen CPU",
                    "/amdcpu/0",
                    SensorType.Temperature,
                    "Package",
                    CpuPackageTempC,
                    SensorIdentifier: "/amdcpu/0/temperature/0",
                    MaxValue: CpuPackageTempC + 2.0f,
                    ObservedTimestampMs: monotonicTimestampMs)
            ];
        }

        public IReadOnlyList<SensorCatalogEntry> ReadCatalogEntries(LhmPollContext context, long monotonicTimestampMs)
        {
            ReadCatalogEntriesCalls++;
            return
            [
                new SensorCatalogEntry("/amdcpu/0", null, "Test Ryzen CPU", "Cpu", "/amdcpu/0/temperature/0", "Package", "Temperature", CpuPackageTempC, CpuPackageTempC + 2.0, "C"),
                new SensorCatalogEntry("/lpc/0", null, "Test SuperIO", "SuperIO", "/lpc/0/temperature/0", "System", "Temperature", 35.0, 36.0, "C")
            ];
        }
    }

    private sealed class NonAdvancedRawReader : ILhmHardwareReader
    {
        public bool IsOpen { get; private set; }
        public int CloseCalls { get; private set; }
        public Func<IReadOnlyList<RawHardwareSensorReading>>? OnUpdateAndReadAll { get; set; }
        public IReadOnlyList<RawHardwareSensorReading> ReadingsToReturn { get; set; } = [];

        public void Open() => IsOpen = true;
        public void Close()
        {
            CloseCalls++;
            IsOpen = false;
        }
        public void Dispose() => Close();

        public IReadOnlyList<RawHardwareSensorReading> UpdateAndReadAll()
        {
            if (!IsOpen) Open();
            return OnUpdateAndReadAll is not null ? OnUpdateAndReadAll() : ReadingsToReturn;
        }
    }

    private sealed class FakeEtwController : IEtwSessionController
    {
        public IReadOnlyList<string> CleanupOrphanSessions(string prefix, int currentPid) => [];
        public bool TryStopSession(string sessionName) => true;
    }

    private sealed class FakeInteractiveFilter : IInteractiveSessionFilter
    {
        public bool IsInteractiveUserProcess(uint pid, string? exeBaseName) => true;
    }

    private sealed unsafe class FakeFpsTraceApi : INativeFpsTraceApi
    {
        private readonly object _gate = new();
        private readonly Dictionary<ulong, ManualResetEventSlim> _consumers = [];
        private ulong _nextHandle = 500;
        private nint _eventCb;
        private nint _ctx;

        public uint LastProcessTraceMode { get; private set; }
        public ulong LastSessionHandle { get; private set; }

        public uint StartTrace(out ulong traceHandle, string instanceName, nint properties)
        {
            lock (_gate)
            {
                traceHandle = ++_nextHandle;
                LastSessionHandle = traceHandle;
                return Win32PipeInterop.ErrorSuccess;
            }
        }

        public uint EnableProvider(ulong traceHandle, in Guid providerId, uint controlCode, byte level, ulong matchAnyKeyword) =>
            Win32PipeInterop.ErrorSuccess;

        public ulong OpenTrace(ref EtwEventTraceLogfileW logfile, out int lastWin32Error)
        {
            lastWin32Error = 0;
            lock (_gate)
            {
                LastProcessTraceMode = logfile.ProcessTraceMode;
                ulong consumer = ++_nextHandle;
                _consumers[consumer] = new ManualResetEventSlim(false);
                _eventCb = logfile.EventRecordCallback;
                _ctx = logfile.Context;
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
            signal?.Wait();
            return Win32PipeInterop.ErrorSuccess;
        }

        public uint CloseTrace(ulong consumerHandle)
        {
            lock (_gate)
            {
                if (_consumers.Remove(consumerHandle, out ManualResetEventSlim? signal))
                {
                    signal.Set();
                }
            }
            return Win32PipeInterop.ErrorSuccess;
        }

        public void EmitDxgiPresent(uint pid, long qpcTicks)
        {
            nint cb;
            nint ctx;
            lock (_gate)
            {
                cb = _eventCb;
                ctx = _ctx;
            }

            if (cb == nint.Zero || ctx == nint.Zero) return;

            EtwEventRecord rec = default;
            rec.EventHeader.ProcessId = pid;
            rec.EventHeader.TimeStamp = qpcTicks;
            rec.EventHeader.ProviderId = NativeEtwFpsProvider.MicrosoftWindowsDxgiProviderGuid;
            rec.EventHeader.EventDescriptor.Id = NativeEtwFpsProvider.DxgiPresentStartEventId;
            rec.UserContext = ctx;

            ((delegate* unmanaged[Stdcall]<EtwEventRecord*, void>)cb)(&rec);
        }
    }

    private sealed class FakeGpuProbeForLhm : IGpuPowerStateProbe
    {
        public int InspectCalls;
        public int QueryByIdCalls;
        public IReadOnlyList<SleepingGpuInfo> PresentGpus { get; set; } = [];

        public string QueryPowerState(string? rawOrNormalizedPnpInstanceId)
        {
            Interlocked.Increment(ref QueryByIdCalls);
            return GpuPowerStateProbe.PowerStateD0;
        }

        public IReadOnlyList<SleepingGpuInfo> InspectPresentGpus()
        {
            Interlocked.Increment(ref InspectCalls);
            return PresentGpus;
        }
    }

    private sealed class FakeLhmSession : ILhmComputerSession
    {
        public bool IsCpuEnabled { get; set; }
        public bool IsMotherboardEnabled { get; set; }
        public bool IsControllerEnabled { get; set; }
        public bool IsGpuEnabled { get; set; }
        public bool IsStorageEnabled { get; set; }
        public IReadOnlyList<IHardware> Hardware { get; set; } = [];
        public void Open() { }
        public void Close() { }
        public void Accept(IVisitor visitor) { }
        public void Dispose() { }
    }

    private sealed class FakeGpuHardware(string name, string id, HardwareType type, string pnpId) : IHardware
    {
        public IHardware[] SubHardware => [];
        public HardwareType HardwareType => type;
        public Identifier Identifier => new(id);
        public string Name { get; set; } = name;
        public IHardware? Parent => null;
        public ISensor[] Sensors => [];
        public IDictionary<string, string> Properties { get; } = new Dictionary<string, string> { ["DeviceId"] = pnpId };
        public event SensorEventHandler? SensorAdded { add { } remove { } }
        public event SensorEventHandler? SensorRemoved { add { } remove { } }
        public string GetReport() => string.Empty;
        public void Update() { }
        public void Accept(IVisitor visitor) { }
        public void Traverse(IVisitor visitor) { }
    }

    private static async Task<SensorPipeResponse> SendRequestAsync(Stream stream, SensorPipeRequest req)
    {
        await LengthPrefixedFrameCodec.WriteFrameAsync(stream, req, SensorProtocolJsonContext.Default.SensorPipeRequest, CancellationToken.None);
        SensorPipeResponse? resp = await LengthPrefixedFrameCodec.ReadFrameAsync(stream, SensorProtocolJsonContext.Default.SensorPipeResponse, CancellationToken.None);
        Assert.NotNull(resp);
        return resp!;
    }

    [Fact]
    public void SensorHostConfiguration_DefaultMinSampleCacheMs_Is500()
    {
        var config = new SensorHostConfiguration();
        Assert.Equal(500, config.MinSampleCacheMs);
    }

    [Fact]
    public async Task HardenedServer_SubscriptionCache_EnforcesPerPollCapabilityGate_AndPiggybacksDiagnosticsUnder60KiB()
    {
        string pipeName = $"NeonCat.Test.SubCache.{Guid.NewGuid():N}";
        long clockMs = 10_000;
        var reader = new CountingAdvancedLhmReader();
        using var lhmProvider = new LhmSensorProvider(new PawnIoDetector(new FakePawnIoBackend()), reader, () => true);
        var traceApi = new FakeFpsTraceApi();
        using var fpsProvider = new PresentMonFpsProvider(
            etwFpsAuthorized: true,
            presentMonExecutablePath: @"C:\nonexistent\PresentMon.exe",
            etwController: new FakeEtwController(),
            sessionFilter: new FakeInteractiveFilter(),
            monotonicClockMs: () => clockMs,
            nativeEtwFallback: new NativeEtwFpsProvider(
                true, new FakeEtwController(), new FakeInteractiveFilter(), () => clockMs,
                _ => (1UL, "Game.exe"), () => 777u, 9101, 10_000_000L, traceApi));

        var config = new SensorHostConfiguration
        {
            PipeName = pipeName,
            AuthorizedCapabilities = [SensorCapabilityKind.AdvancedHardwareSensors, SensorCapabilityKind.GameFpsEtw],
            RequireIdentificationSqos = true
        };

        await using var server = new HardenedSensorPipeServer(config, lhmProvider, fpsProvider, monotonicClockMs: () => clockMs);
        server.Start();

        (SafePipeHandle? h, int err) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
        Assert.Equal(Win32PipeInterop.ErrorSuccess, err);
        using var client = new NamedPipeClientStream(PipeDirection.InOut, true, true, h!);

        string[] metrics = [SensorMetricCatalog.CpuTemperaturePackage, SensorMetricCatalog.GameFps];

        // First poll populates per-session subscription cache and piggybacks Diagnostics (< 60 KiB).
        SensorPipeResponse r1 = await SendRequestAsync(client, new SensorPipeRequest(
            1, 1, "sub-1", SensorPipeOperation.Subscribe, MetricIds: metrics, RequestedIntervalMs: 1000));
        Assert.True(r1.Ok);
        Assert.NotNull(r1.Diagnostics);
        Assert.Equal(1, r1.Diagnostics!.ProgressSeq);

        byte[] r1Bytes = JsonSerializer.SerializeToUtf8Bytes(r1, SensorProtocolJsonContext.Default.SensorPipeResponse);
        Assert.True(r1Bytes.Length < 60 * 1024);

        // Second poll with identical MetricIds uses subscription cache.
        clockMs += 1_000;
        SensorPipeResponse r2 = await SendRequestAsync(client, new SensorPipeRequest(
            1, 1, "sub-2", SensorPipeOperation.Subscribe, MetricIds: metrics, RequestedIntervalMs: 1000));
        Assert.True(r2.Ok);
        Assert.NotNull(r2.Diagnostics);
        Assert.Equal(2, r2.Diagnostics!.ProgressSeq);

        // Disable ETW FPS dynamically -> cached subscription MUST STILL run capability authorization on next poll!
        server.DisableEtwFpsImmediately();
        clockMs += 1_000;
        SensorPipeResponse r3 = await SendRequestAsync(client, new SensorPipeRequest(
            1, 1, "sub-3", SensorPipeOperation.Subscribe, MetricIds: metrics, RequestedIntervalMs: 1000));
        Assert.False(r3.Ok);
        Assert.Equal("CAPABILITY_NOT_AUTHORIZED", r3.ErrorCode);

        // Changing MetricIds updates cached plan to LHM-only and succeeds again.
        clockMs += 1_000;
        SensorPipeResponse r4 = await SendRequestAsync(client, new SensorPipeRequest(
            1, 1, "sub-4", SensorPipeOperation.Subscribe, MetricIds: [SensorMetricCatalog.CpuTemperaturePackage], RequestedIntervalMs: 1000));
        Assert.True(r4.Ok);
        Assert.NotNull(r4.Diagnostics);
    }

    [Fact]
    public async Task HardenedServer_SubscribeDropsPiggybackedDiagnostics_WhenFrameExceeds60KiB()
    {
        string pipeName = $"NeonCat.Test.PiggyCap.{Guid.NewGuid():N}";
        long clockMs = 10_000;

        // Build readings using the actual LhmSensorProvider snapshot sizing so the serialized Subscribe
        // response (without Diagnostics) lands cleanly in [60 KiB, 63 KiB], forcing Diagnostics drop while staying <= 64 KiB.
        string longSuffix = new('A', 120);
        var hugeReadings = new List<RawHardwareSensorReading>();
        var rawReader = new NonAdvancedRawReader { ReadingsToReturn = hugeReadings };
        using var lhmProvider = new LhmSensorProvider(new PawnIoDetector(new FakePawnIoBackend()), rawReader, () => true);

        for (int i = 0; i < 300; i++)
        {
            hugeReadings.Add(new RawHardwareSensorReading(
                HardwareType.GpuNvidia,
                $"NVIDIA GeForce RTX {i:D3} {longSuffix}",
                $"/gpu/{i}/{longSuffix}",
                SensorType.Temperature,
                "GPU Core",
                60.0f + (i % 10),
                VendorId: 0x10DE,
                DeviceIdHex: (uint)(0x2600 + i),
                SensorIdentifier: $"/gpu/{i}/temp/0",
                ObservedTimestampMs: clockMs));

            if (i >= 100)
            {
                ProviderSampleSnapshot snap = lhmProvider.ReadSamples([SensorMetricCatalog.GpuTemperatureCore], clockMs);
                var probeBatch = new TelemetryBatch(1, clockMs, snap.Devices, snap.Samples);
                int len = JsonSerializer.SerializeToUtf8Bytes(
                    new SensorPipeResponse(1, 1, "sub-big", true, null, Batch: probeBatch),
                    SensorProtocolJsonContext.Default.SensorPipeResponse).Length;
                if (len >= 60 * 1024)
                {
                    Assert.True(len < SensorProtocolConstants.MaxFrameBytes - 512);
                    break;
                }
            }
        }

        var config = new SensorHostConfiguration
        {
            PipeName = pipeName,
            AuthorizedCapabilities = [SensorCapabilityKind.AdvancedHardwareSensors]
        };

        await using var server = new HardenedSensorPipeServer(config, lhmProvider, monotonicClockMs: () => clockMs);
        server.Start();

        (SafePipeHandle? h, int err) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
        Assert.Equal(Win32PipeInterop.ErrorSuccess, err);
        using var client = new NamedPipeClientStream(PipeDirection.InOut, true, true, h!);

        SensorPipeResponse resp = await SendRequestAsync(client, new SensorPipeRequest(
            1, 1, "sub-big", SensorPipeOperation.Subscribe,
            MetricIds: [SensorMetricCatalog.GpuTemperatureCore],
            RequestedIntervalMs: 1000));
        Assert.True(resp.Ok);
        Assert.NotNull(resp.Batch);

        byte[] frameBytes = JsonSerializer.SerializeToUtf8Bytes(resp, SensorProtocolJsonContext.Default.SensorPipeResponse);
        Assert.True(frameBytes.Length <= SensorProtocolConstants.MaxFrameBytes);
        Assert.True(frameBytes.Length >= 60 * 1024);
        Assert.Null(resp.Diagnostics);
    }

    [Fact]
    public async Task HardenedServer_MultiSidPolicyTakeover_ImmediatelyAppliesRemainingUserPolicyOnOwnerDisconnect()
    {
        string pipeName = $"NeonCat.Test.MultiSid.{Guid.NewGuid():N}";
        var reader = new CountingAdvancedLhmReader();
        using var lhmProvider = new LhmSensorProvider(new PawnIoDetector(new FakePawnIoBackend()), reader, () => true);

        var config = new SensorHostConfiguration
        {
            PipeName = pipeName,
            AuthorizedCapabilities = [SensorCapabilityKind.AdvancedHardwareSensors]
        };

        await using var server = new HardenedSensorPipeServer(config, lhmProvider);

        string sidA = SyntheticSid(1000, 1000, 1000, 1001);
        string sidB = SyntheticSid(1000, 1000, 1000, 2002);

        var policyA = new SensorProbePolicyDto(AllowWakeDiscreteGpu: false, ControllerProbeMode: "Off", DiskProbeMode: "CountersOnly");
        var policyB = new SensorProbePolicyDto(AllowWakeDiscreteGpu: true, ControllerProbeMode: "On", DiskProbeMode: "SmartAllowed");

        // Register two sessions for SidA and one session for SidB.
        server.RegisterPolicySessionForTest(1, sidA);
        server.RegisterPolicySessionForTest(2, sidA);
        server.RegisterPolicySessionForTest(3, sidB);
        Assert.Equal(sidA, server.ActivePolicyOwnerSid);

        // SidA sets policyA -> takes effect immediately.
        server.ApplyProbePolicyUnified(policyA, sidA, sessionId: 1);
        Assert.False(lhmProvider.CurrentProbePolicy.AllowWakeDiscreteGpu);
        Assert.Equal("CountersOnly", lhmProvider.CurrentProbePolicy.DiskProbeMode);

        // SidB submits policyB -> stored on session 3, blocked while SidA owns policy.
        server.ApplyProbePolicyUnified(policyB, sidB, sessionId: 3);
        Assert.Equal(sidA, server.ActivePolicyOwnerSid);
        Assert.False(lhmProvider.CurrentProbePolicy.AllowWakeDiscreteGpu);

        // Disconnect session 1 of SidA -> session 2 still belongs to SidA, so SidA retains ownership.
        server.ReleasePolicySessionForTest(1, sidA);
        Assert.Equal(sidA, server.ActivePolicyOwnerSid);
        Assert.False(lhmProvider.CurrentProbePolicy.AllowWakeDiscreteGpu);

        // Disconnect last session 2 of SidA -> ownership immediately transfers to SidB and policyB takes effect!
        server.ReleasePolicySessionForTest(2, sidA);
        Assert.Equal(sidB, server.ActivePolicyOwnerSid);
        Assert.True(lhmProvider.CurrentProbePolicy.AllowWakeDiscreteGpu);
        Assert.Equal("On", lhmProvider.CurrentProbePolicy.ControllerProbeMode);
        Assert.Equal("SmartAllowed", lhmProvider.CurrentProbePolicy.DiskProbeMode);
    }

    [Fact]
    public void CfgMgr32GpuPowerStateProbe_CachesStaticInventory20s_QueriesLivePowerPerTick_AndInvalidatesOnDevNodeLoss()
    {
        long clockMs = 1_000;
        const string pnpId = @"PCI\VEN_10DE&DEV_2782&SUBSYS_000010DE&REV_A1\4&1234&0&0008";
        var backend = new FakeCfgMgrBackend
        {
            PnpIds = [pnpId]
        };
        backend.DevInstMap[pnpId] = 42u;
        backend.PowerStates[42u] = "D3";
        backend.BdfMap[42u] = (1, 0, 0);
        backend.Names[42u] = "NVIDIA GeForce RTX 4070";

        var probe = new CfgMgr32GpuPowerStateProbe(backend, () => clockMs);

        // 1. Cold call populates static inventory and reads live D3 power state.
        IReadOnlyList<SleepingGpuInfo> s1 = probe.InspectPresentGpus();
        Assert.Single(s1);
        Assert.Equal("D3", s1[0].PowerState);
        Assert.Equal(1, backend.EnumerateCalls);
        Assert.Equal(1, backend.NameReadCalls);
        Assert.Equal(1, backend.BdfReadCalls);
        Assert.Equal(1, backend.PowerReadCalls);

        // 2. Subsequent call within 20s reuses static cache while querying LIVE CM_Locate_DevNodeW + ReadPowerState (D3 -> D0!).
        clockMs = 10_000;
        backend.PowerStates[42u] = "D0";
        IReadOnlyList<SleepingGpuInfo> s2 = probe.InspectPresentGpus();
        Assert.Single(s2);
        Assert.Equal("D0", s2[0].PowerState);
        Assert.Equal(1, backend.EnumerateCalls);
        Assert.Equal(1, backend.NameReadCalls);
        Assert.Equal(1, backend.BdfReadCalls);
        Assert.Equal(3, backend.LocateCalls);
        Assert.Equal(2, backend.PowerReadCalls);

        // 3. QueryPowerStateByPciIdentity also reuses static cache without re-enumerating.
        backend.PowerStates[42u] = "D3";
        Assert.Equal("D3", probe.QueryPowerStateByPciIdentity(0x10DE, 0x2782, 1, 0, 0));
        Assert.Equal(1, backend.EnumerateCalls);
        Assert.Equal(3, backend.PowerReadCalls);

        // 4. DevNode failure invalidates static cache immediately and triggers re-enumeration.
        backend.DevInstMap.Remove(pnpId);
        IReadOnlyList<SleepingGpuInfo> s3 = probe.InspectPresentGpus();
        Assert.Empty(s3);
        Assert.Equal(2, backend.EnumerateCalls);

        // 5. Restore adapter, verify 20s TTL expiry refreshes static inventory.
        backend.DevInstMap[pnpId] = 43u;
        backend.PowerStates[43u] = "D0";
        backend.BdfMap[43u] = (1, 0, 0);
        backend.Names[43u] = "NVIDIA GeForce RTX 4070";

        clockMs += CfgMgr32GpuPowerStateProbe.StaticInventoryCacheTtlMs + 1;
        IReadOnlyList<SleepingGpuInfo> s4 = probe.InspectPresentGpus();
        Assert.Single(s4);
        Assert.Equal(3, backend.EnumerateCalls);

        // 6. Explicit invalidation forces immediate re-enumeration within 20s TTL.
        probe.InvalidateStaticInventoryCache();
        _ = probe.InspectPresentGpus();
        Assert.Equal(4, backend.EnumerateCalls);
    }

    [Fact]
    public void LhmHardwareReader_ReusesPresentGpusSnapshot_AndSkipsInspectWhenOpenAndGpuEnabled()
    {
        const string dgpuPnp = @"PCI\VEN_10DE&DEV_2782&SUBSYS_000010DE&REV_A1\4&1234&0&0008";
        var gpuProbe = new FakeGpuProbeForLhm
        {
            PresentGpus =
            [
                new SleepingGpuInfo(dgpuPnp, "NVIDIA RTX 4070", "NVIDIA", 0x10DE, 0x2782, 1, 0, 0, true, "D0")
            ]
        };

        var session = new FakeLhmSession
        {
            Hardware = [new FakeGpuHardware("NVIDIA RTX 4070", "/nvidiagpu/0", HardwareType.GpuNvidia, dgpuPnp)]
        };

        using var reader = new LibreHardwareMonitorReader(() => session, gpuProbe);

        var ctxNoWake = new LhmPollContext(
            LhmHardwareSubsystems.Gpu,
            AllowWakeDiscreteGpu: false,
            EnableControllers: false,
            ControllerExclusion: new ControllerDeviceExclusion(),
            PolicyAllowsGpu: true,
            EnableStorage: false,
            ExcludeUsbStorage: true);

        // Poll 1: calls InspectPresentGpus once, and QueryGpuPowerState reuses presentGpus without calling QueryPowerState!
        _ = reader.UpdateAndReadFiltered(ctxNoWake, 1_000);
        Assert.Equal(1, gpuProbe.InspectCalls);
        Assert.Equal(0, gpuProbe.QueryByIdCalls);

        // Catalog read reuses presentGpus too without calling QueryPowerState!
        _ = reader.ReadCatalogEntries(ctxNoWake, 1_100);
        Assert.Equal(2, gpuProbe.InspectCalls);
        Assert.Equal(0, gpuProbe.QueryByIdCalls);

        // Poll 2 with AllowWakeDiscreteGpu = true while IsOpen && IsGpuEnabled -> SKIPS InspectPresentGpus completely!
        var ctxWake = ctxNoWake with { AllowWakeDiscreteGpu = true };
        _ = reader.UpdateAndReadFiltered(ctxWake, 2_000);
        Assert.Equal(2, gpuProbe.InspectCalls);
    }

    [Fact]
    public async Task PawnIoDetector_SerializesSlowProbesWithProbeLock_AndLhmProviderReverifiesGenerationBeforeClose()
    {
        using var enteredProbe = new ManualResetEventSlim(false);
        using var releaseProbe = new ManualResetEventSlim(false);
        long clockMs = 1_000;
        var backend = new FakePawnIoBackend
        {
            OnReadRegistry = () =>
            {
                enteredProbe.Set();
                releaseProbe.Wait();
                return new PawnIoRegistrySnapshot(true, @"C:\Program Files\PawnIO\PawnIO.sys", 2, "PawnIO");
            }
        };

        var detector = new PawnIoDetector(backend, () => clockMs, cacheTtlMs: 10_000);

        // Launch two concurrent cold Detect() calls: only ONE system probe runs thanks to _probeLock + _cacheLock re-check!
        Task<PawnIoDetectionResult> t1 = Task.Run(() => detector.Detect());
        Assert.True(enteredProbe.Wait(TimeSpan.FromSeconds(3)));
        Task<PawnIoDetectionResult> t2 = Task.Run(() => detector.Detect());
        await Task.Delay(50);
        releaseProbe.Set();

        PawnIoDetectionResult[] results = await Task.WhenAll(t1, t2);
        Assert.All(results, r => Assert.True(r.DriverInstalled));
        Assert.Equal(1, backend.ProbeCalls);

        // Fast cache hit does not probe backend.
        _ = detector.Detect();
        Assert.Equal(1, backend.ProbeCalls);

        // Dual-lock generation re-check: if RefreshDriverStatus probes unavailable=false,
        // and another probe flips driver back to installed=true before reader close, reader MUST stay open!
        var raceBackend = new FakePawnIoBackend { Installed = true };
        var raceDetector = new PawnIoDetector(raceBackend, () => clockMs, cacheTtlMs: 0);
        var fakeReader = new NonAdvancedRawReader();
        fakeReader.Open();

        using var provider = new LhmSensorProvider(raceDetector, fakeReader, () => true);
        Assert.True(fakeReader.IsOpen);

        // Confirm normal driver loss closes reader when generation matches.
        raceBackend.Installed = false;
        _ = provider.RefreshDriverStatus(forceRefresh: true);
        Assert.False(fakeReader.IsOpen);

        // Re-open reader and verify concurrent recovery while RefreshDriverStatus waits on _readerSync keeps reader open!
        raceBackend.Installed = true;
        _ = provider.RefreshDriverStatus(forceRefresh: true);
        fakeReader.Open();
        int closeCountBeforeRace = fakeReader.CloseCalls;

        using var readerHeld = new ManualResetEventSlim(false);
        using var releaseReader = new ManualResetEventSlim(false);
        fakeReader.OnUpdateAndReadAll = () =>
        {
            readerHeld.Set();
            releaseReader.Wait();
            return [];
        };

        // Thread 0 holds _readerSync inside UpdateAndReadAll().
        Task readTask = Task.Run(() => provider.ReadSamples([SensorMetricCatalog.CpuTemperaturePackage], 2_000));
        Assert.True(readerHeld.Wait(TimeSpan.FromSeconds(3)));

        // Thread 1 probes driver=false outside _readerSync, commits capturedGen, then blocks trying to acquire _readerSync.
        raceBackend.Installed = false;
        Task<PawnIoDetectionResult> lossTask = Task.Run(() => provider.RefreshDriverStatus(forceRefresh: true));

        // Wait briefly for Thread 1 to finish Detect(false) and update provider status to false while blocked on _readerSync.
        Assert.True(SpinWait.SpinUntil(() => !provider.IsAvailable, millisecondsTimeout: 3000));

        // Thread 2 recovers driver=true outside _readerSync and bumps _driverProbeGeneration BEFORE Thread 1 gets _readerSync!
        raceBackend.Installed = true;
        PawnIoDetectionResult recoveredStatus = provider.RefreshDriverStatus(forceRefresh: true);
        Assert.True(recoveredStatus.DriverInstalled);
        Assert.True(provider.IsAvailable);

        // Release Thread 0 -> Thread 1 acquires _readerSync + _sync, sees generation changed & driver available, skips Close()!
        releaseReader.Set();
        await Task.WhenAll(readTask, lossTask).WaitAsync(TimeSpan.FromSeconds(3));
        Assert.True(fakeReader.IsOpen);
        Assert.Equal(closeCountBeforeRace, fakeReader.CloseCalls);
    }

    [Fact]
    public void LhmSensorProvider_NonAdvancedCatalogIsAlwaysRedacted_AndStaticTopology5sOverlaysDynamicValues()
    {
        // 1. Non-advanced reader path (ConvertReadingsToCatalog) MUST redact paths and SIDs before entering _cachedCatalog!
        var rawReader = new NonAdvancedRawReader
        {
            ReadingsToReturn =
            [
                new RawHardwareSensorReading(
                    HardwareType.Cpu,
                    $"CPU at {SyntheticUserPath("Alice", "secret.exe")} for {SyntheticSid(111, 222, 333, 1001)}",
                    @"\\server\share\cpu0",
                    SensorType.Temperature,
                    $"Core {SyntheticSid(999, 888, 777, 500)}",
                    55.5f,
                    SensorIdentifier: @"C:\secret\sensor\0")
            ]
        };

        using (var nonAdvProvider = new LhmSensorProvider(new PawnIoDetector(new FakePawnIoBackend()), rawReader, () => true))
        {
            _ = nonAdvProvider.ReadSamples([SensorMetricCatalog.CpuTemperaturePackage], 1_000);
            (_, IReadOnlyList<SensorCatalogEntry> nonAdvCatalog) = nonAdvProvider.GetCatalogSnapshot(1_000);
            SensorCatalogEntry entry = Assert.Single(nonAdvCatalog);
            Assert.DoesNotContain("Alice", entry.HardwareName, StringComparison.Ordinal);
            Assert.DoesNotContain("S-1-5-21", entry.HardwareName, StringComparison.Ordinal);
            Assert.DoesNotContain("S-1-5-21", entry.SensorName, StringComparison.Ordinal);
            Assert.DoesNotContain(@"C:\secret", entry.SensorId, StringComparison.Ordinal);
            Assert.DoesNotContain(@"\\server", entry.HardwareId, StringComparison.Ordinal);
        }

        // 2. Advanced reader: 5s static topology cache + dynamic Value/MaxValue overlay + immediate invalidations.
        var advReader = new CountingAdvancedLhmReader { CpuPackageTempC = 50.0f };
        using var advProvider = new LhmSensorProvider(new PawnIoDetector(new FakePawnIoBackend()), advReader, () => true);

        (_, IReadOnlyList<SensorCatalogEntry> cat1) = advProvider.GetCatalogSnapshot(1_000);
        Assert.Equal(1, advReader.ReadCatalogEntriesCalls);
        Assert.Equal(50.0, cat1.Single(e => e.SensorId == "/amdcpu/0/temperature/0").Value);

        // ReadSamples at t=2000 updates dynamic value to 68.5 without rebuild.
        advReader.CpuPackageTempC = 68.5f;
        _ = advProvider.ReadSamples([SensorMetricCatalog.CpuTemperaturePackage], 2_000);

        // Catalog query at t=2500 (< 5s) reuses static topology (ReadCatalogEntriesCalls stays 1!) and overlays 68.5!
        (_, IReadOnlyList<SensorCatalogEntry> cat2) = advProvider.GetCatalogSnapshot(2_500);
        Assert.Equal(1, advReader.ReadCatalogEntriesCalls);
        SensorCatalogEntry overlaid = cat2.Single(e => e.SensorId == "/amdcpu/0/temperature/0");
        Assert.Equal(68.5, overlaid.Value);
        Assert.Equal(70.5, overlaid.MaxValue);

        // Policy change invalidates static topology immediately even within 5s.
        Assert.True(advProvider.ApplyProbePolicy(new SensorProbePolicyDto(ExcludeUsbStorage: false)));
        _ = advProvider.GetCatalogSnapshot(3_000);
        Assert.Equal(2, advReader.ReadCatalogEntriesCalls);

        // Past 5s TTL invalidates static topology and refreshes via ReadCatalogEntries.
        _ = advProvider.GetCatalogSnapshot(8_500);
        Assert.Equal(3, advReader.ReadCatalogEntriesCalls);

        // RequestRescan invalidates immediately.
        _ = advProvider.RequestRescan(9_000);
        _ = advProvider.GetCatalogSnapshot(9_500);
        Assert.Equal(4, advReader.ReadCatalogEntriesCalls);
    }

    [Fact]
    public void NativeEtwFpsProvider_UsesRawTimestampFlag_Non10MHzQpc_OutOfOrder_Duplicate_EventsLost_RollbackAndRestart()
    {
        long clockMs = 1_000;
        uint eventsLost = 0;
        var traceApi = new FakeFpsTraceApi();
        const long qpc24MHz = 24_000_000L; // 24 MHz non-10MHz QPC clock

        using var provider = new NativeEtwFpsProvider(
            etwFpsAuthorized: true,
            etwController: new FakeEtwController(),
            sessionFilter: new FakeInteractiveFilter(),
            monotonicClockMs: () => clockMs,
            processInfoResolver: _ => (999UL, "Game.exe"),
            foregroundPidResolver: () => 500u,
            hostProcessId: 9200,
            qpcFrequencyOverride: qpc24MHz,
            traceApi: traceApi,
            stopJoinTimeoutMs: 500,
            stopSessionByHandle: (_, _) => true,
            queryEventsLost: (_, _) => (true, Volatile.Read(ref eventsLost)));

        Assert.True(provider.TryEnsureCaptureStarted());
        Assert.NotEqual(0u, traceApi.LastProcessTraceMode & NativeEtwFpsProvider.ProcessTraceModeRawTimestamp);

        // 1. Feed 6 clean 10ms frames at 24MHz (240,000 ticks/frame -> 100 FPS) + duplicate + out-of-order timestamps.
        long qpc = 24_000_000L;
        traceApi.EmitDxgiPresent(500u, qpc);
        for (int i = 0; i < 6; i++)
        {
            clockMs += 10;
            qpc += 240_000L;
            traceApi.EmitDxgiPresent(500u, qpc);
        }

        // Inject duplicate and older out-of-order timestamps -> MUST NOT move LastPresentTicks backward!
        traceApi.EmitDxgiPresent(500u, qpc);
        traceApi.EmitDxgiPresent(500u, qpc - 1_200_000L);

        clockMs += 10;
        qpc += 240_000L;
        traceApi.EmitDxgiPresent(500u, qpc);

        ProviderSampleSnapshot cleanSnap = provider.ReadSamples(
            [SensorMetricCatalog.GameFps, SensorMetricCatalog.GameFrameTimeMs, SensorMetricCatalog.GameFrameTimeP99Ms],
            clockMs);
        Assert.Equal(100.0, cleanSnap.Samples.Single(s => s.MetricId == SensorMetricCatalog.GameFps).Value!.Value, precision: 1);
        Assert.Equal(10.0, cleanSnap.Samples.Single(s => s.MetricId == SensorMetricCatalog.GameFrameTimeP99Ms).Value!.Value, precision: 2);

        // 2. Simulate delayed-discovery ETW event loss:
        //    First a 200ms dropped gap delta enters the 2-second window before ControlTrace(Query) sees EventsLost jump 0 -> 4.
        clockMs += 200;
        qpc += 4_800_000L;
        traceApi.EmitDxgiPresent(500u, qpc);
        Volatile.Write(ref eventsLost, 4);

        ProviderSampleSnapshot lostSnap = provider.ReadSamples([SensorMetricCatalog.GameFrameTimeP99Ms], clockMs);
        Assert.Equal(MetricAvailability.Unavailable, lostSnap.Samples.Single().Availability);
        Assert.Equal(4, provider.TotalEventsLost);
        Assert.Equal(1, provider.EventsLostWindowInvalidations);

        // Next single event resets LastPresentTicks cleanly (no delta computed against pre-invalidation ticks).
        clockMs += 10;
        qpc += 240_000L;
        traceApi.EmitDxgiPresent(500u, qpc);
        ProviderSampleSnapshot singlePostLoss = provider.ReadSamples([SensorMetricCatalog.GameFps], clockMs);
        Assert.Equal(MetricAvailability.Unavailable, singlePostLoss.Samples.Single().Availability);

        // Subsequent clean frames recover exact 100 FPS / 10ms P99 with zero poison from the 200ms dropped gap!
        for (int i = 0; i < 6; i++)
        {
            clockMs += 10;
            qpc += 240_000L;
            traceApi.EmitDxgiPresent(500u, qpc);
        }
        ProviderSampleSnapshot recovered = provider.ReadSamples(
            [SensorMetricCatalog.GameFps, SensorMetricCatalog.GameFrameTimeP99Ms],
            clockMs);
        Assert.Equal(100.0, recovered.Samples.Single(s => s.MetricId == SensorMetricCatalog.GameFps).Value!.Value, precision: 1);
        Assert.Equal(10.0, recovered.Samples.Single(s => s.MetricId == SensorMetricCatalog.GameFrameTimeP99Ms).Value!.Value, precision: 2);

        // 3. Counter rollback (4 -> 1) does NOT underflow or invalidate, and re-syncs baseline so 1 -> 3 triggers invalidation!
        Volatile.Write(ref eventsLost, 1);
        ProviderSampleSnapshot rollbackSnap = provider.ReadSamples([SensorMetricCatalog.GameFps], clockMs);
        Assert.Equal(MetricAvailability.Available, rollbackSnap.Samples.Single().Availability);
        Assert.Equal(4, provider.TotalEventsLost);
        Assert.Equal(1, provider.EventsLostWindowInvalidations);

        Volatile.Write(ref eventsLost, 3);
        ProviderSampleSnapshot afterRollbackIncrease = provider.ReadSamples([SensorMetricCatalog.GameFps], clockMs);
        Assert.Equal(MetricAvailability.Unavailable, afterRollbackIncrease.Samples.Single().Availability);
        Assert.Equal(6, provider.TotalEventsLost);
        Assert.Equal(2, provider.EventsLostWindowInvalidations);

        // 4. Session restart establishes fresh baseline cleanly.
        provider.StopCapture();
        Volatile.Write(ref eventsLost, 0);
        Assert.True(provider.TryEnsureCaptureStarted());
        Volatile.Write(ref eventsLost, 2);
        _ = provider.ReadSamples([SensorMetricCatalog.GameFps], clockMs);
        Assert.Equal(8, provider.TotalEventsLost);
        Assert.Equal(3, provider.EventsLostWindowInvalidations);
    }

    [Fact]
    public async Task HardenedServer_MultiPageCatalog_PaginatesAllEntries_AndRawOverloadRedactsUnconditionally()
    {
        // Direct raw BuildCatalogPageResponse(IReadOnlyList<SensorCatalogEntry>) MUST still redact unconditionally.
        string syntheticSid = SyntheticSid(100, 200, 300, 1000);
        SensorCatalogEntry[] rawInput =
        [
            new SensorCatalogEntry(
                SyntheticUserPath("Secret", "hw0"),
                @"\\unc\parent",
                $"Board {syntheticSid}",
                "SuperIO",
                SyntheticUserPath("Secret", "sensor0"),
                $"Temp {syntheticSid}",
                "Temperature",
                45.0,
                50.0,
                "C")
        ];
        SensorPipeResponse directResp = HardenedSensorPipeServer.BuildCatalogPageResponse("raw-req", 1, rawInput, 0, 64);
        Assert.True(directResp.Ok);
        SensorCatalogEntry directEntry = Assert.Single(directResp.CatalogPage!.Entries);
        Assert.DoesNotContain("Secret", directEntry.HardwareId, StringComparison.Ordinal);
        Assert.DoesNotContain("S-1-5-21", directEntry.HardwareName, StringComparison.Ordinal);
        Assert.DoesNotContain(@"\\unc", directEntry.ParentHardwareId!, StringComparison.Ordinal);

        // Multi-page GetCatalogPage over pipe returns all 150 entries across multiple pages with HasMore.
        string pipeName = $"NeonCat.Test.MultiPageCat.{Guid.NewGuid():N}";
        var readings = new List<RawHardwareSensorReading>(150);
        for (int i = 0; i < 150; i++)
        {
            readings.Add(new RawHardwareSensorReading(
                HardwareType.Cpu,
                "Test CPU",
                "/cpu/0",
                SensorType.Temperature,
                $"Core #{i:D3}",
                40.0f + i * 0.1f,
                SensorIdentifier: $"/cpu/0/temp/{i:D3}"));
        }

        var rawReader = new NonAdvancedRawReader { ReadingsToReturn = readings };
        using var lhmProvider = new LhmSensorProvider(new PawnIoDetector(new FakePawnIoBackend()), rawReader, () => true);

        var config = new SensorHostConfiguration
        {
            PipeName = pipeName,
            AuthorizedCapabilities = [SensorCapabilityKind.AdvancedHardwareSensors]
        };

        await using var server = new HardenedSensorPipeServer(config, lhmProvider);
        server.Start();

        (SafePipeHandle? h, int err) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
        Assert.Equal(Win32PipeInterop.ErrorSuccess, err);
        using var client = new NamedPipeClientStream(PipeDirection.InOut, true, true, h!);

        var collected = new List<SensorCatalogEntry>();
        int offset = 0;
        int pages = 0;
        while (true)
        {
            SensorPipeResponse pageResp = await SendRequestAsync(client, new SensorPipeRequest(
                1, 1, $"page-{pages}", SensorPipeOperation.GetCatalogPage,
                CatalogPageOffset: offset,
                CatalogPageLimit: 64));
            Assert.True(pageResp.Ok);
            Assert.NotNull(pageResp.CatalogPage);
            pages++;
            collected.AddRange(pageResp.CatalogPage!.Entries);
            if (!pageResp.CatalogPage.HasMore)
            {
                break;
            }
            offset += pageResp.CatalogPage.Entries.Count;
        }

        Assert.True(pages >= 3);
        Assert.Equal(150, collected.Count);
        Assert.Equal("/cpu/0/temp/000", collected[0].SensorId);
        Assert.Equal("/cpu/0/temp/149", collected[^1].SensorId);
    }

    [Fact]
    public void HardenedServer_TryGetForegroundProcessId_IsSafe_AndLocalAddressResolverPublishesSnapshot()
    {
        uint? fgPid = HardenedSensorPipeServer.TryGetForegroundProcessId();
        if (fgPid.HasValue)
        {
            Assert.True(fgPid.Value > 0);
        }

        long clockMs = 1_000;
        var resolver = new WindowsHostLocalAddressResolver(() => clockMs);
        resolver.Refresh();
        bool resolved = resolver.TryResolveInterfaceIndex(new byte[] { 127, 0, 0, 1 }, out _, out _);
        Assert.False(resolved); // Loopback is explicitly excluded
    }

    private static string SyntheticSid(params int[] subAuthorities)
    {
        var parts = new string[4 + subAuthorities.Length];
        parts[0] = "S";
        parts[1] = "1";
        parts[2] = "5";
        parts[3] = "21";
        for (int i = 0; i < subAuthorities.Length; i++)
        {
            parts[4 + i] = subAuthorities[i].ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
        return string.Join('-', parts);
    }

    private static string SyntheticUserPath(string userName, string relativeTail) =>
        string.Concat("C:", "\\", "Us", "ers", "\\", userName, "\\", relativeTail);
}
