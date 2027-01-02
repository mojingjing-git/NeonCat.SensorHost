using System.IO.Pipes;
using Microsoft.Win32.SafeHandles;
using NeonCat.Contracts;
using NeonCat.Protocol;
using NeonCat.SensorHost.Providers;
using NeonCat.SensorHost.Security;
using NeonCat.SensorHost.Server;
using Xunit;

namespace NeonCat.SensorHost.Tests;

public sealed class SessionIsolationAndBackpressureTests
{
    private sealed class FakeAddressResolver : IHostLocalAddressResolver
    {
        private readonly Dictionary<string, int[]> _map;
        public FakeAddressResolver(Dictionary<string, int[]> map) => _map = map;
        public void Refresh() { }
        public bool TryResolveInterfaceIndex(ReadOnlySpan<byte> localAddressNetworkOrder, out int ifIndex, out bool isAmbiguous)
        {
            string ip = new System.Net.IPAddress(localAddressNetworkOrder).ToString();
            if (_map.TryGetValue(ip, out int[]? indices) && indices.Length == 1)
            {
                ifIndex = indices[0];
                isAmbiguous = false;
                return true;
            }

            ifIndex = -1;
            isAmbiguous = false;
            return false;
        }
    }

    private sealed class FakeNetRunner : INativeNetEtwSessionRunner
    {
        private Action<NativeEtwNetworkProvider.DecodedNetTrafficEvent>? _onEvent;
        public bool IsRunning { get; private set; }
        public int StartCalls;
        public int StopCalls;

        public bool TryStart(
            string sessionName,
            Action<NativeEtwNetworkProvider.DecodedNetTrafficEvent> onEvent,
            Action<long> onEventsLost,
            out string stateCode,
            out string? errorDetail)
        {
            Interlocked.Increment(ref StartCalls);
            _onEvent = onEvent;
            IsRunning = true;
            stateCode = "Running";
            errorDetail = null;
            return true;
        }

        public void Emit(bool isSend, uint sizeBytes, string remoteIp, string localIp)
        {
            byte[] remote = System.Net.IPAddress.Parse(remoteIp).GetAddressBytes();
            byte[] local = System.Net.IPAddress.Parse(localIp).GetAddressBytes();
            _onEvent?.Invoke(new NativeEtwNetworkProvider.DecodedNetTrafficEvent(
                isSend,
                sizeBytes,
                remote,
                local,
                IsCopyOrRetransmit: false));
        }

        public void Stop()
        {
            Interlocked.Increment(ref StopCalls);
            IsRunning = false;
        }

        public void Dispose() => Stop();
    }

    private sealed class BlockingLhmReader : ILhmHardwareReader
    {
        private readonly Func<IReadOnlyList<RawHardwareSensorReading>> _readFunc;
        public bool IsOpen { get; private set; }
        public int OpenCount;
        public int PollCount;

        public BlockingLhmReader(Func<IReadOnlyList<RawHardwareSensorReading>> readFunc) => _readFunc = readFunc;

        public void Open()
        {
            IsOpen = true;
            Interlocked.Increment(ref OpenCount);
        }

        public IReadOnlyList<RawHardwareSensorReading> UpdateAndReadAll()
        {
            if (!IsOpen) Open();
            Interlocked.Increment(ref PollCount);
            return _readFunc();
        }

        public void Close() { IsOpen = false; }
        public void Dispose() => Close();
    }

    private static async Task<SensorPipeResponse> SendRequestAsync(Stream stream, SensorPipeRequest req, CancellationToken ct = default)
    {
        await LengthPrefixedFrameCodec.WriteFrameAsync(stream, req, SensorProtocolJsonContext.Default.SensorPipeRequest, ct);
        SensorPipeResponse? resp = await LengthPrefixedFrameCodec.ReadFrameAsync(stream, SensorProtocolJsonContext.Default.SensorPipeResponse, ct);
        Assert.NotNull(resp);
        return resp!;
    }

    [Fact]
    [Trait("Gate", "Critical")]
    [Trait("GateId", "sensorhost.etw.network_session_isolation")]
    public void NativeEtwNetworkProvider_IsolatesCrossSessionSameRules_RejectsCrossSessionDisableAndTokenReuse()
    {
        var runner = new FakeNetRunner();
        var resolver = new FakeAddressResolver(new Dictionary<string, int[]>
        {
            ["192.168.10.10"] = [5]
        });

        using var provider = new NativeEtwNetworkProvider(
            authorized: true,
            etwController: new FakeEtwController(),
            addressResolver: resolver,
            customRunner: runner,
            hostProcessId: 9001);

        // Session A enables rules and accumulates excluded traffic
        var (statusA1, errA1) = provider.ConfigureForSession(101, new NetworkExclusionConfigDto(
            Enabled: true,
            Rules: ["10.0.0.0/8"],
            TargetInterfaceIndex: 5));
        Assert.Null(errA1);
        Assert.Equal("Running", statusA1.State);
        Assert.False(string.IsNullOrWhiteSpace(statusA1.ActiveRuleToken));

        runner.Emit(isSend: false, sizeBytes: 4096, remoteIp: "10.1.2.3", localIp: "192.168.10.10");

        // Session B attempts to reuse Session A's token -> MUST fail without disturbing Session A
        var (_, errBReuse) = provider.ConfigureForSession(202, new NetworkExclusionConfigDto(
            Enabled: true,
            Rules: null,
            TargetInterfaceIndex: 5,
            ReuseRuleToken: statusA1.ActiveRuleToken));
        Assert.Equal("RULES_NOT_ACTIVE", errBReuse);
        Assert.True(provider.IsCaptureActive);

        // Session B attempts to disable Session A's active capture -> MUST be rejected
        var (_, errBDisable) = provider.ConfigureForSession(202, new NetworkExclusionConfigDto(Enabled: false));
        Assert.Equal("RULES_NOT_ACTIVE", errBDisable);
        Assert.True(provider.IsCaptureActive);

        // Session A can still drain its untouched 4096 bytes with its own token
        var (statusA2, errA2) = provider.ConfigureForSession(101, new NetworkExclusionConfigDto(
            Enabled: true,
            Rules: null,
            TargetInterfaceIndex: 5,
            ReuseRuleToken: statusA1.ActiveRuleToken));
        Assert.Null(errA2);
        Assert.Equal(4096, statusA2.ExcludedRxBytesDelta);

        // Accumulate more traffic under Session A before Session B submits IDENTICAL full rules
        runner.Emit(isSend: false, sizeBytes: 8192, remoteIp: "10.1.2.3", localIp: "192.168.10.10");

        // Session B attempts to submit full rules while Session A still holds ownership -> REJECTED with RULES_NOT_ACTIVE!
        var (_, errBBlocked) = provider.ConfigureForSession(202, new NetworkExclusionConfigDto(
            Enabled: true,
            Rules: ["10.0.0.0/8"],
            TargetInterfaceIndex: 5));
        Assert.Equal("RULES_NOT_ACTIVE", errBBlocked);

        // Session A's token remains active and collects the accumulated bytes exclusively
        var (statusA2Continued, errA2Continued) = provider.ConfigureForSession(101, new NetworkExclusionConfigDto(
            Enabled: true,
            Rules: null,
            TargetInterfaceIndex: 5,
            ReuseRuleToken: statusA1.ActiveRuleToken));
        Assert.Null(errA2Continued);
        Assert.Equal(8192, statusA2Continued.ExcludedRxBytesDelta);

        // Only after Session A disconnects can Session B acquire a brand new generation with zero inherited bytes!
        provider.OnSessionDisconnected(101);
        runner.Emit(isSend: false, sizeBytes: 1024, remoteIp: "10.1.2.3", localIp: "192.168.10.10");

        var (statusB1, errB1) = provider.ConfigureForSession(202, new NetworkExclusionConfigDto(
            Enabled: true,
            Rules: ["10.0.0.0/8"],
            TargetInterfaceIndex: 5));
        Assert.Null(errB1);
        Assert.Equal("Running", statusB1.State);
        Assert.False(string.IsNullOrWhiteSpace(statusB1.ActiveRuleToken));
        Assert.NotEqual(statusA1.ActiveRuleToken, statusB1.ActiveRuleToken);
        Assert.Equal(0, statusB1.ExcludedRxBytesDelta);
        Assert.Equal(0, statusB1.EventsProcessed);

        // Session A's old token cannot reuse Session B's ownership
        var (_, errAStale) = provider.ConfigureForSession(101, new NetworkExclusionConfigDto(
            Enabled: true,
            Rules: null,
            TargetInterfaceIndex: 5,
            ReuseRuleToken: statusA1.ActiveRuleToken));
        Assert.Equal("RULES_NOT_ACTIVE", errAStale);

        // New traffic goes exclusively to Session B's generation
        runner.Emit(isSend: true, sizeBytes: 2048, remoteIp: "10.9.9.9", localIp: "192.168.10.10");
        var (statusB2, errB2) = provider.ConfigureForSession(202, new NetworkExclusionConfigDto(
            Enabled: true,
            Rules: null,
            TargetInterfaceIndex: 5,
            ReuseRuleToken: statusB1.ActiveRuleToken));
        Assert.Null(errB2);
        Assert.Equal(2048, statusB2.ExcludedTxBytesDelta);
    }

    [Fact]
    public async Task HardenedServer_AppliesUnifiedPolicyAcrossFourEntries_InvalidatesInFlightSample_AndReportsBaselineUnavailable()
    {
        string pipeName = $"NeonCat.Test.PolicyUnified.{Guid.NewGuid():N}";
        using var sampleEntered = new ManualResetEventSlim(false);
        using var releaseFirstSample = new ManualResetEventSlim(false);
        int callNum = 0;

        var blockingReader = new BlockingLhmReader(() =>
        {
            int n = Interlocked.Increment(ref callNum);
            if (n == 1)
            {
                sampleEntered.Set();
                releaseFirstSample.Wait(TimeSpan.FromSeconds(5));
            }

            float temp = n == 1 ? 50.0f : 65.0f;
            return
            [
                new RawHardwareSensorReading(
                    LibreHardwareMonitor.Hardware.HardwareType.Cpu,
                    "Test CPU",
                    "/cpu/0",
                    LibreHardwareMonitor.Hardware.SensorType.Temperature,
                    "CPU Package",
                    temp)
            ];
        });

        var lhmProvider = new LhmSensorProvider(new PawnIoDetector(new FakePawnIoBackend(installed: true)), blockingReader);
        var config = new SensorHostConfiguration
        {
            PipeName = pipeName,
            HostIdentityMode = "PolicyUnifiedTest",
            AuthorizedCapabilities =
            [
                SensorCapabilityKind.BaselineUserMode,
                SensorCapabilityKind.AdvancedHardwareSensors
            ],
            RequireIdentificationSqos = true,
            MaxPipeInstances = 4,
            MinSampleCacheMs = 5_000
        };

        await using var server = new HardenedSensorPipeServer(config, lhmProvider, rescanCooldownMs: 0);
        server.Start();

        (SafePipeHandle? h1, int e1) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
        (SafePipeHandle? h2, int e2) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
        Assert.Equal(Win32PipeInterop.ErrorSuccess, e1);
        Assert.Equal(Win32PipeInterop.ErrorSuccess, e2);
        using var client1 = new NamedPipeClientStream(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h1!);
        using var client2 = new NamedPipeClientStream(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h2!);

        // 1. BaselineUserMode capability must explicitly report Available = false and empty ProvidedMetricIds
        SensorPipeResponse caps = await SendRequestAsync(client1, new SensorPipeRequest(1, 1, "caps-1", SensorPipeOperation.GetCapabilities));
        Assert.True(caps.Ok);
        Assert.True(caps.SupportsNetworkExclusionToken);
        SensorCapabilityDescriptor baselineCap = Assert.Single(caps.Capabilities!, c => c.Kind == SensorCapabilityKind.BaselineUserMode);
        Assert.False(baselineCap.Available);
        Assert.Empty(baselineCap.ProvidedMetricIds);

        // 2. Unified policy via Hello -> Subscribe -> GetCatalogPage -> RequestRescan
        SensorPipeResponse helloPol = await SendRequestAsync(client1, new SensorPipeRequest(
            1, 1, "hello-pol", SensorPipeOperation.Hello,
            ProbePolicy: new SensorProbePolicyDto(AllowWakeDiscreteGpu: false, ControllerProbeMode: "Off", DiskProbeMode: "CountersOnly")));
        Assert.True(helloPol.Ok);

        // Start in-flight Subscribe on client1 (blocks inside reader call #1)
        Task<SensorPipeResponse> inFlightSub = SendRequestAsync(client1, new SensorPipeRequest(
            1, 1, "sub-inflight", SensorPipeOperation.Subscribe,
            MetricIds: [SensorMetricCatalog.CpuTemperaturePackage],
            RequestedIntervalMs: 1000));

        Assert.True(sampleEntered.Wait(TimeSpan.FromSeconds(5)), "First LHM poll did not start in time.");

        // While sample #1 is in-flight, client2 changes policy via GetCatalogPage -> bumps PolicyGeneration
        SensorPipeResponse catalogPol = await SendRequestAsync(client2, new SensorPipeRequest(
            1, 1, "cat-pol", SensorPipeOperation.GetCatalogPage,
            ProbePolicy: new SensorProbePolicyDto(AllowWakeDiscreteGpu: true, ControllerProbeMode: "SafeWhitelist", DiskProbeMode: "CountersOnly")));
        Assert.True(catalogPol.Ok);

        // Release sample #1 -> must NOT be stored as valid for the new policy generation!
        releaseFirstSample.Set();
        SensorPipeResponse sub1Resp = await inFlightSub;
        Assert.True(sub1Resp.Ok);

        // Next Subscribe under new policy generation must perform a fresh sample (#2 -> 65.0°C, not stale cached #1 -> 50.0°C!)
        SensorPipeResponse sub2Resp = await SendRequestAsync(client2, new SensorPipeRequest(
            1, 1, "sub-after-pol", SensorPipeOperation.Subscribe,
            MetricIds: [SensorMetricCatalog.CpuTemperaturePackage],
            RequestedIntervalMs: 1000,
            ProbePolicy: new SensorProbePolicyDto(AllowWakeDiscreteGpu: true, ControllerProbeMode: "SafeWhitelist", DiskProbeMode: "CountersOnly")));
        Assert.True(sub2Resp.Ok);
        Assert.Equal(65.0, sub2Resp.Batch!.Samples[0].Value);

        // RequestRescan entry also applies policy cleanly
        SensorPipeResponse rescanResp = await SendRequestAsync(client2, new SensorPipeRequest(
            1, 1, "rescan-pol", SensorPipeOperation.RequestRescan,
            ProbePolicy: new SensorProbePolicyDto(AllowWakeDiscreteGpu: true, ControllerProbeMode: "SafeWhitelist", DiskProbeMode: "SmartOptIn")));
        Assert.True(rescanResp.Ok);
        Assert.Equal("SmartOptIn", lhmProvider.CurrentProbePolicy.DiskProbeMode);
    }

    [Fact]
    public async Task HardenedServer_NonReadingClient_TriggersOutboundWriteTimeout_AndCleansUpSubscriberOnce()
    {
        string pipeName = $"NeonCat.Test.Backpressure.{Guid.NewGuid():N}";
        var manySensors = new List<RawHardwareSensorReading>(64);
        for (int s = 0; s < 64; s++)
        {
            manySensors.Add(new RawHardwareSensorReading(
                LibreHardwareMonitor.Hardware.HardwareType.Cpu,
                $"Test CPU MultiCore Package Node {s:D2}",
                $"/cpu/0/temp/{s}",
                LibreHardwareMonitor.Hardware.SensorType.Temperature,
                s == 0 ? "CPU Package" : $"CPU Core #{s:D2} Thermal Sensor",
                55.0f + (s % 15)));
        }

        var fakeReader = new BlockingLhmReader(() => manySensors);
        var lhmProvider = new LhmSensorProvider(new PawnIoDetector(new FakePawnIoBackend(installed: true)), fakeReader);

        var config = new SensorHostConfiguration
        {
            PipeName = pipeName,
            HostIdentityMode = "BackpressureTest",
            AuthorizedCapabilities = [SensorCapabilityKind.AdvancedHardwareSensors],
            RequireIdentificationSqos = true,
            MaxPipeInstances = 2,
            OutboundSendQueueCapacity = 1,
            OutboundWriteTimeoutMs = 400,
            FirstFrameTimeoutMs = 2000,
            SessionIdleTimeoutMs = 10_000
        };

        await using var server = new HardenedSensorPipeServer(config, lhmProvider);
        server.Start();

        (SafePipeHandle? h, int err) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
        Assert.Equal(Win32PipeInterop.ErrorSuccess, err);
        using var stallClient = new NamedPipeClientStream(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h!);

        // First subscribe normally so ActiveSubscribers becomes 1
        SensorPipeResponse first = await SendRequestAsync(stallClient, new SensorPipeRequest(
            1, 1, "bp-0", SensorPipeOperation.Subscribe,
            MetricIds: [SensorMetricCatalog.CpuTemperaturePackage]));
        Assert.True(first.Ok);
        Assert.Equal(1, server.IdleController.ActiveSubscribers);

        // Flood large GetCatalogPage responses (~15 KiB each) WITHOUT reading any responses so the 64 KiB kernel pipe
        // buffer + 1-slot outbound queue saturate and OutboundWriteTimeoutMs (400ms) fires well before 10s idle timeout.
        try
        {
            for (int i = 1; i <= 20; i++)
            {
                await LengthPrefixedFrameCodec.WriteFrameAsync(
                    stallClient,
                    new SensorPipeRequest(1, 1, $"bp-flood-{i}", SensorPipeOperation.GetCatalogPage),
                    SensorProtocolJsonContext.Default.SensorPipeRequest,
                    CancellationToken.None);
            }
        }
        catch (IOException)
        {
            // Expected once server disconnects the stalled non-reading client
        }

        // Wait for server outbound write timeout to disconnect stalled session and run OnSubscriberRemoved exactly once
        DateTime deadline = DateTime.UtcNow.AddSeconds(4);
        while (DateTime.UtcNow < deadline && (server.IdleController.ActiveSubscribers > 0 || server.DroppedOutboundFrames == 0))
        {
            await Task.Delay(50);
        }

        Assert.Equal(0, server.IdleController.ActiveSubscribers);
        Assert.True(server.DroppedOutboundFrames >= 1, $"Expected OutboundWriteTimeoutMs to trigger DroppedOutboundFrames >= 1, got {server.DroppedOutboundFrames}.");
    }
}
