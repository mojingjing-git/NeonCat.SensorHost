using System.Buffers.Binary;
using System.IO.Pipes;
using System.Net;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using NeonCat.Contracts;
using NeonCat.Protocol;
using NeonCat.SensorHost.Providers;
using NeonCat.SensorHost.Security;
using NeonCat.SensorHost.Server;
using Xunit;

namespace NeonCat.SensorHost.Tests;

public sealed class NativeEtwNetworkProviderTests
{
    [Fact]
    public unsafe void NativeNetEtwStructs_MatchWindowsSdkX64SizesAndOffsets()
    {
        Assert.True(IntPtr.Size == 8, "ETW layout test requires x64 process.");

        Assert.Equal(112, sizeof(NativeEtwNetworkProvider.NetEtwEventRecord));
        Assert.Equal(80, sizeof(NativeEtwNetworkProvider.NetEtwEventHeader));
        Assert.Equal(16, sizeof(NativeEtwNetworkProvider.NetEtwEventDescriptor));
        Assert.Equal(4, sizeof(NativeEtwNetworkProvider.NetEtwBufferContext));
        Assert.Equal(448, sizeof(NativeEtwNetworkProvider.NetEtwEventTraceLogfileW));
        Assert.Equal(280, sizeof(NativeEtwNetworkProvider.NetEtwTraceLogfileHeader));
        Assert.Equal(88, sizeof(NativeEtwNetworkProvider.NetEtwEventTrace));
        Assert.Equal(48, sizeof(NativeEtwNetworkProvider.NetEtwEventTraceHeader));
        Assert.Equal(172, sizeof(NativeEtwNetworkProvider.NetEtwTimeZoneInformation));
        Assert.Equal(120, sizeof(Win32PipeInterop.EventTraceProperties));

        // EVENT_RECORD offsets (Windows SDK evntcons.h x64)
        Assert.Equal(0, Marshal.OffsetOf<NativeEtwNetworkProvider.NetEtwEventRecord>(nameof(NativeEtwNetworkProvider.NetEtwEventRecord.EventHeader)).ToInt32());
        Assert.Equal(12, Marshal.OffsetOf<NativeEtwNetworkProvider.NetEtwEventHeader>(nameof(NativeEtwNetworkProvider.NetEtwEventHeader.ProcessId)).ToInt32());
        Assert.Equal(16, Marshal.OffsetOf<NativeEtwNetworkProvider.NetEtwEventHeader>(nameof(NativeEtwNetworkProvider.NetEtwEventHeader.TimeStamp)).ToInt32());
        Assert.Equal(24, Marshal.OffsetOf<NativeEtwNetworkProvider.NetEtwEventHeader>(nameof(NativeEtwNetworkProvider.NetEtwEventHeader.ProviderId)).ToInt32());
        Assert.Equal(40, Marshal.OffsetOf<NativeEtwNetworkProvider.NetEtwEventHeader>(nameof(NativeEtwNetworkProvider.NetEtwEventHeader.EventDescriptor)).ToInt32());
        Assert.Equal(86, Marshal.OffsetOf<NativeEtwNetworkProvider.NetEtwEventRecord>(nameof(NativeEtwNetworkProvider.NetEtwEventRecord.UserDataLength)).ToInt32());
        Assert.Equal(96, Marshal.OffsetOf<NativeEtwNetworkProvider.NetEtwEventRecord>(nameof(NativeEtwNetworkProvider.NetEtwEventRecord.UserData)).ToInt32());
        Assert.Equal(104, Marshal.OffsetOf<NativeEtwNetworkProvider.NetEtwEventRecord>(nameof(NativeEtwNetworkProvider.NetEtwEventRecord.UserContext)).ToInt32());

        // EVENT_DESCRIPTOR offsets
        Assert.Equal(0, Marshal.OffsetOf<NativeEtwNetworkProvider.NetEtwEventDescriptor>(nameof(NativeEtwNetworkProvider.NetEtwEventDescriptor.Id)).ToInt32());
        Assert.Equal(5, Marshal.OffsetOf<NativeEtwNetworkProvider.NetEtwEventDescriptor>(nameof(NativeEtwNetworkProvider.NetEtwEventDescriptor.Opcode)).ToInt32());
        Assert.Equal(6, Marshal.OffsetOf<NativeEtwNetworkProvider.NetEtwEventDescriptor>(nameof(NativeEtwNetworkProvider.NetEtwEventDescriptor.Task)).ToInt32());
        Assert.Equal(8, Marshal.OffsetOf<NativeEtwNetworkProvider.NetEtwEventDescriptor>(nameof(NativeEtwNetworkProvider.NetEtwEventDescriptor.Keyword)).ToInt32());

        // EVENT_TRACE_LOGFILEW offsets (Windows SDK evntrace.h x64)
        Assert.Equal(8, Marshal.OffsetOf<NativeEtwNetworkProvider.NetEtwEventTraceLogfileW>(nameof(NativeEtwNetworkProvider.NetEtwEventTraceLogfileW.LoggerName)).ToInt32());
        Assert.Equal(28, Marshal.OffsetOf<NativeEtwNetworkProvider.NetEtwEventTraceLogfileW>(nameof(NativeEtwNetworkProvider.NetEtwEventTraceLogfileW.ProcessTraceMode)).ToInt32());
        Assert.Equal(32, Marshal.OffsetOf<NativeEtwNetworkProvider.NetEtwEventTraceLogfileW>(nameof(NativeEtwNetworkProvider.NetEtwEventTraceLogfileW.CurrentEvent)).ToInt32());
        Assert.Equal(120, Marshal.OffsetOf<NativeEtwNetworkProvider.NetEtwEventTraceLogfileW>(nameof(NativeEtwNetworkProvider.NetEtwEventTraceLogfileW.LogfileHeader)).ToInt32());
        Assert.Equal(400, Marshal.OffsetOf<NativeEtwNetworkProvider.NetEtwEventTraceLogfileW>(nameof(NativeEtwNetworkProvider.NetEtwEventTraceLogfileW.BufferCallback)).ToInt32());
        Assert.Equal(416, Marshal.OffsetOf<NativeEtwNetworkProvider.NetEtwEventTraceLogfileW>(nameof(NativeEtwNetworkProvider.NetEtwEventTraceLogfileW.EventsLost)).ToInt32());
        Assert.Equal(424, Marshal.OffsetOf<NativeEtwNetworkProvider.NetEtwEventTraceLogfileW>(nameof(NativeEtwNetworkProvider.NetEtwEventTraceLogfileW.EventRecordCallback)).ToInt32());
        Assert.Equal(440, Marshal.OffsetOf<NativeEtwNetworkProvider.NetEtwEventTraceLogfileW>(nameof(NativeEtwNetworkProvider.NetEtwEventTraceLogfileW.Context)).ToInt32());
    }

    [Fact]
    public void HostIpExclusionRuleSet_ParsesSingleCidrRangeV4V6_NormalizesMappedV6_AndCapsAt256()
    {
        HostIpExclusionRuleSet rules = HostIpExclusionRuleSet.Compile(
        [
            "# Comment line",
            "   ",
            "192.168.1.50 # NAS",
            "10.0.0.0/8",
            "172.16.0.10-172.16.0.20",
            "fd00::/8",
            "2001:db8::10-2001:db8::20",
            "192.168.1.50", // duplicate ignored
            "not-an-ip",
            "192.168.1.1:445",
            "10.0.0.20-10.0.0.10", // reversed range
            "fe80::1%12" // scope id rejected
        ]);

        Assert.Equal(5, rules.ActiveRuleCount);
        Assert.False(rules.LimitExceeded);
        Assert.Equal(4, rules.Diagnostics.Count);

        // Single IPv4 and IPv4-mapped IPv6 match identically
        Assert.True(rules.IsMatch(IPAddress.Parse("192.168.1.50").GetAddressBytes()));
        Assert.True(rules.IsMatch(IPAddress.Parse("::ffff:192.168.1.50").GetAddressBytes()));
        Assert.False(rules.IsMatch(IPAddress.Parse("192.168.1.51").GetAddressBytes()));

        // CIDR IPv4 & IPv6
        Assert.True(rules.IsMatch(IPAddress.Parse("10.255.12.34").GetAddressBytes()));
        Assert.False(rules.IsMatch(IPAddress.Parse("11.0.0.1").GetAddressBytes()));
        Assert.True(rules.IsMatch(IPAddress.Parse("fd12:3456::1").GetAddressBytes()));
        Assert.False(rules.IsMatch(IPAddress.Parse("fe80::1").GetAddressBytes()));

        // Ranges IPv4 & IPv6
        Assert.True(rules.IsMatch(IPAddress.Parse("172.16.0.10").GetAddressBytes()));
        Assert.True(rules.IsMatch(IPAddress.Parse("172.16.0.15").GetAddressBytes()));
        Assert.True(rules.IsMatch(IPAddress.Parse("172.16.0.20").GetAddressBytes()));
        Assert.False(rules.IsMatch(IPAddress.Parse("172.16.0.21").GetAddressBytes()));
        Assert.True(rules.IsMatch(IPAddress.Parse("2001:db8::15").GetAddressBytes()));
        Assert.False(rules.IsMatch(IPAddress.Parse("2001:db8::21").GetAddressBytes()));

        // Cap at 256 rules
        List<string> overLimit = [];
        for (int i = 0; i < 270; i++)
        {
            overLimit.Add($"10.1.{i / 256}.{i % 256}");
        }

        HostIpExclusionRuleSet capped = HostIpExclusionRuleSet.Compile(overLimit);
        Assert.Equal(HostIpExclusionRuleSet.MaxRules, capped.ActiveRuleCount);
        Assert.True(capped.LimitExceeded);
        Assert.Equal(14, capped.Diagnostics.Count);
    }

    [Fact]
    public unsafe void NativeEtwNetworkProvider_DecodesTcpUdpV4V6Payloads_SkipsCopyAndRetransmit_AndPreservesPrivacyBoundary()
    {
        FakeNetEtwRunner runner = new();
        FakeHostLocalAddressResolver resolver = new(new Dictionary<string, int[]>
        {
            ["192.168.1.10"] = [7],
            ["192.168.1.11"] = [8],
            ["192.168.1.99"] = [7, 8], // ambiguous across 2 NICs
            ["fd00::10"] = [7]
        });

        using NativeEtwNetworkProvider provider = new(
            authorized: true,
            etwController: new FakeEtwController(),
            addressResolver: resolver,
            customRunner: runner,
            hostProcessId: 4321);

        // 1. Disabled / empty rules -> zero overhead (never starts ETW session)
        NetworkExclusionStatusDto disabledStatus = provider.Configure(new NetworkExclusionConfigDto(Enabled: false, Rules: ["10.0.0.0/8"]));
        Assert.Equal("Disabled", disabledStatus.State);
        Assert.Equal(0, disabledStatus.ActiveRuleCount);
        Assert.Equal(0, runner.StartCalls);
        Assert.False(provider.IsCaptureActive);

        NetworkExclusionStatusDto emptyRulesStatus = provider.Configure(new NetworkExclusionConfigDto(Enabled: true, Rules: []));
        Assert.Equal("Disabled", emptyRulesStatus.State);
        Assert.Equal(0, runner.StartCalls);

        // 2. Enable with target ifIndex=7 -> starts session once
        NetworkExclusionStatusDto activeStatus = provider.Configure(new NetworkExclusionConfigDto(
            Enabled: true,
            Rules: ["10.0.0.0/8", "fd00::/8"],
            TargetInterfaceIndex: 7));
        Assert.Equal("Running", activeStatus.State);
        Assert.Equal(2, activeStatus.ActiveRuleCount);
        Assert.Equal(1, runner.StartCalls);
        Assert.True(provider.IsCaptureActive);

        // Feed raw native EVENT_RECORD for IPv4 TCP Recv (36-byte payload) from excluded remote 10.20.30.40 -> local 192.168.1.10 (ifIndex=7)
        byte[] tcpRecvV4 = BuildIpv4Payload(pid: 8888, sizeBytes: 4096, remoteIp: "10.20.30.40", localIp: "192.168.1.10", hasSeq: true);
        fixed (byte* pData = tcpRecvV4)
        {
            NativeEtwNetworkProvider.NetEtwEventRecord rec = BuildEventRecord(
                NativeEtwNetworkProvider.TcpTaskId,
                NativeEtwNetworkProvider.TcpRecvOpcode,
                pData,
                (ushort)tcpRecvV4.Length);
            provider.ProcessDecodedEventRecord(in rec);
        }

        // Feed raw native EVENT_RECORD for IPv6 UDP Send (52-byte payload) to excluded remote fd00::55 -> local fd00::10 (ifIndex=7)
        byte[] udpSendV6 = BuildIpv6Payload(pid: 9999, sizeBytes: 2048, remoteIp: "fd00::55", localIp: "fd00::10", hasSeq: false);
        fixed (byte* pData = udpSendV6)
        {
            NativeEtwNetworkProvider.NetEtwEventRecord rec = BuildEventRecord(
                NativeEtwNetworkProvider.UdpTaskId,
                NativeEtwNetworkProvider.UdpSendOpcode,
                pData,
                (ushort)udpSendV6.Length);
            provider.ProcessDecodedEventRecord(in rec);
        }

        // Feed TCP Copy (opcode 18) and TCP Retransmit (opcode 14) -> MUST NOT be added to excluded bytes!
        byte[] tcpCopyV4 = BuildIpv4Payload(pid: 8888, sizeBytes: 8192, remoteIp: "10.20.30.40", localIp: "192.168.1.10", hasSeq: false);
        fixed (byte* pData = tcpCopyV4)
        {
            NativeEtwNetworkProvider.NetEtwEventRecord copyRec = BuildEventRecord(
                NativeEtwNetworkProvider.TcpTaskId, NativeEtwNetworkProvider.TcpCopyOpcode, pData, (ushort)tcpCopyV4.Length);
            NativeEtwNetworkProvider.NetEtwEventRecord retxRec = BuildEventRecord(
                NativeEtwNetworkProvider.TcpTaskId, NativeEtwNetworkProvider.TcpRetransmitOpcode, pData, (ushort)tcpCopyV4.Length);
            provider.ProcessDecodedEventRecord(in copyRec);
            provider.ProcessDecodedEventRecord(in retxRec);
        }

        // Feed excluded remote traffic on DIFFERENT interface (ifIndex=8) and AMBIGUOUS local IP -> MUST NOT count toward ifIndex=7!
        runner.Emit(isSend: false, sizeBytes: 16384, remoteIp: "10.20.30.40", localIp: "192.168.1.11");
        runner.Emit(isSend: false, sizeBytes: 16384, remoteIp: "10.20.30.40", localIp: "192.168.1.99");
        // Feed non-excluded remote IP on ifIndex=7 -> processed count increments, excluded bytes unchanged.
        runner.Emit(isSend: false, sizeBytes: 32768, remoteIp: "8.8.8.8", localIp: "192.168.1.10");
        runner.EmitEventsLost(3);

        // Re-calling Configure with identical config drains deltas WITHOUT restarting ETW session!
        NetworkExclusionStatusDto drained = provider.Configure(new NetworkExclusionConfigDto(
            Enabled: true,
            Rules: ["10.0.0.0/8", "fd00::/8"],
            TargetInterfaceIndex: 7));

        Assert.Equal(1, runner.StartCalls); // No restart!
        Assert.Equal("Running", drained.State);
        Assert.Equal(4096, drained.ExcludedRxBytesDelta);
        Assert.Equal(2048, drained.ExcludedTxBytesDelta);
        Assert.Equal(5, drained.EventsProcessed);
        Assert.Equal(3, drained.EventsLost);
        Assert.Equal(2, drained.ActiveRuleCount);
        Assert.Equal(2, provider.CopyOrRetransmitSkipped);
        Assert.Equal(1, provider.UnattributedEvents);

        // Privacy boundary: serialized IPC payload NEVER leaks remote IPs, local IPs, ports, or PIDs.
        string wireJson = JsonSerializer.Serialize(drained, SensorProtocolJsonContext.Default.NetworkExclusionStatusDto);
        Assert.DoesNotContain("10.20.30.40", wireJson, StringComparison.Ordinal);
        Assert.DoesNotContain("192.168.1.10", wireJson, StringComparison.Ordinal);
        Assert.DoesNotContain("fd00::55", wireJson, StringComparison.Ordinal);
        Assert.DoesNotContain("8888", wireJson, StringComparison.Ordinal);

        // Next drain with no new events returns 0 deltas.
        NetworkExclusionStatusDto emptyDrain = provider.DrainStatusSnapshot();
        Assert.Equal(0, emptyDrain.ExcludedRxBytesDelta);
        Assert.Equal(0, emptyDrain.ExcludedTxBytesDelta);

        // Disabling stops ETW immediately.
        NetworkExclusionStatusDto stopped = provider.Configure(new NetworkExclusionConfigDto(Enabled: false));
        Assert.Equal("Disabled", stopped.State);
        Assert.Equal(1, runner.StopCalls);
        Assert.False(provider.IsCaptureActive);
    }

    [Fact]
    public async Task HardenedSensorPipeServer_EnforcesNetworkEtwCapabilityGate_AndServesConfigureNetworkExclusion()
    {
        string pipeName = $"NeonCat.Test.NetExcl.{Guid.NewGuid():N}";
        FakeNetEtwRunner runner = new();
        FakeHostLocalAddressResolver resolver = new(new Dictionary<string, int[]>
        {
            ["192.168.50.10"] = [12]
        });

        using NativeEtwNetworkProvider netProvider = new(
            authorized: true,
            etwController: new FakeEtwController(),
            addressResolver: resolver,
            customRunner: runner,
            hostProcessId: 7777);

        SensorHostConfiguration config = new()
        {
            PipeName = pipeName,
            HostIdentityMode = "TestNetExclusionHost",
            AuthorizedCapabilities =
            [
                SensorCapabilityKind.BaselineUserMode,
                SensorCapabilityKind.NetworkTrafficEtw
            ],
            RequireIdentificationSqos = true,
            MaxPipeInstances = 2
        };

        await using HardenedSensorPipeServer server = new(
            config,
            networkExclusionProvider: netProvider);
        server.Start();

        (SafePipeHandle? h, int err) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
        Assert.Equal(Win32PipeInterop.ErrorSuccess, err);
        using NamedPipeClientStream client = new(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h!);

        // 1. GetCapabilities reports NetworkTrafficEtw authorized & available.
        SensorPipeResponse caps = await SendRequestAsync(client, new SensorPipeRequest(
            1, 1, "req-caps", SensorPipeOperation.GetCapabilities));
        Assert.True(caps.Ok);
        SensorCapabilityDescriptor netCap = caps.Capabilities!.Single(c => c.Kind == SensorCapabilityKind.NetworkTrafficEtw);
        Assert.True(netCap.AuthorizedByHost);
        Assert.True(netCap.Available);

        // 2. ConfigureNetworkExclusion enables capture and drains matched excluded bytes cleanly.
        SensorPipeResponse startResp = await SendRequestAsync(client, new SensorPipeRequest(
            1, 1, "req-net-1", SensorPipeOperation.ConfigureNetworkExclusion,
            NetworkExclusionConfig: new NetworkExclusionConfigDto(
                Enabled: true,
                Rules: ["192.168.50.200"],
                TargetInterfaceIndex: 12)));
        Assert.True(startResp.Ok);
        Assert.NotNull(startResp.NetworkExclusionStatus);
        Assert.Equal("Running", startResp.NetworkExclusionStatus!.State);
        Assert.Equal(1, startResp.NetworkExclusionStatus.ActiveRuleCount);
        Assert.Equal(1, server.NetworkEtwActivationCount);

        runner.Emit(isSend: false, sizeBytes: 10240, remoteIp: "192.168.50.200", localIp: "192.168.50.10");
        runner.Emit(isSend: true, sizeBytes: 5120, remoteIp: "192.168.50.200", localIp: "192.168.50.10");

        SensorPipeResponse pollResp = await SendRequestAsync(client, new SensorPipeRequest(
            1, 1, "req-net-2", SensorPipeOperation.ConfigureNetworkExclusion,
            NetworkExclusionConfig: new NetworkExclusionConfigDto(
                Enabled: true,
                Rules: ["192.168.50.200"],
                TargetInterfaceIndex: 12)));
        Assert.True(pollResp.Ok);
        Assert.Equal(10240, pollResp.NetworkExclusionStatus!.ExcludedRxBytesDelta);
        Assert.Equal(5120, pollResp.NetworkExclusionStatus.ExcludedTxBytesDelta);
        Assert.Equal(2, pollResp.NetworkExclusionStatus.EventsProcessed);
        Assert.Equal(1, server.NetworkEtwActivationCount);

        // 3. Disable stops ETW cleanly.
        SensorPipeResponse stopResp = await SendRequestAsync(client, new SensorPipeRequest(
            1, 1, "req-net-3", SensorPipeOperation.ConfigureNetworkExclusion,
            NetworkExclusionConfig: new NetworkExclusionConfigDto(Enabled: false)));
        Assert.True(stopResp.Ok);
        Assert.Equal("Disabled", stopResp.NetworkExclusionStatus!.State);
        Assert.Equal(1, runner.StopCalls);
    }

    [Fact]
    public unsafe void NativeEtwNetworkProvider_NativeTraceLifecycle_JoinsOutsideLock_AndBlocksOverlapWhileDraining()
    {
        FakeEtwController etwController = new();
        FakeHostLocalAddressResolver resolver = new(new Dictionary<string, int[]>
        {
            ["192.168.1.10"] = [7]
        });
        FakeNativeNetTraceApi traceApi = new();

        using NativeEtwNetworkProvider provider = new(
            authorized: true,
            etwController: etwController,
            addressResolver: resolver,
            customRunner: null,
            monotonicClockMs: () => 1_000,
            hostProcessId: 9202,
            traceApi: traceApi,
            stopJoinTimeoutMs: 40);

        NetworkExclusionConfigDto activeCfg = new(Enabled: true, Rules: ["10.0.0.0/8"], TargetInterfaceIndex: 7);
        NetworkExclusionStatusDto started = provider.Configure(activeCfg);
        Assert.Equal("Running", started.State);
        Assert.True(provider.IsCaptureActive);

        // Emit excluded IPv4 TCP receive via real UnmanagedCallersOnly callback & per-session GCHandle.
        byte[] payload = BuildIpv4Payload(pid: 1234, sizeBytes: 8192, remoteIp: "10.1.2.3", localIp: "192.168.1.10", hasSeq: true);
        traceApi.EmitKernelNetworkRecord(NativeEtwNetworkProvider.TcpTaskId, NativeEtwNetworkProvider.TcpRecvOpcode, payload);

        NetworkExclusionStatusDto drained = provider.DrainStatusSnapshot();
        Assert.Equal(8192, drained.ExcludedRxBytesDelta);

        // Hold draining ProcessTrace thread past stopJoinTimeoutMs (40ms): StopCapture exits lock cleanly without deadlock,
        // and re-enabling while draining refuses overlapping session until the draining thread exits.
        using ManualResetEventSlim releaseDrain = new(false);
        traceApi.HoldAfterCloseSignal = releaseDrain;

        provider.StopCapture();
        Assert.False(provider.IsCaptureActive);

        NetworkExclusionStatusDto whileDraining = provider.Configure(activeCfg);
        Assert.Equal("Faulted", whileDraining.State);
        Assert.Equal("NATIVE_NET_ETW_SESSION_DRAINING", whileDraining.Detail);
        Assert.False(provider.IsCaptureActive);

        releaseDrain.Set();
        Assert.True(SpinWait.SpinUntil(() => traceApi.ActiveProcessTraceThreads == 0, millisecondsTimeout: 2000));
        traceApi.HoldAfterCloseSignal = null;

        NetworkExclusionStatusDto recovered = provider.Configure(activeCfg);
        Assert.Equal("Running", recovered.State);
        Assert.True(provider.IsCaptureActive);
    }

    private sealed unsafe class FakeNativeNetTraceApi : INativeNetTraceApi
    {
        private readonly object _gate = new();
        private readonly Dictionary<ulong, ManualResetEventSlim> _activeConsumers = [];
        private ulong _nextHandle = 200;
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

        public ulong OpenTrace(ref NativeEtwNetworkProvider.NetEtwEventTraceLogfileW logfile, out int lastWin32Error)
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
                    NativeEtwNetworkProvider.NetEtwEventTraceLogfileW lf = default;
                    lf.Context = ctx;
                    var fn = (delegate* unmanaged[Stdcall]<NativeEtwNetworkProvider.NetEtwEventTraceLogfileW*, uint>)bufCb;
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

        public void EmitKernelNetworkRecord(ushort task, byte opcode, byte[] payload)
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

            fixed (byte* pPayload = payload)
            {
                NativeEtwNetworkProvider.NetEtwEventRecord rec = BuildEventRecord(task, opcode, pPayload, (ushort)payload.Length);
                rec.UserContext = ctx;
                var fn = (delegate* unmanaged[Stdcall]<NativeEtwNetworkProvider.NetEtwEventRecord*, void>)cb;
                fn(&rec);
            }
        }
    }

    private static unsafe NativeEtwNetworkProvider.NetEtwEventRecord BuildEventRecord(
        ushort task,
        byte opcode,
        byte* payloadPtr,
        ushort payloadLen)
    {
        NativeEtwNetworkProvider.NetEtwEventRecord record = default;
        record.EventHeader.ProviderId = NativeEtwNetworkProvider.MicrosoftWindowsKernelNetworkProviderGuid;
        record.EventHeader.EventDescriptor.Task = task;
        record.EventHeader.EventDescriptor.Opcode = opcode;
        record.UserData = (nint)payloadPtr;
        record.UserDataLength = payloadLen;
        return record;
    }

    private static byte[] BuildIpv4Payload(uint pid, uint sizeBytes, string remoteIp, string localIp, bool hasSeq)
    {
        byte[] buf = new byte[hasSeq ? 36 : 28];
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0, 4), pid);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(4, 4), sizeBytes);
        IPAddress.Parse(remoteIp).TryWriteBytes(buf.AsSpan(8, 4), out _);
        IPAddress.Parse(localIp).TryWriteBytes(buf.AsSpan(12, 4), out _);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(16, 2), 445);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(18, 2), 51234);
        return buf;
    }

    private static byte[] BuildIpv6Payload(uint pid, uint sizeBytes, string remoteIp, string localIp, bool hasSeq)
    {
        byte[] buf = new byte[hasSeq ? 60 : 52];
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0, 4), pid);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(4, 4), sizeBytes);
        IPAddress.Parse(remoteIp).TryWriteBytes(buf.AsSpan(8, 16), out _);
        IPAddress.Parse(localIp).TryWriteBytes(buf.AsSpan(24, 16), out _);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(40, 2), 443);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(42, 2), 54321);
        return buf;
    }

    private static async Task<SensorPipeResponse> SendRequestAsync(Stream stream, SensorPipeRequest req)
    {
        await LengthPrefixedFrameCodec.WriteFrameAsync(stream, req, SensorProtocolJsonContext.Default.SensorPipeRequest, CancellationToken.None);
        SensorPipeResponse? resp = await LengthPrefixedFrameCodec.ReadFrameAsync(stream, SensorProtocolJsonContext.Default.SensorPipeResponse, CancellationToken.None);
        return resp ?? throw new EndOfStreamException();
    }

    private sealed class FakeHostLocalAddressResolver(Dictionary<string, int[]> mappings) : IHostLocalAddressResolver
    {
        public bool TryResolveInterfaceIndex(ReadOnlySpan<byte> localAddressNetworkOrder, out int ifIndex, out bool isAmbiguous)
        {
            string ip = new IPAddress(localAddressNetworkOrder).ToString();
            if (mappings.TryGetValue(ip, out int[]? indices))
            {
                if (indices.Length == 1)
                {
                    ifIndex = indices[0];
                    isAmbiguous = false;
                    return true;
                }

                ifIndex = -1;
                isAmbiguous = indices.Length > 1;
                return false;
            }

            ifIndex = -1;
            isAmbiguous = false;
            return false;
        }

        public void Refresh() { }
    }

    private sealed class FakeNetEtwRunner : INativeNetEtwSessionRunner
    {
        private Action<NativeEtwNetworkProvider.DecodedNetTrafficEvent>? _onEvent;
        private Action<long>? _onLost;

        public int StartCalls { get; private set; }
        public int StopCalls { get; private set; }
        public bool IsRunning { get; private set; }

        public bool TryStart(
            string sessionName,
            Action<NativeEtwNetworkProvider.DecodedNetTrafficEvent> onEvent,
            Action<long> onEventsLost,
            out string stateCode,
            out string? errorDetail)
        {
            StartCalls++;
            _onEvent = onEvent;
            _onLost = onEventsLost;
            IsRunning = true;
            stateCode = "Running";
            errorDetail = null;
            return true;
        }

        public void Emit(bool isSend, uint sizeBytes, string remoteIp, string localIp, bool isCopyOrRetransmit = false)
        {
            _onEvent?.Invoke(new NativeEtwNetworkProvider.DecodedNetTrafficEvent(
                isSend,
                sizeBytes,
                IPAddress.Parse(remoteIp).GetAddressBytes(),
                IPAddress.Parse(localIp).GetAddressBytes(),
                isCopyOrRetransmit));
        }

        public void EmitEventsLost(long count) => _onLost?.Invoke(count);

        public void Stop()
        {
            StopCalls++;
            IsRunning = false;
        }

        public void Dispose() => Stop();
    }
}
