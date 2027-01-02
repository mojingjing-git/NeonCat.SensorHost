using System.Buffers.Binary;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Threading.Channels;
using Microsoft.Win32.SafeHandles;
using NeonCat.Contracts;
using NeonCat.Protocol;
using NeonCat.SensorHost.Providers;
using NeonCat.SensorHost.Security;
using NeonCat.SensorHost.Server;
using Xunit;

namespace NeonCat.SensorHost.Tests;

public sealed class PipeSecurityAndProtocolTests
{
    [Fact]
    public void LiveKernelPipeDacl_EnforcesExactClientMask0x00100083_AndBlocksSquattingAndGenericWrite()
    {
        SecurityIdentifier ownerServiceSid = WindowsIdentity.GetCurrent().User!;
        SecurityIdentifier authorizedClientSid = new(WellKnownSidType.AuthenticatedUserSid, domainSid: null);
        string pipeName = $"NeonCat.Test.Dacl.{Guid.NewGuid():N}";

        using PipeSecurityDescriptorHandle sd = PipeDaclBuilder.BuildSensorHostPipeDescriptor(ownerServiceSid, authorizedClientSid);
        (SafePipeHandle? primaryPipe, int createErr) = SecurePipeFactory.TryCreateServerPipe(
            pipeName, sd, firstPipeInstance: true, maxInstances: 4);

        Assert.Equal(Win32PipeInterop.ErrorSuccess, createErr);
        Assert.NotNull(primaryPipe);

        using (primaryPipe!)
        {
            PipeDaclAuditReport report = PipeDaclAuditor.AuditLivePipeHandle(primaryPipe);
            Assert.True(report.DaclProtected);
            Assert.Equal(ownerServiceSid.Value, report.OwnerSid);
            Assert.Equal(2, report.Aces.Count);

            PipeDaclAceEntry ownerAce = report.Aces.Single(a => a.SidString == ownerServiceSid.Value);
            PipeDaclAceEntry clientAce = report.Aces.Single(a => a.SidString == authorizedClientSid.Value);

            Assert.Equal(Win32PipeInterop.FileAllAccess, ownerAce.AccessMask);
            Assert.Equal(0x00100083u, clientAce.AccessMask);
            Assert.Equal(0u, clientAce.AccessMask & Win32PipeInterop.FileCreatePipeInstance);
            Assert.Equal(0u, clientAce.AccessMask & Win32PipeInterop.FileAppendData);
            Assert.Equal(0u, clientAce.AccessMask & Win32PipeInterop.WriteDac);
            Assert.Equal(0u, clientAce.AccessMask & Win32PipeInterop.WriteOwner);
            Assert.Equal(0u, clientAce.AccessMask & Win32PipeInterop.GenericWrite);
            PipeDaclAuditor.AssertStrictClientMask(clientAce.AccessMask);

            // Duplicate FILE_FLAG_FIRST_PIPE_INSTANCE must fail with Win32=5 (ERROR_ACCESS_DENIED)
            (SafePipeHandle? duplicatePipe, int dupErr) = SecurePipeFactory.TryCreateServerPipe(
                pipeName, sd, firstPipeInstance: true, maxInstances: 4);
            duplicatePipe?.Dispose();
            Assert.Null(duplicatePipe);
            Assert.Equal(Win32PipeInterop.ErrorAccessDenied, dupErr);
        }

        // Live kernel enforcement check under client-only 0x00100083 DACL
        string kernelPipeName = $"NeonCat.Test.KernelMask.{Guid.NewGuid():N}";
        using PipeSecurityDescriptorHandle clientOnlySd = PipeDaclBuilder.BuildClientOnlyMaskDescriptor(ownerServiceSid, authorizedClientSid);
        (SafePipeHandle? kernelPipe, int kErr) = SecurePipeFactory.TryCreateServerPipe(
            kernelPipeName, clientOnlySd, firstPipeInstance: true, maxInstances: 4);
        Assert.Equal(Win32PipeInterop.ErrorSuccess, kErr);
        Assert.NotNull(kernelPipe);

        using (kernelPipe!)
        {
            // Pipe squat even WITHOUT FILE_FLAG_FIRST_PIPE_INSTANCE must return ERROR_ACCESS_DENIED (5)
            (SafePipeHandle? squatPipe, int squatErr) = SecurePipeFactory.TryCreateServerPipe(
                kernelPipeName, clientOnlySd, firstPipeInstance: false, maxInstances: 4);
            squatPipe?.Dispose();
            Assert.Null(squatPipe);
            Assert.Equal(Win32PipeInterop.ErrorAccessDenied, squatErr);

            // GENERIC_WRITE client open must return ERROR_ACCESS_DENIED (5)
            (SafePipeHandle? gwClient, int gwErr) = SecurePipeFactory.TryConnectClient(
                kernelPipeName,
                desiredAccess: Win32PipeInterop.GenericWrite,
                flagsAndAttributes: Win32PipeInterop.SecuritySqosPresent | Win32PipeInterop.SecurityIdentification,
                timeoutMs: 1000);
            gwClient?.Dispose();
            Assert.Null(gwClient);
            Assert.Equal(Win32PipeInterop.ErrorAccessDenied, gwErr);

            // Least-privilege 0x83 client open succeeds
            (SafePipeHandle? okClient, int lpErr) = SecurePipeFactory.TryConnectHardenedClient(kernelPipeName, timeoutMs: 1000);
            Assert.Equal(Win32PipeInterop.ErrorSuccess, lpErr);
            Assert.NotNull(okClient);
            okClient!.Dispose();
        }
    }

    [Fact]
    public void BuildSensorHostPipeDescriptor_RestrictedLocalService_GrantsServiceSidOnlyWithoutBroadeningToLocalService()
    {
        SecurityIdentifier localServiceSid = new(WellKnownSidType.LocalServiceSid, null);
        SecurityIdentifier serviceSid = PipeDaclBuilder.ResolveServiceAccountSid("NeonCatSensorHost");
        SecurityIdentifier clientSid = new(WellKnownSidType.AuthenticatedUserSid, null);

        using PipeSecurityDescriptorHandle sd = PipeDaclBuilder.BuildSensorHostPipeDescriptor(
            localServiceSid,
            clientSid,
            restrictedServiceSid: serviceSid);

        Assert.True(Win32PipeInterop.GetSecurityDescriptorOwner(sd.SecurityDescriptorPtr, out nint pOwner, out _));
        Assert.Equal(localServiceSid.Value, PipeDaclAuditor.SidPointerToString(pOwner));

        Assert.True(Win32PipeInterop.GetSecurityDescriptorDacl(sd.SecurityDescriptorPtr, out bool present, out nint pDacl, out _));
        Assert.True(present && pDacl != nint.Zero);
        Assert.True(Win32PipeInterop.GetAclInformation(
            pDacl,
            out Win32PipeInterop.AclSizeInformation aclInfo,
            (uint)System.Runtime.InteropServices.Marshal.SizeOf<Win32PipeInterop.AclSizeInformation>(),
            Win32PipeInterop.AclSizeInformationClass));

        Assert.Equal(2u, aclInfo.AceCount);
        var aces = new Dictionary<string, uint>(StringComparer.OrdinalIgnoreCase);
        for (uint i = 0; i < aclInfo.AceCount; i++)
        {
            Assert.True(Win32PipeInterop.GetAce(pDacl, i, out nint pAce));
            var prefix = System.Runtime.InteropServices.Marshal.PtrToStructure<Win32PipeInterop.AccessAllowedAcePrefix>(pAce);
            aces[PipeDaclAuditor.SidPointerToString(pAce + 8)] = prefix.Mask;
        }

        Assert.False(aces.ContainsKey(localServiceSid.Value), "Shared LocalService SID must NOT receive an ACE in RestrictedLocalService mode.");
        Assert.Equal(Win32PipeInterop.FileAllAccess, aces[serviceSid.Value]);
        Assert.Equal(Win32PipeInterop.AuthorizedClientPipeDaclMask, aces[clientSid.Value]);
        PipeDaclAuditor.AssertStrictClientMask(aces[clientSid.Value]);
    }

    [Fact]
    public async Task HardenedServer_EnforcesSqosIdentification_CapabilityGate_FrameAndJsonLimits_AndEnum99Rejection()
    {
        string pipeName = $"NeonCat.Test.Server.{Guid.NewGuid():N}";
        FakePawnIoBackend fakePawn = new(installed: true);
        FakeLhmReader fakeLhm = new(
        [
            new RawHardwareSensorReading(
                LibreHardwareMonitor.Hardware.HardwareType.Cpu,
                "Test CPU",
                "/cpu/0",
                LibreHardwareMonitor.Hardware.SensorType.Temperature,
                "CPU Package",
                56.5f)
        ]);
        FakeEtwController fakeEtw = new();
        FakeNativeEtwTraceApi fakeTraceApi = new();

        LhmSensorProvider lhmProvider = new(new PawnIoDetector(fakePawn), fakeLhm);
        NativeEtwFpsProvider fpsProvider = new(
            etwFpsAuthorized: false,
            etwController: fakeEtw,
            sessionFilter: new FakeInteractiveFilter(true),
            monotonicClockMs: null,
            processInfoResolver: null,
            foregroundPidResolver: null,
            hostProcessId: null,
            qpcFrequencyOverride: null,
            traceApi: fakeTraceApi);

        SensorHostConfiguration config = new()
        {
            PipeName = pipeName,
            HostIdentityMode = "TestRestrictedHost",
            AuthorizedCapabilities = [SensorCapabilityKind.AdvancedHardwareSensors],
            RequireIdentificationSqos = true,
            MaxPipeInstances = 2
        };

        await using HardenedSensorPipeServer server = new(config, lhmProvider, fpsProvider);
        server.Start();

        ServerIdentityPin expectedPin = ServerIdentityVerifier.CaptureProcessPin((uint)Environment.ProcessId);

        // 1. Valid hardened client session
        {
            (SafePipeHandle? clientHandle, int connectErr) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
            Assert.Equal(Win32PipeInterop.ErrorSuccess, connectErr);
            Assert.NotNull(clientHandle);

            using NamedPipeClientStream client = new(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: clientHandle!);

            // Verify server identity & anti-PID-reuse checks
            ServerIdentityVerificationResult okId = ServerIdentityVerifier.VerifyPipeServerIdentity(clientHandle!, expectedPin);
            Assert.True(okId.Verified);
            ServerIdentityVerificationResult staleId = ServerIdentityVerifier.VerifyPipeServerIdentity(
                clientHandle!, expectedPin with { ExpectedCreationTimeFileTime = expectedPin.ExpectedCreationTimeFileTime + 10_000_000UL });
            Assert.False(staleId.Verified);
            Assert.Equal("SERVER_CREATION_TIME_MISMATCH_PID_REUSE_SUSPECTED", staleId.FailureCode);

            // Hello
            SensorPipeResponse hello = await SendRequestAsync(client, new SensorPipeRequest(
                SensorProtocolConstants.ProtocolMajor, SensorProtocolConstants.ProtocolMinor, "req-hello", SensorPipeOperation.Hello));
            Assert.True(hello.Ok);
            Assert.NotNull(hello.Diagnostics);
            Assert.False(hello.Diagnostics!.EtwFpsAuthorized);

            // Verify server observed kernel SQOS level == SecurityIdentification (1)
            IReadOnlyList<ClientPipeIdentity> observed = server.GetObservedClients();
            Assert.NotEmpty(observed);
            Assert.Equal(Win32PipeInterop.SecurityImpersonationLevelIdentification, observed[^1].TokenImpersonationLevel);

            // Unauthorized Subscribe(["game.fps"]) MUST return CAPABILITY_NOT_AUTHORIZED with ETW == 0
            SensorPipeResponse fpsDenied = await SendRequestAsync(client, new SensorPipeRequest(
                SensorProtocolConstants.ProtocolMajor, SensorProtocolConstants.ProtocolMinor, "req-fps", SensorPipeOperation.Subscribe,
                MetricIds: [SensorMetricCatalog.GameFps]));
            Assert.False(fpsDenied.Ok);
            Assert.Equal("CAPABILITY_NOT_AUTHORIZED", fpsDenied.ErrorCode);
            Assert.Null(fpsDenied.Batch);
            Assert.Equal(0, server.EtwActivationCount);
            Assert.Equal(0, fakeTraceApi.StartTraceCalls);

            // Mixed authorized + unauthorized Subscribe MUST reject atomically with ETW == 0
            SensorPipeResponse mixedDenied = await SendRequestAsync(client, new SensorPipeRequest(
                SensorProtocolConstants.ProtocolMajor, SensorProtocolConstants.ProtocolMinor, "req-mixed", SensorPipeOperation.Subscribe,
                MetricIds: [SensorMetricCatalog.CpuTemperaturePackage, SensorMetricCatalog.GameFps]));
            Assert.False(mixedDenied.Ok);
            Assert.Equal("CAPABILITY_NOT_AUTHORIZED", mixedDenied.ErrorCode);
            Assert.Equal(0, server.EtwActivationCount);

            // Authorized Subscribe(["cpu.temperature.package"]) succeeds with real sample
            SensorPipeResponse cpuOk = await SendRequestAsync(client, new SensorPipeRequest(
                SensorProtocolConstants.ProtocolMajor, SensorProtocolConstants.ProtocolMinor, "req-cpu", SensorPipeOperation.Subscribe,
                MetricIds: [SensorMetricCatalog.CpuTemperaturePackage]));
            Assert.True(cpuOk.Ok);
            Assert.NotNull(cpuOk.Batch);
            Assert.Single(cpuOk.Batch!.Samples);
            Assert.Equal(56.5, cpuOk.Batch.Samples[0].Value);
            Assert.Equal(MetricAvailability.Available, cpuOk.Batch.Samples[0].Availability);
            Assert.Equal(0, server.EtwActivationCount);

            // Unsubscribe
            SensorPipeResponse unsub = await SendRequestAsync(client, new SensorPipeRequest(
                SensorProtocolConstants.ProtocolMajor, SensorProtocolConstants.ProtocolMinor, "req-unsub", SensorPipeOperation.Unsubscribe));
            Assert.True(unsub.Ok);
        }

        // 2. Oversized frame (> 64 KiB) MUST terminate connection
        {
            (SafePipeHandle? h, int err) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
            Assert.Equal(Win32PipeInterop.ErrorSuccess, err);
            using NamedPipeClientStream client = new(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h!);

            byte[] oversized = new byte[16];
            BinaryPrimitives.WriteInt32LittleEndian(oversized.AsSpan(0, 4), SensorProtocolConstants.MaxFrameBytes + 1);
            await client.WriteAsync(oversized);
            await client.FlushAsync();

            bool closed = false;
            try
            {
                int n = await client.ReadAsync(new byte[8]);
                closed = n == 0;
            }
            catch (IOException)
            {
                closed = true;
            }

            await WaitUntilAsync(() => server.OversizedFrameRejections >= 1);
            Assert.True(closed);
            Assert.Equal(1, server.OversizedFrameRejections);
        }

        // 3. Deep JSON (> depth 8) MUST be rejected
        {
            (SafePipeHandle? h, int err) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
            Assert.Equal(Win32PipeInterop.ErrorSuccess, err);
            using NamedPipeClientStream client = new(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h!);

            string deepJson =
                """{"protocolMajor":1,"protocolMinor":0,"requestId":"req-deep","operation":"Hello","extra":{"d1":{"d2":{"d3":{"d4":{"d5":{"d6":{"d7":{"d8":{"d9":{"d10":1}}}}}}}}}}}""";
            await WriteRawFrameAsync(client, Encoding.UTF8.GetBytes(deepJson));
            SensorPipeResponse? resp = await LengthPrefixedFrameCodec.ReadFrameAsync(
                client, SensorProtocolJsonContext.Default.SensorPipeResponse, CancellationToken.None);

            await WaitUntilAsync(() => server.DeepJsonRejections >= 1);
            Assert.NotNull(resp);
            Assert.False(resp!.Ok);
            Assert.Equal("JSON_DEPTH_EXCEEDED", resp.ErrorCode);
        }

        // 4. Numeric enum 99 MUST be rejected by SensorProtocolValidator + Enum.IsDefined
        {
            (SafePipeHandle? h, int err) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
            Assert.Equal(Win32PipeInterop.ErrorSuccess, err);
            using NamedPipeClientStream client = new(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h!);

            string numOpJson = """{"protocolMajor":1,"protocolMinor":0,"requestId":"req-num99","operation":99}""";
            await WriteRawFrameAsync(client, Encoding.UTF8.GetBytes(numOpJson));
            SensorPipeResponse? resp = await LengthPrefixedFrameCodec.ReadFrameAsync(
                client, SensorProtocolJsonContext.Default.SensorPipeResponse, CancellationToken.None);

            await WaitUntilAsync(() => server.InvalidOperationRejections >= 1);
            Assert.NotNull(resp);
            Assert.False(resp!.Ok);
            Assert.Equal("OPERATION_NOT_ALLOWED", resp.ErrorCode);
        }

        // 5. Client without SECURITY_IDENTIFICATION (default SecurityImpersonation level 2) MUST be rejected
        {
            (SafePipeHandle? h, int err) = SecurePipeFactory.TryConnectClient(
                pipeName,
                desiredAccess: Win32PipeInterop.AuthorizedClientPipeOpenAccess,
                flagsAndAttributes: Win32PipeInterop.FileFlagOverlapped,
                timeoutMs: 3000);
            Assert.Equal(Win32PipeInterop.ErrorSuccess, err);
            using NamedPipeClientStream client = new(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h!);

            SensorPipeResponse resp = await SendRequestAsync(client, new SensorPipeRequest(
                SensorProtocolConstants.ProtocolMajor, SensorProtocolConstants.ProtocolMinor, "req-imp", SensorPipeOperation.Hello));
            Assert.False(resp.Ok);
            Assert.Equal("CLIENT_SQOS_IMPERSONATION_REJECTED", resp.ErrorCode);
            await WaitUntilAsync(() => server.SqosRejections >= 1);
            Assert.Equal(1, server.SqosRejections);
        }

        Assert.Equal(0, server.EtwActivationCount);
    }

    [Fact]
    public async Task HardenedServer_EnforcesClientSidAndSessionIsolation()
    {
        string pipeName = $"NeonCat.Test.Isolation.{Guid.NewGuid():N}";
        SecurityIdentifier wrongSid = new(WellKnownSidType.LocalServiceSid, null);

        SensorHostConfiguration config = new()
        {
            PipeName = pipeName,
            AllowedClientSids = [wrongSid],
            RequireIdentificationSqos = true
        };

        await using HardenedSensorPipeServer server = new(config);
        server.Start();

        (SafePipeHandle? h, int err) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
        Assert.Equal(Win32PipeInterop.ErrorSuccess, err);
        using NamedPipeClientStream client = new(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h!);

        SensorPipeResponse resp = await SendRequestAsync(client, new SensorPipeRequest(
            SensorProtocolConstants.ProtocolMajor, SensorProtocolConstants.ProtocolMinor, "req-sid", SensorPipeOperation.Hello));
        Assert.False(resp.Ok);
        Assert.Equal("CLIENT_SID_NOT_AUTHORIZED", resp.ErrorCode);
        await WaitUntilAsync(() => server.ClientIsolationRejections >= 1);
        Assert.Equal(1, server.ClientIsolationRejections);
    }

    [Fact]
    [Trait("Gate", "Critical")]
    [Trait("GateId", "sensorhost.pipe.bounded_queue_and_redaction")]
    public void BoundedSendQueue_AndDiagnosticRedactor_PreventMemoryGrowthAndSensitiveLeakage()
    {
        int capacity = 4;
        int dropped = 0;
        Channel<SensorPipeResponse> ch = Channel.CreateBounded<SensorPipeResponse>(
            new BoundedChannelOptions(capacity) { FullMode = BoundedChannelFullMode.DropOldest });

        for (int i = 0; i < 10; i++)
        {
            HardenedSensorPipeServer.TryEnqueueBounded(
                ch,
                new SensorPipeResponse(1, 0, $"req-{i}", true, null),
                capacity,
                ref dropped);
        }

        Assert.Equal(capacity, ch.Reader.Count);
        Assert.True(dropped >= 6);

        string redacted = DiagnosticRedactor.Redact(
            @"User C:\Users\Alice\Secrets\app.exe failed for S-1-5-21-123456-7890-1001 on \\server\share\file.txt");
        Assert.DoesNotContain(@"C:\Users", redacted);
        Assert.DoesNotContain("S-1-5-21", redacted);
        Assert.DoesNotContain(@"\\server\share", redacted);
        Assert.Contains("<redacted-path>", redacted);
        Assert.Contains("<redacted-sid>", redacted);
    }

    [Fact]
    public async Task HardenedServer_ServesConcurrentClients_AndCapsObservedClientsAt64()
    {
        string pipeName = $"NeonCat.Test.Concurrent.{Guid.NewGuid():N}";
        SensorHostConfiguration config = new()
        {
            PipeName = pipeName,
            HostIdentityMode = "TestConcurrentHost",
            AuthorizedCapabilities = [SensorCapabilityKind.BaselineUserMode],
            RequireIdentificationSqos = true,
            MaxPipeInstances = 4
        };

        await using HardenedSensorPipeServer server = new(config);
        server.Start();

        // 1. Hold Client 1 open while Client 2 connects and completes a request concurrently
        (SafePipeHandle? h1, int err1) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
        Assert.Equal(Win32PipeInterop.ErrorSuccess, err1);
        using (NamedPipeClientStream client1 = new(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h1!))
        {
            SensorPipeResponse hello1 = await SendRequestAsync(client1, new SensorPipeRequest(
                SensorProtocolConstants.ProtocolMajor, SensorProtocolConstants.ProtocolMinor, "c1-hello-1", SensorPipeOperation.Hello));
            Assert.True(hello1.Ok);

            (SafePipeHandle? h2, int err2) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
            Assert.Equal(Win32PipeInterop.ErrorSuccess, err2);
            using (NamedPipeClientStream client2 = new(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h2!))
            {
                SensorPipeResponse hello2 = await SendRequestAsync(client2, new SensorPipeRequest(
                    SensorProtocolConstants.ProtocolMajor, SensorProtocolConstants.ProtocolMinor, "c2-hello", SensorPipeOperation.Hello));
                Assert.True(hello2.Ok);
            }

            // Client 1 is still alive and serving frames after Client 2 finished
            SensorPipeResponse diag1 = await SendRequestAsync(client1, new SensorPipeRequest(
                SensorProtocolConstants.ProtocolMajor, SensorProtocolConstants.ProtocolMinor, "c1-diag", SensorPipeOperation.GetDiagnostics));
            Assert.True(diag1.Ok);
        }

        // 2. Exceed 64 connections -> observed client ring queue stays strictly bounded at MaxObservedClients (64)
        for (int i = 0; i < 70; i++)
        {
            (SafePipeHandle? h, int err) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
            Assert.Equal(Win32PipeInterop.ErrorSuccess, err);
            using NamedPipeClientStream c = new(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h!);
            SensorPipeResponse r = await SendRequestAsync(c, new SensorPipeRequest(
                SensorProtocolConstants.ProtocolMajor, SensorProtocolConstants.ProtocolMinor, $"ring-{i}", SensorPipeOperation.Hello));
            Assert.True(r.Ok);
        }

        IReadOnlyList<ClientPipeIdentity> observed = server.GetObservedClients();
        Assert.Equal(HardenedSensorPipeServer.MaxObservedClients, observed.Count);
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

    private static async Task WaitUntilAsync(Func<bool> predicate, int timeoutMs = 2000)
    {
        long deadline = Environment.TickCount64 + timeoutMs;
        while (!predicate() && Environment.TickCount64 < deadline)
        {
            await Task.Delay(15);
        }
    }
}

internal sealed class FakePawnIoBackend(
    bool installed,
    PawnIoServiceStatus status = PawnIoServiceStatus.Running,
    bool hvci = true,
    bool winget = true,
    string? version = "2.2.0.0") : IPawnIoProbeBackend
{
    public PawnIoRegistrySnapshot ReadServiceRegistry() =>
        new(installed, installed ? @"\SystemRoot\System32\drivers\PawnIO.sys" : null, installed ? 3 : null, "PawnIO Service");
    public PawnIoServiceStatus QueryServiceStatus() => installed ? status : PawnIoServiceStatus.NotInstalled;
    public (bool IsInstalled, Version? Version) QueryLhmPawnIoStatus() =>
        (installed, installed && version is not null ? Version.Parse(version) : null);
    public string? ReadDriverFileVersion(string? rawImagePath) => installed ? version : null;
    public bool IsHvciEnabled() => hvci;
    public bool IsWingetAvailable() => winget;
}

internal sealed class FakeLhmReader(IReadOnlyList<RawHardwareSensorReading> readings) : ILhmHardwareReader
{
    public bool IsOpen { get; private set; }
    public int OpenCalls { get; private set; }
    public int CloseCalls { get; private set; }
    public int ReadCalls { get; private set; }

    public void Open() { IsOpen = true; OpenCalls++; }
    public void Close() { if (IsOpen) { IsOpen = false; CloseCalls++; } }
    public IReadOnlyList<RawHardwareSensorReading> UpdateAndReadAll()
    {
        if (!IsOpen) Open();
        ReadCalls++;
        return readings;
    }
    public void Dispose() => Close();
}

internal sealed class FakeEtwController : IEtwSessionController
{
    public List<string> StoppedSessions { get; } = [];
    public List<(string Prefix, int Pid)> OrphanCleanupCalls { get; } = [];

    public bool TryStopSession(string sessionName)
    {
        StoppedSessions.Add(sessionName);
        return true;
    }

    public IReadOnlyList<string> CleanupOrphanSessions(string sessionPrefix, int currentProcessId)
    {
        OrphanCleanupCalls.Add((sessionPrefix, currentProcessId));
        return [$"{sessionPrefix}999999"];
    }
}

internal sealed class FakeInteractiveFilter(bool allowAll) : IInteractiveSessionFilter
{
    public bool IsInteractiveUserProcess(uint processId, string? processName) => allowAll;
}

internal sealed unsafe class FakeNativeEtwTraceApi : INativeFpsTraceApi
{
    private readonly object _gate = new();
    private readonly Dictionary<ulong, ManualResetEventSlim> _consumers = [];
    private ulong _nextHandle = 100;
    private int _startTraceCalls;
    private int _closeTraceCalls;
    private nint _eventCallback;
    private nint _context;

    public int StartTraceCalls => Volatile.Read(ref _startTraceCalls);
    public int CloseTraceCalls => Volatile.Read(ref _closeTraceCalls);
    public string? LastSessionName { get; private set; }

    public uint StartTrace(out ulong traceHandle, string instanceName, nint properties)
    {
        Interlocked.Increment(ref _startTraceCalls);
        lock (_gate)
        {
            LastSessionName = instanceName;
            traceHandle = ++_nextHandle;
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
            ulong consumer = ++_nextHandle;
            _consumers[consumer] = new ManualResetEventSlim(false);
            _eventCallback = logfile.EventRecordCallback;
            _context = logfile.Context;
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
        Interlocked.Increment(ref _closeTraceCalls);
        lock (_gate)
        {
            if (_consumers.TryGetValue(consumerHandle, out ManualResetEventSlim? signal))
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
            cb = _eventCallback;
            ctx = _context;
        }

        if (cb == nint.Zero || ctx == nint.Zero)
        {
            return;
        }

        EtwEventRecord rec = default;
        rec.EventHeader.ProcessId = processId;
        rec.EventHeader.TimeStamp = qpcTimestamp;
        rec.EventHeader.ProviderId = NativeEtwFpsProvider.MicrosoftWindowsDxgiProviderGuid;
        rec.EventHeader.EventDescriptor.Id = NativeEtwFpsProvider.DxgiPresentStartEventId;
        rec.UserContext = ctx;

        ((delegate* unmanaged[Stdcall]<EtwEventRecord*, void>)cb)(&rec);
    }
}
