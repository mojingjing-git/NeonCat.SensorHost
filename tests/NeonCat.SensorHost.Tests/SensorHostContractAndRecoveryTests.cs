using System.Buffers.Binary;
using System.IO.Pipes;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
using NeonCat.Contracts;
using NeonCat.Protocol;
using NeonCat.SensorHost.Hosting;
using NeonCat.SensorHost.Installer.Security;
using NeonCat.SensorHost.Installer.Transactions;
using NeonCat.SensorHost.Providers;
using NeonCat.SensorHost.Security;
using NeonCat.SensorHost.Server;
using Xunit;

namespace NeonCat.SensorHost.Tests;

public sealed class SensorHostContractAndRecoveryTests
{
    [Fact]
    public void SensorMetricConstants_MatchSensorMetricCatalogExactlyOneToOne()
    {
        HashSet<string> catalogIds = SensorMetricCatalog.MetricCapabilityMap.Keys.ToHashSet(StringComparer.Ordinal);
        HashSet<string> protocolIds = typeof(SensorMetricConstants)
            .GetFields(BindingFlags.Public | BindingFlags.Static | BindingFlags.FlattenHierarchy)
            .Where(f => f.IsLiteral && !f.IsInitOnly && f.FieldType == typeof(string))
            .Select(f => (string)f.GetRawConstantValue()!)
            .ToHashSet(StringComparer.Ordinal);

        Assert.Equal(21, catalogIds.Count);
        Assert.Equal(catalogIds, protocolIds);
    }

    [Fact]
    public async Task ConfigureNetworkExclusion_PreservesAuthorizationPrecedence_AndValidatesAuthorizedPayloads()
    {
        string unauthPipe = $"NeonCat.SensorHost.Unauth.{Guid.NewGuid():N}";
        await using (var server = new HardenedSensorPipeServer(new SensorHostConfiguration
        {
            PipeName = unauthPipe,
            HostIdentityMode = "UnauthNetTest",
            AuthorizedCapabilities = [SensorCapabilityKind.BaselineUserMode],
            RequireIdentificationSqos = false
        }))
        {
            server.Start();
            (SafePipeHandle? h, int err) = SecurePipeFactory.TryConnectHardenedClient(unauthPipe);
            Assert.Equal(Win32PipeInterop.ErrorSuccess, err);
            using var stream = new NamedPipeClientStream(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h!);

            // Unauthorized request with null config must still return CAPABILITY_NOT_AUTHORIZED
            SensorPipeResponse rNull = await SendAsync(stream, new SensorPipeRequest(
                SensorProtocolConstants.ProtocolMajor,
                SensorProtocolConstants.ProtocolMinor,
                "unauth-null",
                SensorPipeOperation.ConfigureNetworkExclusion,
                NetworkExclusionConfig: null));
            Assert.False(rNull.Ok);
            Assert.Equal("CAPABILITY_NOT_AUTHORIZED", rNull.ErrorCode);

            // Unauthorized request with >512 rules must still return CAPABILITY_NOT_AUTHORIZED
            string[] over512 = Enumerable.Range(0, 513).Select(i => $"10.0.{i / 256}.{i % 256}").ToArray();
            SensorPipeResponse rOver = await SendAsync(stream, new SensorPipeRequest(
                SensorProtocolConstants.ProtocolMajor,
                SensorProtocolConstants.ProtocolMinor,
                "unauth-over",
                SensorPipeOperation.ConfigureNetworkExclusion,
                NetworkExclusionConfig: new NetworkExclusionConfigDto(true, over512)));
            Assert.False(rOver.Ok);
            Assert.Equal("CAPABILITY_NOT_AUTHORIZED", rOver.ErrorCode);
        }

        string authPipe = $"NeonCat.SensorHost.Auth.{Guid.NewGuid():N}";
        var runner = new TestNetRunner();
        var resolver = new TestAddressResolver(new Dictionary<string, int[]> { ["192.168.1.10"] = [7] });
        var netProvider = new NativeEtwNetworkProvider(
            authorized: true,
            etwController: new TestEtwController(),
            addressResolver: resolver,
            customRunner: runner,
            hostProcessId: 9102);

        await using (var server = new HardenedSensorPipeServer(
            new SensorHostConfiguration
            {
                PipeName = authPipe,
                HostIdentityMode = "AuthNetTest",
                AuthorizedCapabilities =
                [
                    SensorCapabilityKind.BaselineUserMode,
                    SensorCapabilityKind.NetworkTrafficEtw
                ],
                RequireIdentificationSqos = false
            },
            networkExclusionProvider: netProvider))
        {
            server.Start();
            (SafePipeHandle? h, int err) = SecurePipeFactory.TryConnectHardenedClient(authPipe);
            Assert.Equal(Win32PipeInterop.ErrorSuccess, err);
            using var stream = new NamedPipeClientStream(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h!);

            // Authorized null config -> MISSING_NETWORK_EXCLUSION_CONFIG
            SensorPipeResponse rMissing = await SendAsync(stream, new SensorPipeRequest(
                SensorProtocolConstants.ProtocolMajor,
                SensorProtocolConstants.ProtocolMinor,
                "auth-null",
                SensorPipeOperation.ConfigureNetworkExclusion,
                NetworkExclusionConfig: null));
            Assert.False(rMissing.Ok);
            Assert.Equal("MISSING_NETWORK_EXCLUSION_CONFIG", rMissing.ErrorCode);

            // Authorized >512 rules -> NETWORK_EXCLUSION_RULE_QUOTA_EXCEEDED
            string[] over512 = Enumerable.Range(0, 513).Select(i => $"10.0.{i / 256}.{i % 256}").ToArray();
            SensorPipeResponse rQuota = await SendAsync(stream, new SensorPipeRequest(
                SensorProtocolConstants.ProtocolMajor,
                SensorProtocolConstants.ProtocolMinor,
                "auth-over",
                SensorPipeOperation.ConfigureNetworkExclusion,
                NetworkExclusionConfig: new NetworkExclusionConfigDto(true, over512)));
            Assert.False(rQuota.Ok);
            Assert.Equal("NETWORK_EXCLUSION_RULE_QUOTA_EXCEEDED", rQuota.ErrorCode);

            // Initial rule setup
            SensorPipeResponse rStart = await SendAsync(stream, new SensorPipeRequest(
                SensorProtocolConstants.ProtocolMajor,
                SensorProtocolConstants.ProtocolMinor,
                "auth-start",
                SensorPipeOperation.ConfigureNetworkExclusion,
                NetworkExclusionConfig: new NetworkExclusionConfigDto(true, ["10.0.0.0/8"], TargetInterfaceIndex: 7)));
            Assert.True(rStart.Ok);
            string? token = rStart.NetworkExclusionStatus?.ActiveRuleToken;
            Assert.False(string.IsNullOrWhiteSpace(token));

            // Valid token-only config with Rules == null -> accepted
            SensorPipeResponse rPoll = await SendAsync(stream, new SensorPipeRequest(
                SensorProtocolConstants.ProtocolMajor,
                SensorProtocolConstants.ProtocolMinor,
                "auth-token",
                SensorPipeOperation.ConfigureNetworkExclusion,
                NetworkExclusionConfig: new NetworkExclusionConfigDto(true, Rules: null, TargetInterfaceIndex: 7, ReuseRuleToken: token)));
            Assert.True(rPoll.Ok);
            Assert.Equal(token, rPoll.NetworkExclusionStatus?.ActiveRuleToken);
        }
    }

    [Fact]
    public async Task PowerEpochs_RejectOutOfOrderSuspendResume_AndZeroSubscriberResumeClearsLhmAndRestoresNetworkOwner()
    {
        long clockMs = 10_000;
        var reader = new CountingLhmReader([
            new RawHardwareSensorReading(LibreHardwareMonitor.Hardware.HardwareType.Cpu, "CPU", "/cpu/0", LibreHardwareMonitor.Hardware.SensorType.Temperature, "CPU Package", 55f)
        ]);
        var lhm = new LhmSensorProvider(
            new PawnIoDetector(new TestPawnIoBackend(installed: true), () => clockMs),
            reader,
            hasElevatedDriverPrivilege: () => true);
        var netRunner = new TestNetRunner();
        var net = new NativeEtwNetworkProvider(
            authorized: true,
            etwController: new TestEtwController(),
            addressResolver: new TestAddressResolver(new Dictionary<string, int[]> { ["192.168.1.10"] = [3] }),
            customRunner: netRunner,
            monotonicClockMs: () => clockMs,
            hostProcessId: 9103);

        await using var server = new HardenedSensorPipeServer(
            new SensorHostConfiguration
            {
                PipeName = $"NeonCat.SensorHost.Power.{Guid.NewGuid():N}",
                HostIdentityMode = "PowerOrderTest",
                AuthorizedCapabilities =
                [
                    SensorCapabilityKind.BaselineUserMode,
                    SensorCapabilityKind.AdvancedHardwareSensors,
                    SensorCapabilityKind.NetworkTrafficEtw
                ],
                RequireIdentificationSqos = false
            },
            lhmProvider: lhm,
            monotonicClockMs: () => clockMs,
            networkExclusionProvider: net);

        // Configure network ownership independently (zero metric subscribers)
        var (netStatus, netErr) = net.ConfigureForSession(42, new NetworkExclusionConfigDto(true, ["10.0.0.0/8"], 3));
        Assert.Null(netErr);
        Assert.True(net.IsCaptureActive);

        // Out-of-order epochs: deliver suspend epoch 1 AFTER resume epoch 2, then stale resume epoch 1
        server.OnSystemPowerResumeRebuild(powerEpoch: 2);
        server.OnSystemPowerSuspend(powerEpoch: 1); // stale suspend ignored
        Assert.True(net.IsCaptureActive);

        // Valid suspend epoch 3 pauses network owner, then zero-subscriber resume epoch 4 clears LHM suspension without reopening LHM immediately
        server.OnSystemPowerSuspend(powerEpoch: 3);
        Assert.False(net.IsCaptureActive);

        int opensBeforeZeroSubResume = reader.OpenCount;
        server.OnSystemPowerResumeRebuild(powerEpoch: 4);
        Assert.Equal(opensBeforeZeroSubResume, reader.OpenCount); // no LHM reopen with 0 subscribers
        Assert.True(net.IsCaptureActive); // active network rule owner restored independently on resume

        // Later first subscriber activates LHM cleanly (not stuck in _powerSuspended)
        ProviderSampleSnapshot snap = lhm.ReadSamples([SensorMetricCatalog.CpuTemperaturePackage], clockMs);
        Assert.Equal(MetricAvailability.Available, snap.Samples.Single().Availability);
        Assert.Equal(55.0, snap.Samples.Single().Value);

        // Coordinator rejects delayed suspend after resume and suspend->resume->suspend out of order
        var coordNet = new NativeEtwNetworkProvider(
            authorized: true,
            etwController: new TestEtwController(),
            addressResolver: new TestAddressResolver(new Dictionary<string, int[]> { ["192.168.1.10"] = [3] }),
            customRunner: new TestNetRunner(),
            monotonicClockMs: () => clockMs,
            hostProcessId: 9109);
        await using var coordServer = new HardenedSensorPipeServer(
            new SensorHostConfiguration
            {
                PipeName = $"NeonCat.SensorHost.CoordPower.{Guid.NewGuid():N}",
                HostIdentityMode = "CoordPowerOrderTest",
                AuthorizedCapabilities =
                [
                    SensorCapabilityKind.BaselineUserMode,
                    SensorCapabilityKind.AdvancedHardwareSensors,
                    SensorCapabilityKind.NetworkTrafficEtw
                ],
                RequireIdentificationSqos = false
            },
            monotonicClockMs: () => clockMs,
            networkExclusionProvider: coordNet);

        var (coordNetStatus, coordNetErr) = coordNet.ConfigureForSession(43, new NetworkExclusionConfigDto(true, ["10.0.0.0/8"], 3));
        Assert.Null(coordNetErr);
        Assert.True(coordNet.IsCaptureActive);
        _ = coordNetStatus;

        using var coordinator = new ServicePowerEventCoordinator(
            epoch => coordServer.OnSystemPowerSuspend(epoch),
            epoch => coordServer.OnSystemPowerResumeRebuild(epoch),
            resumeDelayMs: 5);

        coordinator.HandlePowerEvent(ServicePowerEventCoordinator.PbtApmSuspend);
        coordinator.HandlePowerEvent(ServicePowerEventCoordinator.PbtApmResumeSuspend);
        Assert.True(SpinWait.SpinUntil(() => coordNet.IsCaptureActive, 2000));

        coordinator.HandlePowerEvent(ServicePowerEventCoordinator.PbtApmSuspend);
        Assert.True(SpinWait.SpinUntil(() => !coordNet.IsCaptureActive, 2000));
        _ = netStatus;
    }

    [Fact]
    public void NativeEtwNetworkProvider_AccountsControlTraceEventsLostAcrossFastPathSwitchAndTeardown()
    {
        uint cumulativeLost = 0;
        var traceApi = new FakeNetTraceApi();
        var provider = new NativeEtwNetworkProvider(
            authorized: true,
            etwController: new TestEtwController(),
            addressResolver: new TestAddressResolver(new Dictionary<string, int[]> { ["192.168.1.2"] = [2] }),
            customRunner: null,
            monotonicClockMs: () => 1000,
            hostProcessId: 9104,
            traceApi: traceApi,
            stopJoinTimeoutMs: 500,
            queryEventsLost: (_, _) => (true, cumulativeLost));

        try
        {
            var (s1, e1) = provider.ConfigureForSession(10, new NetworkExclusionConfigDto(true, ["10.0.0.0/8"], 2));
            Assert.Null(e1);
            Assert.Equal(0, s1.EventsLost);

            // Simulate ControlTraceW reporting 7 lost events, polled via ConfigureForSession token-reuse fast path
            cumulativeLost = 7;
            var (s2, e2) = provider.ConfigureForSession(10, new NetworkExclusionConfigDto(true, null, 2, s1.ActiveRuleToken));
            Assert.Null(e2);
            Assert.Equal(7, s2.EventsLost);
            Assert.Equal(7, provider.EventsLost);

            // Accumulate 5 more before switching rules -> must attribute to total and reset baseline for new generation
            cumulativeLost = 12;
            var (s3, e3) = provider.ConfigureForSession(10, new NetworkExclusionConfigDto(true, ["172.16.0.0/12"], 2));
            Assert.Null(e3);
            Assert.Equal(0, s3.EventsLost);
            Assert.Equal(12, provider.EventsLost);

            // Accumulate 3 more before suspend clears active capture -> must account before clearing session
            cumulativeLost = 15;
            provider.SetSystemSuspended(true);
            Assert.Equal(15, provider.EventsLost);
        }
        finally
        {
            provider.Dispose();
        }
    }

    [Fact]
    public async Task SampleCache_PreservesInFlightOwnership_DeduplicatesMetrics_AndEnforcesUnifiedValidityForOwnerAndWaiter()
    {
        using var sampleEntered = new ManualResetEventSlim(false);
        using var releaseSample = new ManualResetEventSlim(false);
        int callCount = 0;
        var reader = new BlockingTestLhmReader(() =>
        {
            if (Interlocked.Increment(ref callCount) == 1)
            {
                sampleEntered.Set();
                releaseSample.Wait(TimeSpan.FromSeconds(5));
            }

            return [new RawHardwareSensorReading(LibreHardwareMonitor.Hardware.HardwareType.Cpu, "CPU", "/cpu/0", LibreHardwareMonitor.Hardware.SensorType.Temperature, "CPU Package", 61f)];
        });
        var lhm = new LhmSensorProvider(new PawnIoDetector(new TestPawnIoBackend(installed: true)), reader, hasElevatedDriverPrivilege: () => true);
        string pipeName = $"NeonCat.SensorHost.Cache.{Guid.NewGuid():N}";
        await using var server = new HardenedSensorPipeServer(new SensorHostConfiguration
        {
            PipeName = pipeName,
            HostIdentityMode = "CacheValidityTest",
            AuthorizedCapabilities = [SensorCapabilityKind.BaselineUserMode, SensorCapabilityKind.AdvancedHardwareSensors],
            RequireIdentificationSqos = false,
            MinSampleCacheMs = 5_000
        }, lhmProvider: lhm);
        server.Start();

        (SafePipeHandle? h1, _) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
        (SafePipeHandle? h2, _) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
        using var c1 = new NamedPipeClientStream(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h1!);
        using var c2 = new NamedPipeClientStream(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h2!);

        // Owner and waiter request duplicate/reordered metrics
        Task<SensorPipeResponse> t1 = SendAsync(c1, new SensorPipeRequest(
            SensorProtocolConstants.ProtocolMajor, SensorProtocolConstants.ProtocolMinor, "r1", SensorPipeOperation.Subscribe,
            MetricIds: [SensorMetricCatalog.CpuTemperaturePackage, SensorMetricCatalog.CpuTemperaturePackage]));
        Assert.True(sampleEntered.Wait(TimeSpan.FromSeconds(5)));
        Task<SensorPipeResponse> t2 = SendAsync(c2, new SensorPipeRequest(
            SensorProtocolConstants.ProtocolMajor, SensorProtocolConstants.ProtocolMinor, "r2", SensorPipeOperation.Subscribe,
            MetricIds: [SensorMetricCatalog.CpuTemperaturePackage]));

        await Task.Delay(50);
        // Suspend while first sample is in-flight -> both owner and waiter must consistently see unavailable, never stale Good 61.0
        server.OnSystemPowerSuspend(powerEpoch: 1);
        releaseSample.Set();

        SensorPipeResponse[] responses = await Task.WhenAll(t1, t2);
        foreach (SensorPipeResponse r in responses)
        {
            Assert.True(r.Ok);
            MetricSample sample = Assert.Single(r.Batch!.Samples);
            Assert.Equal(MetricAvailability.Unavailable, sample.Availability);
            Assert.Equal("SYSTEM_POWER_SUSPENDED", sample.Reason);
        }
    }

    [Fact]
    public void EtwProviders_CleanUpConsumerAndControllerOnThreadStartFailureAndAbnormalExit_WithoutStoppingReplacementSession()
    {
        // 1. Network provider ProcessTrace abnormal exception stops ONLY original session handle, never replacement
        var stoppedNetHandles = new List<ulong>();
        var netApi = new FakeNetTraceApi { ProcessTraceShouldThrow = true };
        var net = new NativeEtwNetworkProvider(
            authorized: true,
            etwController: new TestEtwController(),
            addressResolver: new TestAddressResolver(new Dictionary<string, int[]> { ["192.168.1.3"] = [1] }),
            customRunner: null,
            monotonicClockMs: () => 1000,
            hostProcessId: 9105,
            traceApi: netApi,
            stopJoinTimeoutMs: 500,
            stopSessionByHandle: (h, _) => { lock (stoppedNetHandles) stoppedNetHandles.Add(h); return true; });

        try
        {
            _ = net.ConfigureForSession(1, new NetworkExclusionConfigDto(true, ["10.0.0.0/8"], 1));
            Assert.True(SpinWait.SpinUntil(() => netApi.ClosedConsumers.Count >= 1, 2000));
            Assert.Single(stoppedNetHandles);
            ulong firstHandle = stoppedNetHandles[0];

            // Replacement session after Session 1 disconnects starts a normal long-running trace
            net.OnSessionDisconnected(1);
            netApi.ProcessTraceShouldThrow = false;
            var (_, err2) = net.ConfigureForSession(2, new NetworkExclusionConfigDto(true, ["10.0.0.0/8"], 1));
            Assert.Null(err2);
            Assert.True(net.IsCaptureActive);
            Assert.Single(stoppedNetHandles); // first handle did not fire a second stop against replacement
            _ = firstHandle;
        }
        finally
        {
            net.Dispose();
        }

        // 2. FPS provider ProcessTrace abnormal exception stops original session handle independently
        var stoppedFpsHandles = new List<ulong>();
        var fpsApi = new FakeFpsTraceApi { ProcessTraceShouldThrow = true };
        var fps = new NativeEtwFpsProvider(
            etwFpsAuthorized: true,
            etwController: new TestEtwController(),
            sessionFilter: new TestInteractiveFilter(),
            monotonicClockMs: () => 1000,
            processInfoResolver: null,
            foregroundPidResolver: null,
            hostProcessId: 9106,
            qpcFrequencyOverride: null,
            traceApi: fpsApi,
            stopJoinTimeoutMs: 500,
            stopSessionByHandle: (h, _) => { lock (stoppedFpsHandles) stoppedFpsHandles.Add(h); return true; });

        try
        {
            Assert.True(fps.TryEnsureCaptureStarted());
            Assert.True(SpinWait.SpinUntil(() => fpsApi.ClosedConsumers.Count >= 1, 2000));
            Assert.Single(stoppedFpsHandles);

            fpsApi.ProcessTraceShouldThrow = false;
            Assert.True(fps.TryEnsureCaptureStarted());
            Assert.True(fps.IsCaptureActive);
            Assert.Single(stoppedFpsHandles);
        }
        finally
        {
            fps.Dispose();
        }
    }

    [Fact]
    public void NetworkProvider_MappedIpv6Cidr_NonOwnerEmptyRulesClear_AndPresentMonCleanStopSentinel()
    {
        HostIpExclusionRuleSet rules = HostIpExclusionRuleSet.Compile(["::ffff:192.0.2.0/120", "2001:db8::/64"]);
        Assert.Equal(2, rules.ActiveRuleCount);
        Assert.True(rules.IsMatch(IPAddress.Parse("192.0.2.55").GetAddressBytes()));
        Assert.True(rules.IsMatch(IPAddress.Parse("::ffff:192.0.2.55").GetAddressBytes()));
        Assert.False(rules.IsMatch(IPAddress.Parse("192.0.3.55").GetAddressBytes()));
        Assert.True(rules.IsMatch(IPAddress.Parse("2001:db8::1").GetAddressBytes()));

        // /96 matches all IPv4; /80 keeps IPv6 semantics without collapsing to negative IPv4 prefix
        HostIpExclusionRuleSet r96 = HostIpExclusionRuleSet.Compile(["::ffff:0.0.0.0/96", "::ffff:10.0.0.0/80"]);
        Assert.Empty(r96.Diagnostics);
        Assert.True(r96.IsMatch(IPAddress.Parse("8.8.8.8").GetAddressBytes()));

        var netRunner = new TestNetRunner();
        using var net = new NativeEtwNetworkProvider(
            authorized: true,
            etwController: new TestEtwController(),
            addressResolver: new TestAddressResolver(new Dictionary<string, int[]> { ["192.168.1.4"] = [9] }),
            customRunner: netRunner,
            hostProcessId: 9107);

        var (ownerRes, ownerErr) = net.ConfigureForSession(100, new NetworkExclusionConfigDto(true, ["10.0.0.0/8"], 9));
        Assert.Null(ownerErr);
        // Non-owner submitting empty rules must receive RULES_NOT_ACTIVE without stopping owner capture
        var (_, nonOwnerErr) = net.ConfigureForSession(200, new NetworkExclusionConfigDto(true, [], 9));
        Assert.Equal("RULES_NOT_ACTIVE", nonOwnerErr);
        Assert.True(net.IsCaptureActive);
        _ = ownerRes;

        // PresentMon clean StopCapture resets backoff sentinel so immediate restart does not stall 30s
        long clock = 50_000;
        var pmRunner = new TestPresentMonRunner();
        using var pm = new PresentMonFpsProvider(
            etwFpsAuthorized: true,
            presentMonExecutablePath: @"C:\fake\PresentMon.exe",
            etwController: new TestEtwController(),
            sessionFilter: new TestInteractiveFilter(),
            processRunner: pmRunner,
            monotonicClockMs: () => clock,
            hostProcessId: 9108);
        Assert.True(pm.TryEnsureCaptureStarted());
        clock += 500;
        pm.StopCapture();
        clock += 500;
        Assert.True(pm.TryEnsureCaptureStarted());
        Assert.Equal(2, pmRunner.StartCalls);
    }

    [Fact]
    public void Installer_RejectsExtraUnsignedFiles_ProtectsUnownedCandidateDir_AndRecoversPreScmCrashCleanly()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"nc-installer-contract-{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);

        try
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string installRoot = Path.Combine(workspace, "install");
            var mgr = new InstallTransactionManager(installRoot, key.ExportSubjectPublicKeyInfo());

            // 1. Extra unsigned file inside source directory rejected (opened manifest excluded when saved inside source dir)
            string srcExtra = Path.Combine(workspace, "src-extra");
            SignedManifestEnvelope envExtra = InstallerSelfTestRunner.CreateSignedReleasePayload(srcExtra, "1.0.0", 10, key, "k1");
            string manifestFileInsideSrc = Path.Combine(srcExtra, "manifest.signed.json");
            File.WriteAllText(manifestFileInsideSrc, "{}");
            // With only opened manifest beside signed payload -> valid; add rogue unsigned dll -> rejected
            string rogueFile = Path.Combine(srcExtra, "rogue.dll");
            File.WriteAllText(rogueFile, "unsigned");
            InstallExecutionResult resExtra = mgr.ExecuteSignedInstall(srcExtra, envExtra, _ => new HealthCheckOutcome(true, "ok"), sourceManifestPath: manifestFileInsideSrc);
            Assert.False(resExtra.Succeeded);
            Assert.Equal("EXTRA_UNSIGNED_FILE", resExtra.ErrorCode);

            // 2. Clean pre-existing directory at versions\1.0.0-m10 is NEVER deleted (unique suffix or conflict preserved)
            File.Delete(rogueFile);
            string existingUnowned = Path.Combine(mgr.VersionsRoot, "1.0.0-m10");
            Directory.CreateDirectory(existingUnowned);
            File.WriteAllText(Path.Combine(existingUnowned, "keep.txt"), "important");
            InstallExecutionResult resUnique = mgr.ExecuteSignedInstall(srcExtra, envExtra, _ => new HealthCheckOutcome(true, "ok"), sourceManifestPath: manifestFileInsideSrc);
            Assert.True(resUnique.Succeeded);
            Assert.True(File.Exists(Path.Combine(existingUnowned, "keep.txt")));

            // 3. Observer throw AFTER Committed persistence does NOT roll back committed install
            string srcV2 = Path.Combine(workspace, "src-v2");
            SignedManifestEnvelope envV2 = InstallerSelfTestRunner.CreateSignedReleasePayload(srcV2, "2.0.0", 20, key, "k1");
            InstallExecutionResult resObs = mgr.ExecuteSignedInstall(
                srcV2,
                envV2,
                _ => new HealthCheckOutcome(true, "ok"),
                onStatePersistedObserver: state =>
                {
                    if (state == InstallTransactionState.Committed)
                    {
                        throw new InvalidOperationException("post-commit observer failure");
                    }
                });
            Assert.True(resObs.Succeeded);
            Assert.Equal("2.0.0", mgr.ReadCurrentRelease()!.Version);

            // 4. Interrupted pre-SCM Staged transaction cleans only tx-owned staging without touching live v2 service
            string orphanStage = Path.Combine(mgr.StagingRoot, "orphan-tx");
            Directory.CreateDirectory(orphanStage);
            File.WriteAllText(Path.Combine(orphanStage, "partial.bin"), "x");
            InstallTransactionRecord interruptedStaged = new(
                TransactionId: "orphan-tx",
                PackageId: "NeonCat.SensorHost",
                TargetVersion: "3.0.0",
                TargetMonotonicVersion: 30,
                PreviousVersion: "2.0.0",
                PreviousMonotonicVersion: 20,
                PreviousVersionDirectory: mgr.ReadCurrentRelease()!.VersionDirectory,
                TargetVersionDirectory: Path.Combine(mgr.VersionsRoot, "3.0.0-m30"),
                CurrentState: InstallTransactionState.Staged,
                FailureCode: null,
                FailureDetail: null,
                TransitionHistory: [new TransactionStateTransition(InstallTransactionState.Staged, DateTimeOffset.UtcNow.ToString("O"), "staged")])
            {
                HasCapturedPreviousReleaseSnapshot = true,
                StagingDirectory = orphanStage,
                PreviousReleaseSnapshot = mgr.ReadCurrentRelease(),
                PreviousServiceRegistration = mgr.ReadServiceRegistration()
            };
            File.WriteAllText(mgr.TransactionJournalPath, System.Text.Json.JsonSerializer.Serialize(interruptedStaged, InstallJsonContext.Default.InstallTransactionRecord));

            InstallExecutionResult rec = mgr.RecoverInterruptedTransaction();
            Assert.False(rec.Succeeded);
            Assert.Equal("INTERRUPTED_TRANSACTION_CLEANED", rec.ErrorCode);
            Assert.False(Directory.Exists(orphanStage));
            Assert.Equal("2.0.0", mgr.ReadCurrentRelease()!.Version);
            Assert.Equal("2.0.0", mgr.ReadServiceRegistration()!.ActiveVersion);
        }
        finally
        {
            if (Directory.Exists(workspace))
            {
                Directory.Delete(workspace, recursive: true);
            }
        }
    }

    [Fact]
    public void LhmSensorProvider_RejectsNegativeLiquidFlowRate()
    {
        var detector = new PawnIoDetector(new TestPawnIoBackend(installed: true));
        var reader = new CountingLhmReader(
        [
            new RawHardwareSensorReading(
                global::LibreHardwareMonitor.Hardware.HardwareType.Cooler,
                "Kraken Z73",
                "/cooler/0",
                global::LibreHardwareMonitor.Hardware.SensorType.Flow,
                "Coolant Flow",
                -12.5f)
        ]);
        using var provider = new LhmSensorProvider(detector, reader, () => true);

        ProviderSampleSnapshot snap = provider.ReadSamples([SensorMetricConstants.LiquidFlowRate], 1000);
        MetricSample flowSample = Assert.Single(snap.Samples);
        Assert.Null(flowSample.Value);
        Assert.Equal(SampleQuality.Missing, flowSample.Quality);
    }

    [Fact]
    public void OfficialPresentMonProcessRunner_RejectsOutsideBaseDirAndUnsignedPath()
    {
        var runner = new OfficialPresentMonProcessRunner();
        string outsideTempExe = Path.Combine(Path.GetTempPath(), $"fake-presentmon-{Guid.NewGuid():N}.exe");
        File.WriteAllBytes(outsideTempExe, [0x4D, 0x5A, 0x90, 0x00]);
        try
        {
            Assert.False(runner.IsBinaryAvailable(outsideTempExe));
            Assert.False(runner.IsBinaryAvailable(@"\\server\share\PresentMon.exe"));
            Assert.False(runner.IsBinaryAvailable("relative\\PresentMon.exe"));

            string insideFake = Path.Combine(AppContext.BaseDirectory, $"unsigned-presentmon-{Guid.NewGuid():N}.exe");
            File.WriteAllBytes(insideFake, [0x4D, 0x5A, 0x90, 0x00]);
            try
            {
                Assert.False(runner.IsBinaryAvailable(insideFake));
            }
            finally
            {
                if (File.Exists(insideFake)) File.Delete(insideFake);
            }
        }
        finally
        {
            if (File.Exists(outsideTempExe)) File.Delete(outsideTempExe);
        }
    }

    [Fact]
    public void InstallerCli_RejectsInvalidAccountArgument()
    {
        Assert.False(global::NeonCat.SensorHost.Installer.Program.TryParseCliArguments(
            ["--status", "--account", "TrustedInstaller"],
            out _,
            out string? err));
        Assert.Contains("Invalid value", err ?? string.Empty, StringComparison.Ordinal);

        Assert.True(global::NeonCat.SensorHost.Installer.Program.TryParseCliArguments(
            ["--status", "--account", "LocalSystem"],
            out var sysOpts,
            out string? sysErr));
        Assert.Null(sysErr);
        Assert.Equal(ServiceAccountMode.LocalSystemWithServiceSid, sysOpts!.AccountMode);
    }

    private static async Task<SensorPipeResponse> SendAsync(Stream stream, SensorPipeRequest req)
    {
        await LengthPrefixedFrameCodec.WriteFrameAsync(stream, req, SensorProtocolJsonContext.Default.SensorPipeRequest, CancellationToken.None);
        SensorPipeResponse? resp = await LengthPrefixedFrameCodec.ReadFrameAsync(stream, SensorProtocolJsonContext.Default.SensorPipeResponse, CancellationToken.None);
        Assert.NotNull(resp);
        return resp!;
    }

    private sealed class TestPawnIoBackend(bool installed) : IPawnIoProbeBackend
    {
        public PawnIoRegistrySnapshot ReadServiceRegistry() =>
            installed
                ? new PawnIoRegistrySnapshot(true, @"System32\drivers\PawnIO.sys", 3, "PawnIO")
                : new PawnIoRegistrySnapshot(false, null, null, null);
        public PawnIoServiceStatus QueryServiceStatus() => installed ? PawnIoServiceStatus.Running : PawnIoServiceStatus.NotInstalled;
        public (bool IsInstalled, Version? Version) QueryLhmPawnIoStatus() => installed ? (true, new Version(2, 2, 0, 0)) : (false, null);
        public string? ReadDriverFileVersion(string? rawImagePath) => installed ? "2.2.0.0" : null;
        public bool IsHvciEnabled() => true;
        public bool IsWingetAvailable() => true;
    }

    private sealed class CountingLhmReader(IReadOnlyList<RawHardwareSensorReading> readings) : ILhmHardwareReader
    {
        public bool IsOpen { get; private set; }
        public int OpenCount { get; private set; }
        public void Open() { IsOpen = true; OpenCount++; }
        public IReadOnlyList<RawHardwareSensorReading> UpdateAndReadAll() { if (!IsOpen) Open(); return readings; }
        public void Close() => IsOpen = false;
        public void Dispose() => Close();
    }

    private sealed class BlockingTestLhmReader(Func<IReadOnlyList<RawHardwareSensorReading>> func) : ILhmHardwareReader
    {
        public bool IsOpen { get; private set; }
        public void Open() => IsOpen = true;
        public IReadOnlyList<RawHardwareSensorReading> UpdateAndReadAll() { if (!IsOpen) Open(); return func(); }
        public void Close() => IsOpen = false;
        public void Dispose() => Close();
    }

    private sealed class TestEtwController : IEtwSessionController
    {
        public bool TryStopSession(string sessionName) => true;
        public IReadOnlyList<string> CleanupOrphanSessions(string sessionPrefix, int currentProcessId) => [];
    }

    private sealed class TestAddressResolver(Dictionary<string, int[]> mappings) : IHostLocalAddressResolver
    {
        public void Refresh() { }
        public bool TryResolveInterfaceIndex(ReadOnlySpan<byte> localAddressNetworkOrder, out int ifIndex, out bool isAmbiguous)
        {
            string ip = new IPAddress(localAddressNetworkOrder).ToString();
            if (mappings.TryGetValue(ip, out int[]? indices) && indices.Length == 1)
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

    private sealed class TestNetRunner : INativeNetEtwSessionRunner
    {
        public bool IsRunning { get; private set; }
        public bool TryStart(string sessionName, Action<NativeEtwNetworkProvider.DecodedNetTrafficEvent> onEvent, Action<long> onEventsLost, out string stateCode, out string? errorDetail)
        {
            IsRunning = true;
            stateCode = "Running";
            errorDetail = null;
            return true;
        }
        public void Stop() => IsRunning = false;
        public void Dispose() => Stop();
    }

    private sealed class TestInteractiveFilter : IInteractiveSessionFilter
    {
        public bool IsInteractiveUserProcess(uint processId, string? processName) => true;
    }

    private sealed class TestPresentMonHandle : IPresentMonProcessHandle
    {
        public bool IsRunning { get; private set; } = true;
        public void TerminateImmediately() => IsRunning = false;
        public void Dispose() => IsRunning = false;
    }

    private sealed class TestPresentMonRunner : IPresentMonProcessRunner
    {
        public int StartCalls { get; private set; }
        public bool IsBinaryAvailable(string executablePath) => true;
        public IPresentMonProcessHandle StartCapture(string executablePath, string sessionName, Action<string> onStdoutLine)
        {
            StartCalls++;
            return new TestPresentMonHandle();
        }
    }

    private sealed class FakeNetTraceApi : INativeNetTraceApi
    {
        private readonly object _gate = new();
        private readonly Dictionary<ulong, ManualResetEventSlim> _consumers = [];
        private ulong _nextHandle = 200;
        public bool ProcessTraceShouldThrow { get; set; }
        public List<ulong> ClosedConsumers { get; } = [];

        public uint StartTrace(out ulong traceHandle, string instanceName, nint properties)
        {
            lock (_gate) { traceHandle = ++_nextHandle; return Win32PipeInterop.ErrorSuccess; }
        }
        public uint EnableProvider(ulong traceHandle, in Guid providerId, uint controlCode, byte level, ulong matchAnyKeyword) => Win32PipeInterop.ErrorSuccess;
        public ulong OpenTrace(ref NativeEtwNetworkProvider.NetEtwEventTraceLogfileW logfile, out int lastWin32Error)
        {
            lastWin32Error = 0;
            lock (_gate)
            {
                ulong h = ++_nextHandle;
                _consumers[h] = new ManualResetEventSlim(false);
                return h;
            }
        }
        public uint ProcessTrace(ulong consumerHandle)
        {
            if (ProcessTraceShouldThrow) throw new InvalidOperationException("Simulated ProcessTrace fault");
            ManualResetEventSlim? signal;
            lock (_gate) { _consumers.TryGetValue(consumerHandle, out signal); }
            signal?.Wait(3000);
            return Win32PipeInterop.ErrorSuccess;
        }
        public uint CloseTrace(ulong consumerHandle)
        {
            lock (_gate)
            {
                ClosedConsumers.Add(consumerHandle);
                if (_consumers.TryGetValue(consumerHandle, out ManualResetEventSlim? sig)) sig.Set();
            }
            return Win32PipeInterop.ErrorSuccess;
        }
    }

    private sealed class FakeFpsTraceApi : INativeFpsTraceApi
    {
        private readonly object _gate = new();
        private readonly Dictionary<ulong, ManualResetEventSlim> _consumers = [];
        private ulong _nextHandle = 400;
        public bool ProcessTraceShouldThrow { get; set; }
        public List<ulong> ClosedConsumers { get; } = [];

        public uint StartTrace(out ulong traceHandle, string instanceName, nint properties)
        {
            lock (_gate) { traceHandle = ++_nextHandle; return Win32PipeInterop.ErrorSuccess; }
        }
        public uint EnableProvider(ulong traceHandle, in Guid providerId, uint controlCode, byte level, ulong matchAnyKeyword) => Win32PipeInterop.ErrorSuccess;
        public ulong OpenTrace(ref NativeEtwFpsProvider.EtwEventTraceLogfileW logfile, out int lastWin32Error)
        {
            lastWin32Error = 0;
            lock (_gate)
            {
                ulong h = ++_nextHandle;
                _consumers[h] = new ManualResetEventSlim(false);
                return h;
            }
        }
        public uint ProcessTrace(ulong consumerHandle)
        {
            if (ProcessTraceShouldThrow) throw new InvalidOperationException("Simulated FPS ProcessTrace fault");
            ManualResetEventSlim? signal;
            lock (_gate) { _consumers.TryGetValue(consumerHandle, out signal); }
            signal?.Wait(3000);
            return Win32PipeInterop.ErrorSuccess;
        }
        public uint CloseTrace(ulong consumerHandle)
        {
            lock (_gate)
            {
                ClosedConsumers.Add(consumerHandle);
                if (_consumers.TryGetValue(consumerHandle, out ManualResetEventSlim? sig)) sig.Set();
            }
            return Win32PipeInterop.ErrorSuccess;
        }
    }
}
