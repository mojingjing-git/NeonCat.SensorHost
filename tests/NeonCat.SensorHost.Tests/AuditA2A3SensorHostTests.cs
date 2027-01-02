using System.IO.Pipes;
using Microsoft.Win32.SafeHandles;
using NeonCat.Protocol;
using NeonCat.SensorHost.Installer.Security;
using NeonCat.SensorHost.Installer.Transactions;
using NeonCat.SensorHost.Security;
using NeonCat.SensorHost.Server;
using Xunit;

namespace NeonCat.SensorHost.Tests;

public sealed class AuditA2A3SensorHostTests
{
    [Fact]
    public async Task PipeServer_ProcessRequestException_ReturnsInternalErrorAndAcceptLoopSurvives()
    {
        bool throwOnNextClockCall = false;
        long tick = 1000L;
        long FaultyClock()
        {
            if (Interlocked.Exchange(ref throwOnNextClockCall, false))
            {
                throw new InvalidOperationException("Simulated transient provider fault");
            }

            return Interlocked.Add(ref tick, 10L);
        }

        string pipeName = $"NeonCat.SensorHost.A2Test.{Guid.NewGuid():N}";
        var cfg = new SensorHostConfiguration
        {
            PipeName = pipeName,
            HostIdentityMode = "TestRestrictedHost",
            MaxPipeInstances = 1,
            RequireIdentificationSqos = false
        };
        await using var server = new HardenedSensorPipeServer(cfg, monotonicClockMs: FaultyClock);
        server.Start();

        // Session 1: arm fault right before sending Diagnostics -> receives INTERNAL_SERVER_ERROR
        {
            (SafePipeHandle? h1, int err1) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
            Assert.Equal(Win32PipeInterop.ErrorSuccess, err1);
            using var c1 = new NamedPipeClientStream(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h1!);

            Volatile.Write(ref throwOnNextClockCall, true);
            await LengthPrefixedFrameCodec.WriteFrameAsync(
                c1,
                new SensorPipeRequest(SensorProtocolConstants.ProtocolMajor, SensorProtocolConstants.ProtocolMinor, "req-fault", SensorPipeOperation.GetDiagnostics),
                SensorProtocolJsonContext.Default.SensorPipeRequest,
                CancellationToken.None);
            SensorPipeResponse? r1 = await LengthPrefixedFrameCodec.ReadFrameAsync(
                c1,
                SensorProtocolJsonContext.Default.SensorPipeResponse,
                CancellationToken.None);

            Assert.NotNull(r1);
            Assert.False(r1!.Ok);
            Assert.Equal("INTERNAL_SERVER_ERROR", r1.ErrorCode);
        }

        // Session 2: accept loop MUST still be alive and respond cleanly!
        {
            (SafePipeHandle? h2, int err2) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
            Assert.Equal(Win32PipeInterop.ErrorSuccess, err2);
            using var c2 = new NamedPipeClientStream(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h2!);

            await LengthPrefixedFrameCodec.WriteFrameAsync(
                c2,
                new SensorPipeRequest(SensorProtocolConstants.ProtocolMajor, SensorProtocolConstants.ProtocolMinor, "req-ok", SensorPipeOperation.GetDiagnostics),
                SensorProtocolJsonContext.Default.SensorPipeRequest,
                CancellationToken.None);
            SensorPipeResponse? r2 = await LengthPrefixedFrameCodec.ReadFrameAsync(
                c2,
                SensorProtocolJsonContext.Default.SensorPipeResponse,
                CancellationToken.None);

            Assert.NotNull(r2);
            Assert.True(r2!.Ok);
        }

        Assert.True(server.UnhandledSessionErrors >= 1);
    }

    [Fact]
    public void WaitForServiceState_ReturnsFalseOnTimeoutWithObservedState_AndTrueWhenReached()
    {
        long fakeClock = 0;
        bool timedOut = WindowsScmServiceAdapter.WaitForServiceState(
            () => (true, 2u), // StartPending forever
            desiredState: Win32InstallerInterop.ServiceRunning,
            timeoutMs: 300,
            out uint observedTimeout,
            clockMs: () => fakeClock,
            sleep: ms => fakeClock += ms);

        Assert.False(timedOut);
        Assert.Equal(2u, observedTimeout);
        Assert.Equal("StartPending", WindowsScmServiceAdapter.FormatServiceState(observedTimeout));

        fakeClock = 0;
        int polls = 0;
        bool reached = WindowsScmServiceAdapter.WaitForServiceState(
            () =>
            {
                polls++;
                return (true, polls >= 2 ? Win32InstallerInterop.ServiceRunning : 2u);
            },
            desiredState: Win32InstallerInterop.ServiceRunning,
            timeoutMs: 500,
            out uint observedOk,
            clockMs: () => fakeClock,
            sleep: ms => fakeClock += ms);

        Assert.True(reached);
        Assert.Equal(Win32InstallerInterop.ServiceRunning, observedOk);
        Assert.Equal("Running", WindowsScmServiceAdapter.FormatServiceState(observedOk));
    }

    [Fact]
    public void Installer_StopTimeout_DoesNotInvokeSecondStop_AndPreservesPreviousRelease()
    {
        string root = Path.Combine(Path.GetTempPath(), $"neoncat-stop-timeout-{Guid.NewGuid():N}");
        try
        {
            string src1 = CreatePayloadDir(root, "src1", "v1-payload");
            string src2 = CreatePayloadDir(root, "src2", "v2-payload");
            using var ecdsa = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
            byte[] pubSpki = ecdsa.ExportSubjectPublicKeyInfo();

            string installRoot = Path.Combine(root, "install");
            var innerAdapter = new FileBackedServiceAdapter(Path.Combine(installRoot, "state", "service-config.json"));
            var faultAdapter = new FaultInjectingServiceAdapter(innerAdapter);
            var uninstallStore = new FileBackedUninstallRegistryStore(Path.Combine(installRoot, "state", "add-remove-programs.json"));
            var mgr = new InstallTransactionManager(installRoot, faultAdapter, uninstallStore, pinnedPublicKeySpki: pubSpki);

            SignedManifestEnvelope env1 = BuildSignedEnvelope(ecdsa, src1, "1.0.0", 1);
            InstallExecutionResult r1 = mgr.ExecuteSignedInstall(src1, env1, svc => mgr.VerifyLiveServiceHealth(svc));
            Assert.True(r1.Succeeded);

            // Arm stop timeout for upgrade v2 -> must NOT call StopService a second time!
            faultAdapter.ThrowOnStop = true;
            faultAdapter.StopCallCount = 0;
            SignedManifestEnvelope env2 = BuildSignedEnvelope(ecdsa, src2, "1.1.0", 2);
            InstallExecutionResult r2 = mgr.ExecuteSignedInstall(src2, env2, svc => mgr.VerifyLiveServiceHealth(svc));

            Assert.False(r2.Succeeded);
            Assert.Equal("SERVICE_STOP_TIMEOUT", r2.ErrorCode);
            Assert.Equal(1, faultAdapter.StopCallCount);
            CurrentReleaseRecord? current = mgr.ReadCurrentRelease();
            Assert.NotNull(current);
            Assert.Equal("1.0.0", current!.Version);
            Assert.True(Directory.Exists(current.VersionDirectory));
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void Installer_SameVersionControlledRollback_UsesDistinctSuffixedDirectory_AndStalePidRejected()
    {
        string root = Path.Combine(Path.GetTempPath(), $"neoncat-samever-{Guid.NewGuid():N}");
        try
        {
            string src1 = CreatePayloadDir(root, "src1", "v1-payload");
            using var ecdsa = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
            byte[] pubSpki = ecdsa.ExportSubjectPublicKeyInfo();

            string installRoot = Path.Combine(root, "install");
            var innerAdapter = new FileBackedServiceAdapter(Path.Combine(installRoot, "state", "service-config.json"));
            var faultAdapter = new FaultInjectingServiceAdapter(innerAdapter);
            var uninstallStore = new FileBackedUninstallRegistryStore(Path.Combine(installRoot, "state", "add-remove-programs.json"));
            var mgr = new InstallTransactionManager(installRoot, faultAdapter, uninstallStore, pinnedPublicKeySpki: pubSpki);

            SignedManifestEnvelope env1 = BuildSignedEnvelope(ecdsa, src1, "1.0.0", 1, allowRollback: true);
            InstallExecutionResult r1 = mgr.ExecuteSignedInstall(src1, env1, svc => mgr.VerifyLiveServiceHealth(svc));
            Assert.True(r1.Succeeded);
            string v1Dir = mgr.ReadCurrentRelease()!.VersionDirectory;

            // Simulate stale old process PID remaining unchanged after switch -> must reject & rollback safely
            LiveServiceStatus before = innerAdapter.QueryLiveServiceStatus(ScmServiceRegistrationHelper.DefaultServiceName);
            faultAdapter.ForceStalePid = before.ProcessId;

            InstallExecutionResult r2 = mgr.ExecuteSignedInstall(src1, env1, svc => mgr.VerifyLiveServiceHealth(svc), isControlledRollback: true);
            Assert.False(r2.Succeeded);
            Assert.True(r2.RolledBack);
            Assert.NotEqual(v1Dir, r2.TransactionRecord!.TargetVersionDirectory);
            Assert.True(Directory.Exists(v1Dir));
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
        }
    }

    private static string CreatePayloadDir(string root, string name, string content)
    {
        string dir = Path.Combine(root, name);
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "NeonCat.SensorHost.exe"), content);
        return dir;
    }

    private static SignedManifestEnvelope BuildSignedEnvelope(
        System.Security.Cryptography.ECDsa key,
        string sourceDir,
        string version,
        long monotonic,
        bool allowRollback = false)
    {
        byte[] fileBytes = File.ReadAllBytes(Path.Combine(sourceDir, "NeonCat.SensorHost.exe"));
        string sha = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(fileBytes));
        var manifest = new DeploymentManifest(
            SchemaVersion: 1,
            PackageId: "NeonCat.SensorHost",
            Version: version,
            MonotonicVersion: monotonic,
            RollbackPolicy: new RollbackPolicy(allowRollback, 1),
            Files: [new ManifestFileEntry("NeonCat.SensorHost.exe", fileBytes.Length, sha)],
            SignedAtUtc: DateTimeOffset.UtcNow.ToString("O"));
        return SignedManifestCrypto.SignManifest(manifest, key, "test-key");
    }

    private sealed class FaultInjectingServiceAdapter(IServiceControllerAdapter inner) : IServiceControllerAdapter
    {
        public bool ThrowOnStop { get; set; }
        public int StopCallCount { get; set; }
        public uint? ForceStalePid { get; set; }

        public ServiceRegistrationRecord? ReadRegistration() => inner.ReadRegistration();

        public LiveServiceStatus QueryLiveServiceStatus(string serviceName)
        {
            LiveServiceStatus s = inner.QueryLiveServiceStatus(serviceName);
            return ForceStalePid.HasValue ? s with { ProcessId = ForceStalePid.Value } : s;
        }

        public void StopService(string serviceName)
        {
            StopCallCount++;
            if (ThrowOnStop)
            {
                throw new ServiceStopTimeoutException(serviceName, "StopPending", 15_000);
            }
            inner.StopService(serviceName);
        }

        public ServiceRegistrationRecord RegisterOrSwitchService(string serviceName, string displayName, string version, long monotonicVersion, string versionDirectory, ServiceAccountMode accountMode) =>
            inner.RegisterOrSwitchService(serviceName, displayName, version, monotonicVersion, versionDirectory, accountMode);

        public ServiceRegistrationRecord RegisterOrSwitchService(string serviceName, string displayName, string version, long monotonicVersion, string versionDirectory, ServiceAccountMode accountMode, bool enableEtwFps) =>
            inner.RegisterOrSwitchService(serviceName, displayName, version, monotonicVersion, versionDirectory, accountMode, enableEtwFps);

        public ServiceRegistrationRecord DisableService(string serviceName) => inner.DisableService(serviceName);
        public void DeleteService(string serviceName) => inner.DeleteService(serviceName);
    }
}
