using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using NeonCat.SensorHost.Installer.Security;
using NeonCat.SensorHost.Installer.Transactions;
using Xunit;
using InstallerProgram = NeonCat.SensorHost.Installer.Program;

namespace NeonCat.SensorHost.Tests;

public sealed class InstallerTransactionTests
{
    [Fact]
    public void InstallerSelfTestSuite_PassesAll9ChecksInIsolatedNonElevatedTempDir()
    {
        int exitCode = InstallerSelfTestRunner.RunAll();
        Assert.Equal(0, exitCode);
    }

    [Fact]
    public void ScmRegistrationHelper_EnforcesQuotedCommandLine_AndProtectedNonAdminDacl()
    {
        string cmd = ScmServiceRegistrationHelper.FormatQuotedServiceCommandLine(@"C:\Program Files\NeonCat.SensorHost\versions\1.0.0-m100");
        Assert.Equal("\"C:\\Program Files\\NeonCat.SensorHost\\versions\\1.0.0-m100\\NeonCat.SensorHost.exe\" --service", cmd);

        string cmdWithEtw = ScmServiceRegistrationHelper.FormatQuotedServiceCommandLine(
            @"C:\Program Files\NeonCat.SensorHost\versions\1.0.0-m100",
            enableEtwFps: true);
        Assert.Equal("\"C:\\Program Files\\NeonCat.SensorHost\\versions\\1.0.0-m100\\NeonCat.SensorHost.exe\" --service --enable-etw-fps", cmdWithEtw);

        Assert.Throws<SecurityRejectionException>(() =>
            ScmServiceRegistrationHelper.FormatQuotedServiceCommandLine("C:\\Bad\"Path\\1.0.0"));
        Assert.Throws<SecurityRejectionException>(() =>
            ScmServiceRegistrationHelper.FormatQuotedServiceCommandLine("C:\\Bad\"Path\\1.0.0", enableEtwFps: true));

        using NativeSecurityDescriptorBox sd = ScmServiceRegistrationHelper.BuildHardenedServiceSecurityDescriptor();
        ServiceDaclAuditReport audit = ScmServiceRegistrationHelper.AuditServiceSecurityDescriptor(sd);
        Assert.True(audit.DaclProtected);
        Assert.Equal(3, audit.Aces.Count);

        string authUsersSid = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null).Value;
        ServiceDaclAceAudit nonAdmin = audit.Aces.Single(a => a.SidString == authUsersSid);
        Assert.Equal(Win32InstallerInterop.ServiceReadOnlyAuditMask, nonAdmin.AccessMask);
        Assert.Equal(0u, nonAdmin.AccessMask & Win32InstallerInterop.ServiceChangeConfig);
        Assert.Equal(0u, nonAdmin.AccessMask & Win32InstallerInterop.WriteDac);
        Assert.Equal(0u, nonAdmin.AccessMask & Win32InstallerInterop.WriteOwner);
        Assert.Equal(0u, nonAdmin.AccessMask & Win32InstallerInterop.Delete);
    }

    [Fact]
    public void SignedInstallTransaction_RejectsUntrustedKey_TamperedPayload_AndRollsBackOnHealthCheckFailure()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"NeonCat.Tests.Installer.{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);

        try
        {
            using ECDsa trusted = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using ECDsa rogue = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string installRoot = Path.Combine(workspace, "root");
            InstallTransactionManager mgr = new(
                installRoot,
                new FileBackedServiceAdapter(Path.Combine(installRoot, "state", "service-config.json")),
                new FileBackedUninstallRegistryStore(Path.Combine(installRoot, "state", "add-remove-programs.json")),
                trusted.ExportSubjectPublicKeyInfo());

            // 1. Untrusted key rejected
            string srcRogue = Path.Combine(workspace, "src-rogue");
            SignedManifestEnvelope rogueEnv = InstallerSelfTestRunner.CreateSignedReleasePayload(srcRogue, "1.0.0", 100, rogue, "rogue");
            InstallExecutionResult rogueRes = mgr.ExecuteSignedInstall(srcRogue, rogueEnv, _ => new HealthCheckOutcome(true, "ok"));
            Assert.False(rogueRes.Succeeded);
            Assert.Equal("UNTRUSTED_OR_INVALID_SIGNATURE", rogueRes.ErrorCode);

            // 2. Valid v1.0.0 install
            string srcV1 = Path.Combine(workspace, "src-v1");
            SignedManifestEnvelope envV1 = InstallerSelfTestRunner.CreateSignedReleasePayload(srcV1, "1.0.0", 100, trusted, "trusted");
            InstallExecutionResult resV1 = mgr.ExecuteSignedInstall(srcV1, envV1, _ => new HealthCheckOutcome(true, "ok"));
            Assert.True(resV1.Succeeded);
            Assert.Equal("1.0.0", mgr.ReadCurrentRelease()!.Version);

            // 3. v2.0.0 fails HealthCheck -> automatic rollback to v1.0.0
            string srcV2 = Path.Combine(workspace, "src-v2");
            SignedManifestEnvelope envV2 = InstallerSelfTestRunner.CreateSignedReleasePayload(srcV2, "2.0.0", 200, trusted, "trusted");
            InstallExecutionResult resV2 = mgr.ExecuteSignedInstall(srcV2, envV2, _ => new HealthCheckOutcome(false, "pipe probe timeout"));
            Assert.False(resV2.Succeeded);
            Assert.True(resV2.RolledBack);
            Assert.Equal("HEALTH_CHECK_FAILED_ROLLED_BACK", resV2.ErrorCode);
            Assert.Equal("1.0.0", mgr.ReadCurrentRelease()!.Version);
            Assert.Equal("1.0.0", mgr.ReadServiceRegistration()!.ActiveVersion);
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
    public void InstallerCli_ParsesTriStateEtwFpsFlags()
    {
        Assert.True(InstallerProgram.TryParseCliArguments(["--enable"], out InstallerProgram.ParsedCliOptions? bareEnable, out string? err1));
        Assert.Null(err1);
        Assert.True(bareEnable!.DoEnable);
        Assert.Null(bareEnable.EnableEtwFps);

        Assert.True(InstallerProgram.TryParseCliArguments(["--enable", "--enable-etw-fps"], out InstallerProgram.ParsedCliOptions? enableOn, out string? err2));
        Assert.Null(err2);
        Assert.True(enableOn!.DoEnable);
        Assert.Equal(true, enableOn.EnableEtwFps);

        Assert.True(InstallerProgram.TryParseCliArguments(["--enable", "--disable-etw-fps"], out InstallerProgram.ParsedCliOptions? enableOff, out string? err3));
        Assert.Null(err3);
        Assert.True(enableOff!.DoEnable);
        Assert.Equal(false, enableOff.EnableEtwFps);

        Assert.True(InstallerProgram.TryParseCliArguments(["--install", "--source", "s", "--manifest", "m", "--enable-etw-fps"], out InstallerProgram.ParsedCliOptions? installOn, out string? err4));
        Assert.Null(err4);
        Assert.True(installOn!.DoInstall);
        Assert.Equal(true, installOn.EnableEtwFps);

        Assert.True(InstallerProgram.TryParseCliArguments(["--install", "--source", "s", "--manifest", "m"], out InstallerProgram.ParsedCliOptions? installDefault, out string? err5));
        Assert.Null(err5);
        Assert.True(installDefault!.DoInstall);
        Assert.Null(installDefault.EnableEtwFps);
    }

    [Fact]
    public void CurrentReleaseRecord_DeserializesLegacyJsonWithoutEnableEtwFpsAsFalse()
    {
        const string legacyJson = """
            {
              "packageId": "NeonCat.SensorHost",
              "version": "1.0.0",
              "monotonicVersion": 100,
              "versionDirectory": "C:\\Program Files\\NeonCat.SensorHost\\versions\\1.0.0-m100",
              "committedAtUtc": "2026-01-01T00:00:00.0000000+00:00",
              "files": []
            }
            """;

        CurrentReleaseRecord? record = JsonSerializer.Deserialize(legacyJson, InstallJsonContext.Default.CurrentReleaseRecord);
        Assert.NotNull(record);
        Assert.Equal("1.0.0", record!.Version);
        Assert.False(record.EnableEtwFps);
        Assert.Equal(ServiceAccountMode.RestrictedLocalService, record.AccountMode);
    }

    [Fact]
    public void ScmRegistrationHelper_UsesAutoStartDelayed_AndExplicitNonNullLocalSystemParameters()
    {
        Assert.Equal(Win32InstallerInterop.ServiceAutoStart, ScmServiceRegistrationHelper.DefaultServiceStartType);
        Assert.True(ScmServiceRegistrationHelper.DefaultDelayedAutoStart);

        (string sysAccount, string sysPassword, uint sysSidType) =
            ScmServiceRegistrationHelper.ResolveScmAccountParameters(ServiceAccountMode.LocalSystemWithServiceSid);
        Assert.Equal("LocalSystem", sysAccount);
        Assert.Equal(string.Empty, sysPassword);
        Assert.Equal(Win32InstallerInterop.ServiceSidTypeUnrestricted, sysSidType);

        (string localSvcAccount, string localSvcPassword, uint localSvcSidType) =
            ScmServiceRegistrationHelper.ResolveScmAccountParameters(ServiceAccountMode.RestrictedLocalService);
        Assert.Equal(@"NT AUTHORITY\LocalService", localSvcAccount);
        Assert.Equal(string.Empty, localSvcPassword);
        Assert.Equal(Win32InstallerInterop.ServiceSidTypeRestricted, localSvcSidType);
    }

    [Fact]
    public void LocalSystemAccountMode_PersistsAcrossBareEnable_AndRestoresOnRollback()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"NeonCat.Tests.AccountPersist.{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);

        try
        {
            using ECDsa trusted = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            byte[] spki = trusted.ExportSubjectPublicKeyInfo();
            string installRoot = Path.Combine(workspace, "root");
            string serviceConfigPath = Path.Combine(installRoot, "state", "service-config.json");
            FileBackedServiceAdapter adapter = new(serviceConfigPath);
            FileBackedUninstallRegistryStore arpStore = new(Path.Combine(installRoot, "state", "add-remove-programs.json"));

            // Verify CLI --enable parses AccountMode as null (never downgrading persisted LocalSystem)
            Assert.True(InstallerProgram.TryParseCliArguments(["--enable"], out InstallerProgram.ParsedCliOptions? bareEnable, out string? parseErr));
            Assert.Null(parseErr);
            Assert.Null(bareEnable!.AccountMode);

            // 1. Install with LocalSystem
            string srcV1 = Path.Combine(workspace, "src-v1");
            SignedManifestEnvelope envV1 = InstallerSelfTestRunner.CreateSignedReleasePayload(srcV1, "1.0.0", 100, trusted, "trusted");
            InstallTransactionManager installMgr = new(
                installRoot: installRoot,
                serviceAdapter: adapter,
                uninstallStore: arpStore,
                pinnedPublicKeySpki: spki,
                serviceAccountMode: ServiceAccountMode.LocalSystemWithServiceSid);

            InstallExecutionResult resV1 = installMgr.ExecuteSignedInstall(srcV1, envV1, _ => new HealthCheckOutcome(true, "ok"));
            Assert.True(resV1.Succeeded);
            Assert.Equal(ServiceAccountMode.LocalSystemWithServiceSid, installMgr.ReadCurrentRelease()!.AccountMode);
            Assert.Equal("LocalSystem", installMgr.ReadServiceRegistration()!.ServiceAccount);

            // 2. Bare --enable (serviceAccountMode == null) preserves LocalSystem
            InstallTransactionManager bareEnableMgr = new(
                installRoot: installRoot,
                serviceAdapter: adapter,
                uninstallStore: arpStore,
                pinnedPublicKeySpki: spki,
                serviceAccountMode: null);
            LifecycleActionResult reenableRes = bareEnableMgr.ReenableSensorHost();
            Assert.True(reenableRes.Succeeded);
            Assert.Equal(ServiceAccountMode.LocalSystemWithServiceSid, bareEnableMgr.ReadCurrentRelease()!.AccountMode);
            Assert.Equal("LocalSystem", bareEnableMgr.ReadServiceRegistration()!.ServiceAccount);

            // 3. Failing upgrade with RestrictedLocalService rolls back and restores LocalSystem
            string srcV2 = Path.Combine(workspace, "src-v2");
            SignedManifestEnvelope envV2 = InstallerSelfTestRunner.CreateSignedReleasePayload(srcV2, "2.0.0", 200, trusted, "trusted");
            InstallTransactionManager failingUpgrade = new(
                installRoot: installRoot,
                serviceAdapter: adapter,
                uninstallStore: arpStore,
                pinnedPublicKeySpki: spki,
                serviceAccountMode: ServiceAccountMode.RestrictedLocalService);
            InstallExecutionResult rbRes = failingUpgrade.ExecuteSignedInstall(srcV2, envV2, _ => new HealthCheckOutcome(false, "failed"));
            Assert.False(rbRes.Succeeded);
            Assert.True(rbRes.RolledBack);
            Assert.Equal("LocalSystem", failingUpgrade.ReadServiceRegistration()!.ServiceAccount);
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
    public void InstallerCli_SignAndVerifyManifest_RoundTrips_AndRejectsTamperedPayload()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"NeonCat.Tests.SignVerify.{Guid.NewGuid():N}");
        string sourceDir = Path.Combine(workspace, "SensorHost");
        Directory.CreateDirectory(sourceDir);

        try
        {
            File.WriteAllText(Path.Combine(sourceDir, "NeonCat.SensorHost.exe"), "payload-exe");
            Directory.CreateDirectory(Path.Combine(sourceDir, "sub"));
            File.WriteAllText(Path.Combine(sourceDir, "sub", "data.bin"), "payload-sub");

            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string keyPemPath = Path.Combine(workspace, "test-key.pem");
            File.WriteAllText(keyPemPath, key.ExportPkcs8PrivateKeyPem());
            byte[] spki = key.ExportSubjectPublicKeyInfo();

            string outManifest = Path.Combine(workspace, "manifest.signed.json");

            Assert.True(InstallerProgram.TryParseCliArguments(
                ["--sign-manifest", "--source", sourceDir, "--key", keyPemPath, "--out", outManifest, "--version", "0.1.0", "--monotonic", "2026121905"],
                out InstallerProgram.ParsedCliOptions? signOpts,
                out string? signErr));
            Assert.Null(signErr);
            Assert.True(signOpts!.DoSignManifest);
            Assert.Equal(2026121905L, signOpts.MonotonicVersion);
            Assert.Equal(0, InstallerProgram.ExecuteSignManifest(signOpts));
            Assert.True(File.Exists(outManifest));

            Assert.True(InstallerProgram.TryParseCliArguments(
                ["--verify-manifest", "--manifest", outManifest, "--source", sourceDir],
                out InstallerProgram.ParsedCliOptions? verifyOpts,
                out string? verifyErr));
            Assert.Null(verifyErr);
            Assert.Equal(0, InstallerProgram.ExecuteVerifyManifest(verifyOpts!, spki));

            // Signature-only verification without --source also succeeds
            Assert.True(InstallerProgram.TryParseCliArguments(
                ["--verify-manifest", "--manifest", outManifest],
                out InstallerProgram.ParsedCliOptions? verifySigOnly,
                out string? sigOnlyErr));
            Assert.Null(sigOnlyErr);
            Assert.Equal(0, InstallerProgram.ExecuteVerifyManifest(verifySigOnly!, spki));

            // Wrong trust anchor rejects signature
            using ECDsa wrongKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            Assert.NotEqual(0, InstallerProgram.ExecuteVerifyManifest(verifyOpts!, wrongKey.ExportSubjectPublicKeyInfo()));

            // Tampering any payload file causes --verify-manifest --source to fail
            File.WriteAllText(Path.Combine(sourceDir, "sub", "data.bin"), "tampered-sub");
            Assert.NotEqual(0, InstallerProgram.ExecuteVerifyManifest(verifyOpts!, spki));

            // If local machine release key exists, confirm it matches EmbeddedReleaseTrustAnchor
            string localReleaseKey = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "NeonCat", "ReleaseKeys", "sensorhost-p256.pem");
            if (File.Exists(localReleaseKey))
            {
                using ECDsa releaseKey = SignedManifestCrypto.LoadSigningKeyFromPemFile(localReleaseKey);
                Assert.Equal(
                    EmbeddedReleaseTrustAnchor.DefaultPublicKeySpkiBase64,
                    Convert.ToBase64String(releaseKey.ExportSubjectPublicKeyInfo()));
            }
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
    public void EtwFpsTriState_PersistsAcrossBareEnable_StopsRunningServiceOnToggle_AndRestoresOnRollback()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"NeonCat.Tests.EtwTriState.{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);

        try
        {
            using ECDsa trusted = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            byte[] spki = trusted.ExportSubjectPublicKeyInfo();
            string installRoot = Path.Combine(workspace, "root");
            string serviceConfigPath = Path.Combine(installRoot, "state", "service-config.json");
            RecordingServiceAdapter spyAdapter = new(new FileBackedServiceAdapter(serviceConfigPath));
            FileBackedUninstallRegistryStore arpStore = new(Path.Combine(installRoot, "state", "add-remove-programs.json"));

            // 1. --install --enable-etw-fps persists EnableEtwFps = true
            string srcV1 = Path.Combine(workspace, "src-v1");
            SignedManifestEnvelope envV1 = InstallerSelfTestRunner.CreateSignedReleasePayload(srcV1, "1.0.0", 100, trusted, "trusted");
            InstallTransactionManager installWithEtw = new(
                installRoot: installRoot,
                serviceAdapter: spyAdapter,
                uninstallStore: arpStore,
                pinnedPublicKeySpki: spki,
                enableEtwFps: true);

            InstallExecutionResult resV1 = installWithEtw.ExecuteSignedInstall(srcV1, envV1, _ => new HealthCheckOutcome(true, "ok"));
            Assert.True(resV1.Succeeded);
            Assert.True(installWithEtw.ReadCurrentRelease()!.EnableEtwFps);
            Assert.Contains("--enable-etw-fps", installWithEtw.ReadServiceRegistration()!.QuotedBinaryCommandLine, StringComparison.Ordinal);

            // 2. Bare --enable (enableEtwFps == null) preserves EnableEtwFps = true and stops before re-registering
            spyAdapter.RecordedCalls.Clear();
            InstallTransactionManager bareEnableMgr = new(
                installRoot: installRoot,
                serviceAdapter: spyAdapter,
                uninstallStore: arpStore,
                pinnedPublicKeySpki: spki,
                enableEtwFps: null);

            LifecycleActionResult bareEnableRes = bareEnableMgr.ReenableSensorHost();
            Assert.True(bareEnableRes.Succeeded);
            Assert.Equal(SensorHostInstallLifecycleState.Active, bareEnableRes.ResultingState);
            Assert.True(bareEnableMgr.ReadCurrentRelease()!.EnableEtwFps);
            Assert.Contains("--enable-etw-fps", bareEnableMgr.ReadServiceRegistration()!.QuotedBinaryCommandLine, StringComparison.Ordinal);
            Assert.Equal(["StopService", "RegisterOrSwitchService(etw=True)"], spyAdapter.RecordedCalls);

            // 3. --enable --disable-etw-fps (enableEtwFps == false) stops running service, switches to false, persists false
            spyAdapter.RecordedCalls.Clear();
            InstallTransactionManager disableEtwMgr = new(
                installRoot: installRoot,
                serviceAdapter: spyAdapter,
                uninstallStore: arpStore,
                pinnedPublicKeySpki: spki,
                enableEtwFps: false);

            LifecycleActionResult disableEtwRes = disableEtwMgr.ReenableSensorHost();
            Assert.True(disableEtwRes.Succeeded);
            Assert.False(disableEtwMgr.ReadCurrentRelease()!.EnableEtwFps);
            Assert.DoesNotContain("--enable-etw-fps", disableEtwMgr.ReadServiceRegistration()!.QuotedBinaryCommandLine, StringComparison.Ordinal);
            Assert.Equal("Running", disableEtwMgr.ReadServiceRegistration()!.RuntimeState);
            Assert.Equal(["StopService", "RegisterOrSwitchService(etw=False)"], spyAdapter.RecordedCalls);

            // 4. --enable --enable-etw-fps switches back to true and persists true, then a failing v2.0.0 upgrade rolls back and restores previousRelease.EnableEtwFps = true
            spyAdapter.RecordedCalls.Clear();
            InstallTransactionManager enableEtwMgr = new(
                installRoot: installRoot,
                serviceAdapter: spyAdapter,
                uninstallStore: arpStore,
                pinnedPublicKeySpki: spki,
                enableEtwFps: true);
            Assert.True(enableEtwMgr.ReenableSensorHost().Succeeded);
            Assert.True(enableEtwMgr.ReadCurrentRelease()!.EnableEtwFps);
            Assert.Equal(["StopService", "RegisterOrSwitchService(etw=True)"], spyAdapter.RecordedCalls);

            spyAdapter.RecordedCalls.Clear();
            string srcV2 = Path.Combine(workspace, "src-v2");
            SignedManifestEnvelope envV2 = InstallerSelfTestRunner.CreateSignedReleasePayload(srcV2, "2.0.0", 200, trusted, "trusted");
            InstallTransactionManager failingUpgradeMgr = new(
                installRoot: installRoot,
                serviceAdapter: spyAdapter,
                uninstallStore: arpStore,
                pinnedPublicKeySpki: spki,
                enableEtwFps: false);

            InstallExecutionResult rbRes = failingUpgradeMgr.ExecuteSignedInstall(
                srcV2,
                envV2,
                _ => new HealthCheckOutcome(false, "simulated probe failure"));

            Assert.False(rbRes.Succeeded);
            Assert.True(rbRes.RolledBack);
            Assert.Equal("1.0.0", failingUpgradeMgr.ReadCurrentRelease()!.Version);
            Assert.True(failingUpgradeMgr.ReadCurrentRelease()!.EnableEtwFps);
            Assert.Equal("1.0.0", failingUpgradeMgr.ReadServiceRegistration()!.ActiveVersion);
            Assert.Contains("--enable-etw-fps", failingUpgradeMgr.ReadServiceRegistration()!.QuotedBinaryCommandLine, StringComparison.Ordinal);
            Assert.Equal(
                [
                    "StopService",
                    "RegisterOrSwitchService(etw=False)",
                    "StopService",
                    "RegisterOrSwitchService(etw=True)"
                ],
                spyAdapter.RecordedCalls);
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
    public void FreshInstall_DefaultsToLocalSystem_PersistsInstallerBinaryAtomically_AndSchedulesSelfDeleteOnReboot()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"NeonCat.Tests.PersistInstaller.{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);

        try
        {
            // CLI --install without --account keeps ParsedCliOptions.AccountMode == null so upgrades preserve existing mode,
            // while fresh installs default to LocalSystemWithServiceSid inside InstallTransactionManager.
            Assert.True(InstallerProgram.TryParseCliArguments(
                ["--install", "--source", "s", "--manifest", "m"],
                out InstallerProgram.ParsedCliOptions? bareInstallOpts,
                out string? cliErr));
            Assert.Null(cliErr);
            Assert.Null(bareInstallOpts!.AccountMode);

            using ECDsa trusted = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            byte[] spki = trusted.ExportSubjectPublicKeyInfo();

            // 1. Source binary NOT named NeonCat.SensorHost.Installer.exe (e.g. testhost.exe) is NEVER copied into InstallRoot,
            //    and fresh install with serviceAccountMode: null defaults to LocalSystemWithServiceSid.
            string installRootNonInstaller = Path.Combine(workspace, "root-testhost");
            string fakeTestHostExe = Path.Combine(workspace, "testhost.exe");
            File.WriteAllText(fakeTestHostExe, "FAKE-TESTHOST");

            string srcV1 = Path.Combine(workspace, "src-v1");
            SignedManifestEnvelope envV1 = InstallerSelfTestRunner.CreateSignedReleasePayload(srcV1, "1.0.0", 100, trusted, "trusted");

            InstallTransactionManager nonInstallerMgr = new(
                installRoot: installRootNonInstaller,
                serviceAdapter: new FileBackedServiceAdapter(Path.Combine(installRootNonInstaller, "state", "service-config.json")),
                uninstallStore: new FileBackedUninstallRegistryStore(Path.Combine(installRootNonInstaller, "state", "add-remove-programs.json")),
                pinnedPublicKeySpki: spki,
                serviceAccountMode: null,
                installerExecutablePath: fakeTestHostExe,
                currentProcessPath: fakeTestHostExe);

            InstallExecutionResult nonInstallerRes = nonInstallerMgr.ExecuteSignedInstall(
                srcV1, envV1, _ => new HealthCheckOutcome(true, "ok"));
            Assert.True(nonInstallerRes.Succeeded);
            Assert.Equal(ServiceAccountMode.LocalSystemWithServiceSid, nonInstallerMgr.ReadCurrentRelease()!.AccountMode);
            Assert.Equal("LocalSystem", nonInstallerMgr.ReadServiceRegistration()!.ServiceAccount);
            Assert.Equal(Win32InstallerInterop.ServiceSidTypeUnrestricted, nonInstallerMgr.ReadServiceRegistration()!.ServiceSidType);
            Assert.False(File.Exists(nonInstallerMgr.PersistedInstallerPath));

            // 2. Source binary named NeonCat.SensorHost.Installer.exe outside InstallRoot is atomically copied into InstallRoot
            //    and bound to Add/Remove Programs UninstallString.
            string externalBinDir = Path.Combine(workspace, "external-installer");
            Directory.CreateDirectory(externalBinDir);
            string externalInstallerExe = Path.Combine(externalBinDir, InstallTransactionManager.PersistedInstallerFileName);
            string installerPayload = "MZ-SIGNED-INSTALLER-PAYLOAD-" + new string('I', 2048);
            File.WriteAllText(externalInstallerExe, installerPayload);
            string expectedSha = SignedManifestCrypto.ComputeFileSha256Hex(externalInstallerExe);

            string installRoot = Path.Combine(workspace, "Program Files", "NeonCat.SensorHost");
            InstallTransactionManager installMgr = new(
                installRoot: installRoot,
                serviceAdapter: new FileBackedServiceAdapter(Path.Combine(installRoot, "state", "service-config.json")),
                uninstallStore: new FileBackedUninstallRegistryStore(Path.Combine(installRoot, "state", "add-remove-programs.json")),
                pinnedPublicKeySpki: spki,
                serviceAccountMode: null,
                installerExecutablePath: externalInstallerExe,
                currentProcessPath: externalInstallerExe);

            InstallExecutionResult installRes = installMgr.ExecuteSignedInstall(
                srcV1, envV1, _ => new HealthCheckOutcome(true, "ok"));
            Assert.True(installRes.Succeeded);
            Assert.Equal("LocalSystem", installMgr.ReadServiceRegistration()!.ServiceAccount);

            string persistedPath = Path.Combine(installRoot, InstallTransactionManager.PersistedInstallerFileName);
            Assert.True(File.Exists(persistedPath));
            Assert.Equal(expectedSha, SignedManifestCrypto.ComputeFileSha256Hex(persistedPath));
            Assert.Empty(Directory.GetFiles(installRoot, "*.tmp.*"));

            AddRemoveProgramsEntry? arp = installMgr.ReadAddRemoveProgramsEntry();
            Assert.NotNull(arp);
            Assert.StartsWith($"\"{persistedPath}\" --uninstall", arp!.QuotedUninstallCommand, StringComparison.OrdinalIgnoreCase);

            // 3. Uninstall invoked when current process IS running inside InstallRoot cleans subdirectories and registers
            //    MoveFileExW(..., MOVEFILE_DELAY_UNTIL_REBOOT) on self + InstallRoot without spawning cmd.exe.
            List<string> delayedDeletePaths = [];
            InstallTransactionManager selfUninstallMgr = new(
                installRoot: installRoot,
                serviceAdapter: new FileBackedServiceAdapter(Path.Combine(installRoot, "state", "service-config.json")),
                uninstallStore: new FileBackedUninstallRegistryStore(Path.Combine(installRoot, "state", "add-remove-programs.json")),
                pinnedPublicKeySpki: spki,
                installerExecutablePath: persistedPath,
                currentProcessPath: persistedPath,
                scheduleDeleteOnReboot: path =>
                {
                    delayedDeletePaths.Add(path);
                    return true;
                });

            LifecycleActionResult selfUninstallRes = selfUninstallMgr.UninstallSensorHost();
            Assert.True(selfUninstallRes.Succeeded);
            Assert.Equal(SensorHostInstallLifecycleState.Uninstalled, selfUninstallRes.ResultingState);
            Assert.False(Directory.Exists(selfUninstallMgr.VersionsRoot));
            Assert.False(Directory.Exists(selfUninstallMgr.StagingRoot));
            Assert.False(Directory.Exists(selfUninstallMgr.StateRoot));
            Assert.True(File.Exists(persistedPath)); // Still running in-place until reboot
            Assert.Contains(delayedDeletePaths, p => string.Equals(Path.GetFullPath(p), Path.GetFullPath(persistedPath), StringComparison.OrdinalIgnoreCase));
            Assert.Contains(delayedDeletePaths, p => string.Equals(Path.GetFullPath(p), Path.GetFullPath(installRoot), StringComparison.OrdinalIgnoreCase));

            // 4. Uninstall invoked from outside InstallRoot deletes the persisted installer file immediately without reboot delay.
            string installRootExternalUninstall = Path.Combine(workspace, "root-external-uninstall");
            InstallTransactionManager extMgr = new(
                installRoot: installRootExternalUninstall,
                serviceAdapter: new FileBackedServiceAdapter(Path.Combine(installRootExternalUninstall, "state", "service-config.json")),
                uninstallStore: new FileBackedUninstallRegistryStore(Path.Combine(installRootExternalUninstall, "state", "add-remove-programs.json")),
                pinnedPublicKeySpki: spki,
                installerExecutablePath: externalInstallerExe,
                currentProcessPath: externalInstallerExe,
                scheduleDeleteOnReboot: path =>
                {
                    delayedDeletePaths.Add("UNEXPECTED:" + path);
                    return true;
                });
            Assert.True(extMgr.ExecuteSignedInstall(srcV1, envV1, _ => new HealthCheckOutcome(true, "ok")).Succeeded);
            Assert.True(File.Exists(extMgr.PersistedInstallerPath));

            Assert.True(extMgr.UninstallSensorHost().Succeeded);
            Assert.False(File.Exists(extMgr.PersistedInstallerPath));
            Assert.DoesNotContain(delayedDeletePaths, p => p.StartsWith("UNEXPECTED:", StringComparison.Ordinal));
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
    public void HandleLockedFileAccess_CopyWithoutWriteThrough_StillDetectsSameSizePostMoveTamper()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"NeonCat.Tests.SameSizeTamper.{Guid.NewGuid():N}");
        string srcDir = Path.Combine(workspace, "src");
        string installRoot = Path.Combine(workspace, "root");
        Directory.CreateDirectory(srcDir);

        try
        {
            using ECDsa trusted = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            byte[] spki = trusted.ExportSubjectPublicKeyInfo();
            SignedManifestEnvelope env = InstallerSelfTestRunner.CreateSignedReleasePayload(srcDir, "1.0.0", 200, trusted, "trusted");

            InstallTransactionManager mgr = new(
                installRoot: installRoot,
                serviceAdapter: new FileBackedServiceAdapter(Path.Combine(installRoot, "state", "service-config.json")),
                uninstallStore: new FileBackedUninstallRegistryStore(Path.Combine(installRoot, "state", "add-remove-programs.json")),
                pinnedPublicKeySpki: spki);

            InstallExecutionResult res = mgr.ExecuteSignedInstall(srcDir, env, _ => new HealthCheckOutcome(true, "ok"));
            Assert.True(res.Succeeded);

            string installedDir = mgr.ReadCurrentRelease()!.VersionDirectory;
            string manifestFile = Path.Combine(workspace, "manifest.signed.json");
            File.WriteAllText(manifestFile, System.Text.Json.JsonSerializer.Serialize(env, InstallJsonContext.Default.SignedManifestEnvelope));
            string targetExe = Path.Combine(installedDir, "NeonCat.SensorHost.exe");
            Assert.True(File.Exists(targetExe));
            Assert.True(InstallerProgram.TryParseCliArguments(
                ["--verify-manifest", "--manifest", manifestFile, "--source", installedDir],
                out InstallerProgram.ParsedCliOptions? verifyOpts,
                out string? verifyErr));
            Assert.Null(verifyErr);
            Assert.Equal(0, InstallerProgram.ExecuteVerifyManifest(verifyOpts!, spki));

            // Flip 1 byte in place keeping EXACT same file size and preserving LastWriteTimeUtc
            DateTime mtime = File.GetLastWriteTimeUtc(targetExe);
            byte[] bytes = File.ReadAllBytes(targetExe);
            bytes[^1] ^= 0xFF;
            File.WriteAllBytes(targetExe, bytes);
            File.SetLastWriteTimeUtc(targetExe, mtime);

            // Post-move SHA-256 verification MUST reject same-size tampering
            Assert.NotEqual(0, InstallerProgram.ExecuteVerifyManifest(verifyOpts!, spki));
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
    public void UpgradeWithoutExplicitEtwFpsOverride_PreservesEnableEtwFps_AndUninstallDeletesStateRoot()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"NeonCat.Tests.UpgradeEtwPreserve.{Guid.NewGuid():N}");
        string srcV1 = Path.Combine(workspace, "src-etw-1");
        string srcV2 = Path.Combine(workspace, "src-etw-2");
        string upgradeRoot = Path.Combine(workspace, "root-upgrade-etw-preserve");
        Directory.CreateDirectory(upgradeRoot);

        try
        {
            using ECDsa trusted = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            byte[] spki = trusted.ExportSubjectPublicKeyInfo();
            SignedManifestEnvelope envV1 = InstallerSelfTestRunner.CreateSignedReleasePayload(srcV1, "0.6.1", 10, trusted, "trusted");
            SignedManifestEnvelope envV2 = InstallerSelfTestRunner.CreateSignedReleasePayload(srcV2, "0.6.2", 20, trusted, "trusted");

            string serviceStatePath = Path.Combine(upgradeRoot, "state", "service-config.json");
            string arpStatePath = Path.Combine(upgradeRoot, "state", "add-remove-programs.json");
            var etwEnabledMgr = new InstallTransactionManager(
                installRoot: upgradeRoot,
                serviceAdapter: new RecordingServiceAdapter(new FileBackedServiceAdapter(serviceStatePath)),
                uninstallStore: new FileBackedUninstallRegistryStore(arpStatePath),
                pinnedPublicKeySpki: spki,
                enableEtwFps: true);

            Assert.True(etwEnabledMgr.ExecuteSignedInstall(srcV1, envV1, _ => new HealthCheckOutcome(true, "ok")).Succeeded);
            Assert.True(etwEnabledMgr.ReadCurrentRelease()!.EnableEtwFps);

            var upgradeMgr = new InstallTransactionManager(
                installRoot: upgradeRoot,
                serviceAdapter: new RecordingServiceAdapter(new FileBackedServiceAdapter(serviceStatePath)),
                uninstallStore: new FileBackedUninstallRegistryStore(arpStatePath),
                pinnedPublicKeySpki: spki,
                enableEtwFps: null);

            Assert.True(upgradeMgr.ExecuteSignedInstall(srcV2, envV2, _ => new HealthCheckOutcome(true, "ok")).Succeeded);
            Assert.True(upgradeMgr.ReadCurrentRelease()!.EnableEtwFps);

            Assert.True(upgradeMgr.UninstallSensorHost().Succeeded);
            Assert.False(Directory.Exists(upgradeMgr.StateRoot));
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
    public void InstallTransactionManager_LazyDirs_And_InstallRecoversInterruptedJournalNonReentrantly()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"NeonCat.Tests.TxLock.{Guid.NewGuid():N}");
        string srcV1 = Path.Combine(workspace, "src-v1");
        string installRoot = Path.Combine(workspace, "lazy-root");
        try
        {
            using ECDsa trusted = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            byte[] spki = trusted.ExportSubjectPublicKeyInfo();
            SignedManifestEnvelope envV1 = InstallerSelfTestRunner.CreateSignedReleasePayload(srcV1, "1.0.0", 10, trusted, "trusted");

            // Constructor should not eagerly create directories on disk before write operations.
            var mgr = new InstallTransactionManager(
                installRoot: installRoot,
                serviceAdapter: new FileBackedServiceAdapter(Path.Combine(installRoot, "state", "service-config.json")),
                uninstallStore: new FileBackedUninstallRegistryStore(Path.Combine(installRoot, "state", "add-remove-programs.json")),
                pinnedPublicKeySpki: spki);
            Assert.False(Directory.Exists(mgr.StateRoot));

            Directory.CreateDirectory(mgr.StateRoot);
            string orphanStage = Path.Combine(mgr.StagingRoot, "orphan-before-install");
            Directory.CreateDirectory(orphanStage);
            var orphanJournal = new InstallTransactionRecord(
                TransactionId: "orphan-before-install",
                PackageId: "NeonCat.SensorHost",
                TargetVersion: "0.9.0",
                TargetMonotonicVersion: 5,
                PreviousVersion: null,
                PreviousMonotonicVersion: null,
                PreviousVersionDirectory: null,
                TargetVersionDirectory: Path.Combine(mgr.VersionsRoot, "0.9.0-m5"),
                CurrentState: InstallTransactionState.Staged,
                FailureCode: null,
                FailureDetail: null,
                TransitionHistory: [new TransactionStateTransition(InstallTransactionState.Staged, DateTimeOffset.UtcNow.ToString("O"), "staged")])
            {
                StagingDirectory = orphanStage
            };
            File.WriteAllText(mgr.TransactionJournalPath, System.Text.Json.JsonSerializer.Serialize(orphanJournal, InstallJsonContext.Default.InstallTransactionRecord));

            InstallExecutionResult res = mgr.ExecuteSignedInstall(srcV1, envV1, _ => new HealthCheckOutcome(true, "ok"));
            Assert.True(res.Succeeded);
            Assert.False(Directory.Exists(orphanStage));
            Assert.Equal("1.0.0", mgr.ReadCurrentRelease()!.Version);
            Assert.NotNull(mgr.ReadCurrentRelease()!.RollbackPolicy);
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
    public void UninstallSensorHost_RejectsMismatchedServiceRegistrationOrArpAndPreservesBothRoots()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"NeonCat.Tests.UninstallOwnership.{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);

        try
        {
            using ECDsa trusted = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            byte[] spki = trusted.ExportSubjectPublicKeyInfo();
            string rootA = Path.Combine(workspace, "rootA");
            string rootB = Path.Combine(workspace, "rootB");
            string serviceConfigPathA = Path.Combine(rootA, "state", "service-config.json");
            string arpPathA = Path.Combine(rootA, "state", "add-remove-programs.json");
            InstallTransactionManager mgrA = new(
                installRoot: rootA,
                pinnedPublicKeySpki: spki,
                serviceAdapter: new FileBackedServiceAdapter(serviceConfigPathA),
                uninstallStore: new FileBackedUninstallRegistryStore(arpPathA),
                pawnIoChecker: new StubPawnIoChecker());

            string srcA = Path.Combine(workspace, "srcA");
            SignedManifestEnvelope envA = InstallerSelfTestRunner.CreateSignedReleasePayload(srcA, "1.0.0", 100, trusted, "trusted");
            Assert.True(mgrA.ExecuteSignedInstall(srcA, envA, _ => new HealthCheckOutcome(true, "ok")).Succeeded);
            string versionDirA = mgrA.ReadCurrentRelease()!.VersionDirectory;
            Assert.True(Directory.Exists(versionDirA));
            Assert.True(File.Exists(serviceConfigPathA));
            Assert.True(File.Exists(arpPathA));

            // B stores independent files while the machine-wide service and ARP registrations belong to A.
            Directory.CreateDirectory(Path.Combine(rootB, "independent"));
            string bDataFile = Path.Combine(rootB, "independent", "user-data.bin");
            File.WriteAllText(bDataFile, "b-independent-data");
            string bInstallerFile = Path.Combine(rootB, InstallTransactionManager.PersistedInstallerFileName);
            File.WriteAllText(bInstallerFile, "b-persisted-installer");

            InstallTransactionManager mgrBMismatch = new(
                installRoot: rootB,
                pinnedPublicKeySpki: spki,
                serviceAdapter: new FileBackedServiceAdapter(serviceConfigPathA),
                uninstallStore: new FileBackedUninstallRegistryStore(arpPathA),
                pawnIoChecker: new StubPawnIoChecker());
            LifecycleActionResult serviceRejected = mgrBMismatch.UninstallSensorHost();
            Assert.False(serviceRejected.Succeeded);
            Assert.Contains("UNINSTALL_IDENTITY_MISMATCH", serviceRejected.Detail, StringComparison.Ordinal);
            Assert.True(File.Exists(bDataFile));
            Assert.True(File.Exists(bInstallerFile));
            Assert.True(File.Exists(serviceConfigPathA));
            Assert.True(File.Exists(arpPathA));
            Assert.True(Directory.Exists(versionDirA));
            Assert.NotNull(mgrA.ReadCurrentRelease());

            // Registry ownership alone conflicting with requested root is also rejected.
            InstallTransactionManager mgrBArpMismatch = new(
                installRoot: rootB,
                pinnedPublicKeySpki: spki,
                serviceAdapter: new FileBackedServiceAdapter(Path.Combine(rootB, "state", "service-config.json")),
                uninstallStore: new FileBackedUninstallRegistryStore(arpPathA),
                pawnIoChecker: new StubPawnIoChecker());
            LifecycleActionResult arpRejected = mgrBArpMismatch.UninstallSensorHost();
            Assert.False(arpRejected.Succeeded);
            Assert.Contains("UNINSTALL_IDENTITY_MISMATCH", arpRejected.Detail, StringComparison.Ordinal);
            Assert.True(File.Exists(bDataFile));
            Assert.True(File.Exists(bInstallerFile));
            Assert.True(File.Exists(serviceConfigPathA));
            Assert.True(File.Exists(arpPathA));

            // Explicitly pointing at B with no ownership evidence never deletes B's independent files.
            InstallTransactionManager mgrBExplicit = new(
                installRoot: rootB,
                serviceAdapter: new FileBackedServiceAdapter(Path.Combine(rootB, "state", "service-config.json")),
                uninstallStore: new FileBackedUninstallRegistryStore(Path.Combine(rootB, "state", "add-remove-programs.json")),
                pinnedPublicKeySpki: spki,
                pawnIoChecker: new StubPawnIoChecker());
            LifecycleActionResult explicitRejected = mgrBExplicit.UninstallSensorHost();
            Assert.False(explicitRejected.Succeeded);
            Assert.Contains("UNINSTALL_IDENTITY_UNVERIFIED", explicitRejected.Detail, StringComparison.Ordinal);
            Assert.True(File.Exists(bDataFile));
            Assert.True(File.Exists(bInstallerFile));
            Assert.False(Directory.Exists(Path.Combine(rootB, "state")));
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
    public void UninstallSensorHost_ClearsMatchingCustomRootPartialInstallAndIsIdempotent()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"NeonCat.Tests.UninstallPartial.{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);

        try
        {
            using ECDsa trusted = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            byte[] spki = trusted.ExportSubjectPublicKeyInfo();
            string customRoot = Path.Combine(workspace, "Custom Install", "NeonCat.SensorHost");
            string serviceConfigPath = Path.Combine(customRoot, "state", "service-config.json");
            string arpPath = Path.Combine(customRoot, "state", "add-remove-programs.json");
            InstallTransactionManager mgr = new(
                installRoot: customRoot,
                pinnedPublicKeySpki: spki,
                serviceAdapter: new FileBackedServiceAdapter(serviceConfigPath),
                uninstallStore: new FileBackedUninstallRegistryStore(arpPath),
                pawnIoChecker: new StubPawnIoChecker());

            string src = Path.Combine(workspace, "src");
            SignedManifestEnvelope env = InstallerSelfTestRunner.CreateSignedReleasePayload(src, "1.0.0", 100, trusted, "trusted");
            Assert.True(mgr.ExecuteSignedInstall(src, env, _ => new HealthCheckOutcome(true, "ok")).Succeeded);

            // Simulate an incomplete install: version directory and current-release are missing, registrations remain,
            // and a residual installer binary still has matching ownership credentials.
            string versionDir = mgr.ReadCurrentRelease()!.VersionDirectory;
            Directory.Delete(versionDir, recursive: true);
            File.Delete(mgr.CurrentReleasePath);
            string persistedInstaller = Path.Combine(customRoot, InstallTransactionManager.PersistedInstallerFileName);
            File.WriteAllText(persistedInstaller, "residual-installer");
            Assert.True(File.Exists(serviceConfigPath));
            Assert.NotNull(mgr.ReadAddRemoveProgramsEntry());

            LifecycleActionResult uninstalled = mgr.UninstallSensorHost();
            Assert.True(uninstalled.Succeeded);
            Assert.Equal(SensorHostInstallLifecycleState.Uninstalled, uninstalled.ResultingState);
            Assert.False(File.Exists(persistedInstaller));
            Assert.False(Directory.Exists(mgr.VersionsRoot));
            Assert.False(Directory.Exists(mgr.StagingRoot));
            Assert.False(Directory.Exists(mgr.StateRoot));
            Assert.Null(mgr.ReadServiceRegistration());
            Assert.Null(mgr.ReadAddRemoveProgramsEntry());

            // Repeated uninstall on the now-absent root succeeds without error.
            LifecycleActionResult repeated = mgr.UninstallSensorHost();
            Assert.True(repeated.Succeeded);
            Assert.Equal(SensorHostInstallLifecycleState.Uninstalled, repeated.ResultingState);

            // Repeated uninstall on an empty directory also succeeds and removes the empty root.
            Directory.CreateDirectory(customRoot);
            LifecycleActionResult emptyDirectory = mgr.UninstallSensorHost();
            Assert.True(emptyDirectory.Succeeded);
            Assert.Equal(SensorHostInstallLifecycleState.Uninstalled, emptyDirectory.ResultingState);
            Assert.False(Directory.Exists(customRoot));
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
    [Trait("Gate", "Critical")]
    [Trait("GateId", "sensorhost.uninstall.ownership_required")]
    public void UninstallSensorHost_RejectsSameNamedInstallerWithoutOwnershipCredential()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"NeonCat.Tests.UninstallResidualInstaller.{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);

        try
        {
            string root = Path.Combine(workspace, "B");
            InstallTransactionManager mgr = CreateFileBackedUninstallManager(root);
            string installerFile = Path.Combine(root, InstallTransactionManager.PersistedInstallerFileName);
            Directory.CreateDirectory(root);
            File.WriteAllText(installerFile, "same-named-installer");
            Dictionary<string, string> before = SnapshotTree(root);

            LifecycleActionResult result = mgr.UninstallSensorHost();

            Assert.False(result.Succeeded);
            Assert.Contains("UNINSTALL_IDENTITY_UNVERIFIED", result.Detail, StringComparison.Ordinal);
            Assert.True(File.Exists(installerFile));
            Assert.Equal("same-named-installer", File.ReadAllText(installerFile));
            AssertSnapshotEqual(before, root);
        }
        finally
        {
            if (Directory.Exists(workspace))
            {
                Directory.Delete(workspace, recursive: true);
            }
        }
    }

    [Theory]
    [InlineData("plain")]
    [InlineData("logs")]
    [InlineData("tmp")]
    [InlineData("backup")]
    [InlineData("no-record")]
    [InlineData("empty-record")]
    [InlineData("different-root")]
    [InlineData("different-root-minimal")]
    [InlineData("installer")]
    public void UninstallSensorHost_RejectsUnownedRootWithoutDeletingOrModifyingFiles(string caseName)
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"NeonCat.Tests.UninstallUnowned.{caseName}.{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);

        try
        {
            string root = Path.Combine(workspace, "B");
            InstallTransactionManager mgr = CreateFileBackedUninstallManager(root);
            string fixtureRelative = caseName switch
            {
                "logs" => Path.Combine("state", "Logs", "foreign.txt"),
                "tmp" => "notes.tmp.csv",
                "backup" => "notes.rollback.bak",
                "installer" => InstallTransactionManager.PersistedInstallerFileName,
                "no-record" or "empty-record" or "different-root" or "different-root-minimal" => Path.Combine("versions", "foreign", "notes.csv"),
                _ => "notes.csv"
            };
            string fixturePath = Path.Combine(root, fixtureRelative);
            Directory.CreateDirectory(Path.GetDirectoryName(fixturePath)!);
            File.WriteAllText(fixturePath, "independent-" + caseName);

            if (caseName == "empty-record")
            {
                Directory.CreateDirectory(Path.GetDirectoryName(mgr.TransactionJournalPath)!);
            File.WriteAllText(mgr.TransactionJournalPath, "{}");
            }
            else if (caseName == "different-root")
            {
                InstallTransactionRecord foreignJournal = CreateJournalRecord(
                    transactionId: "foreign-tx",
                    stagingDirectory: Path.Combine(workspace, "A", "staging", "foreign-tx"),
                    targetVersionDirectory: Path.Combine(workspace, "A", "versions", "1.0.0-m10"),
                    state: InstallTransactionState.Staged,
                    candidateOwned: false,
                    candidatePromoted: false);
                Directory.CreateDirectory(Path.GetDirectoryName(mgr.TransactionJournalPath)!);
            File.WriteAllText(
                    mgr.TransactionJournalPath,
                    JsonSerializer.Serialize(foreignJournal, InstallJsonContext.Default.InstallTransactionRecord));
            }
            else if (caseName == "different-root-minimal")
            {
                Directory.CreateDirectory(Path.GetDirectoryName(mgr.TransactionJournalPath)!);
                string foreignTarget = Path.Combine(workspace, "A", "versions", "1.0.0-m10");
                File.WriteAllText(
                    mgr.TransactionJournalPath,
                    JsonSerializer.Serialize(new { targetVersionDirectory = foreignTarget }));
            }

            Dictionary<string, string> before = SnapshotTree(root);
            LifecycleActionResult result = mgr.UninstallSensorHost();

            Assert.False(result.Succeeded);
            string expectedCode = caseName.StartsWith("different-root", StringComparison.Ordinal) ? "UNINSTALL_IDENTITY_MISMATCH" : "UNINSTALL_IDENTITY_UNVERIFIED";
            Assert.Contains(expectedCode, result.Detail, StringComparison.Ordinal);
            Assert.True(File.Exists(fixturePath));
            Assert.Equal("independent-" + caseName, File.ReadAllText(fixturePath));
            AssertSnapshotEqual(before, root);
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
    [Trait("Gate", "Critical")]
    [Trait("GateId", "sensorhost.uninstall.preserves_foreign_content")]
    public void UninstallSensorHost_CleansOwnedArtifactsButPreservesForeignContentAndRepeatedCallDeletesNothing()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"NeonCat.Tests.UninstallOwnedForeign.{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);

        try
        {
            using ECDsa trusted = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            byte[] spki = trusted.ExportSubjectPublicKeyInfo();
            string root = Path.Combine(workspace, "Custom", "NeonCat.SensorHost");
            string serviceConfigPath = Path.Combine(root, "state", "service-config.json");
            string arpPath = Path.Combine(root, "state", "add-remove-programs.json");
            InstallTransactionManager mgr = new(
                installRoot: root,
                pinnedPublicKeySpki: spki,
                serviceAdapter: new FileBackedServiceAdapter(serviceConfigPath),
                uninstallStore: new FileBackedUninstallRegistryStore(arpPath),
                pawnIoChecker: new StubPawnIoChecker());

            string src = Path.Combine(workspace, "src");
            SignedManifestEnvelope env = InstallerSelfTestRunner.CreateSignedReleasePayload(src, "1.0.0", 100, trusted, "trusted");
            Assert.True(mgr.ExecuteSignedInstall(src, env, _ => new HealthCheckOutcome(true, "ok")).Succeeded);
            string versionDir = mgr.ReadCurrentRelease()!.VersionDirectory;
            string persistedInstaller = Path.Combine(root, InstallTransactionManager.PersistedInstallerFileName);
            File.WriteAllText(persistedInstaller, "owned-installer");

            string[] foreignFiles =
            [
                Path.Combine(root, "versions", "foreign", "notes.csv"),
                Path.Combine(root, "notes.tmp.csv"),
                Path.Combine(root, "notes.rollback.bak"),
                Path.Combine(root, "notes.csv"),
                Path.Combine(root, "state", "Logs", "foreign.txt")
            ];
            foreach (string foreignFile in foreignFiles)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(foreignFile)!);
                File.WriteAllText(foreignFile, "foreign-" + Path.GetFileName(foreignFile));
            }

            string ownedCrashLog = Path.Combine(root, "state", "Logs", "crash-sensorhost.log");
            File.WriteAllText(ownedCrashLog, "owned-crash-log");
            Dictionary<string, string> foreignSnapshot = SnapshotSubset(root, foreignFiles);

            LifecycleActionResult uninstalled = mgr.UninstallSensorHost();

            Assert.True(uninstalled.Succeeded);
            Assert.Equal(SensorHostInstallLifecycleState.Uninstalled, uninstalled.ResultingState);
            Assert.Null(mgr.ReadServiceRegistration());
            Assert.Null(mgr.ReadAddRemoveProgramsEntry());
            Assert.False(File.Exists(mgr.CurrentReleasePath));
            Assert.False(File.Exists(mgr.TransactionJournalPath));
            Assert.False(File.Exists(persistedInstaller));
            Assert.False(Directory.Exists(versionDir));
            Assert.False(File.Exists(ownedCrashLog));
            foreach (string foreignFile in foreignFiles)
            {
                Assert.True(File.Exists(foreignFile), $"Foreign file was deleted: {foreignFile}");
            }
            AssertSnapshotEqual(foreignSnapshot, root);

            // A repeated uninstall has no ownership evidence anymore and must not delete the remaining foreign content.
            LifecycleActionResult repeated = mgr.UninstallSensorHost();
            Assert.False(repeated.Succeeded);
            Assert.Contains("UNINSTALL_IDENTITY_UNVERIFIED", repeated.Detail, StringComparison.Ordinal);
            AssertSnapshotEqual(foreignSnapshot, root);
        }
        finally
        {
            if (Directory.Exists(workspace))
            {
                Directory.Delete(workspace, recursive: true);
            }
        }
    }

    [Theory]
    [InlineData(InstallTransactionState.Pending)]
    [InlineData(InstallTransactionState.Verified)]
    [InlineData(InstallTransactionState.Staged)]
    [InlineData(InstallTransactionState.Installed)]
    [InlineData(InstallTransactionState.ServiceStopped)]
    [InlineData(InstallTransactionState.ServiceConfigurationSwitched)]
    [InlineData(InstallTransactionState.HealthChecked)]
    [InlineData(InstallTransactionState.RollingBack)]
    public void RecoverInterruptedTransaction_RejectsJournalPathsOwnedByAnotherRoot(InstallTransactionState state)
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"NeonCat.Tests.RecoveryForeign.{state}.{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);

        try
        {
            string rootA = Path.Combine(workspace, "A");
            string rootB = Path.Combine(workspace, "B");
            string txId = "foreign-tx";
            string relativePath = state == InstallTransactionState.Installed
                ? Path.Combine("versions", "1.0.0-m10")
                : Path.Combine("staging", txId);
            string aSentinel = Path.Combine(rootA, relativePath, "sentinel.bin");
            string bSentinel = Path.Combine(rootB, relativePath, "sentinel.bin");
            Directory.CreateDirectory(Path.GetDirectoryName(aSentinel)!);
            Directory.CreateDirectory(Path.GetDirectoryName(bSentinel)!);
            File.WriteAllText(aSentinel, "data-A");
            File.WriteAllText(bSentinel, "data-B");
            string bExtra = Path.Combine(rootB, "notes.csv");
            File.WriteAllText(bExtra, "b-extra");

            InstallTransactionManager mgrB = CreateFileBackedUninstallManager(rootB);
            InstallTransactionRecord journal = CreateJournalRecord(
                transactionId: txId,
                stagingDirectory: Path.Combine(rootA, "staging", txId),
                targetVersionDirectory: Path.Combine(rootA, "versions", "1.0.0-m10"),
                state: state,
                candidateOwned: state == InstallTransactionState.Installed,
                candidatePromoted: state == InstallTransactionState.Installed);
            Directory.CreateDirectory(Path.GetDirectoryName(mgrB.TransactionJournalPath)!);
            File.WriteAllText(
                mgrB.TransactionJournalPath,
                JsonSerializer.Serialize(journal, InstallJsonContext.Default.InstallTransactionRecord));
            Dictionary<string, string> beforeA = SnapshotTree(rootA);
            Dictionary<string, string> beforeB = SnapshotTree(rootB);

            InstallExecutionResult result = mgrB.RecoverInterruptedTransaction();

            Assert.False(result.Succeeded);
            Assert.Equal("INTERRUPTED_TRANSACTION_OWNERSHIP_MISMATCH", result.ErrorCode);
            Assert.Contains("Existing files were preserved", result.ErrorDetail ?? string.Empty, StringComparison.Ordinal);
            AssertSnapshotEqual(beforeA, rootA);
            AssertSnapshotEqual(beforeB, rootB);
            Assert.Equal("data-A", File.ReadAllText(aSentinel));
            Assert.Equal("data-B", File.ReadAllText(bSentinel));
            InstallTransactionRecord? afterJournal = mgrB.ReadTransactionJournal();
            Assert.NotNull(afterJournal);
            Assert.Equal(state, afterJournal!.CurrentState);
        }
        finally
        {
            if (Directory.Exists(workspace))
            {
                Directory.Delete(workspace, recursive: true);
            }
        }
    }

    [Theory]
    [InlineData(InstallTransactionState.Staged)]
    [InlineData(InstallTransactionState.Installed)]
    public void RecoverInterruptedTransaction_SameRootRecoveryRemovesOnlyTransactionDirectoriesAndIsIdempotent(InstallTransactionState state)
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"NeonCat.Tests.RecoverySameRoot.{state}.{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);

        try
        {
            string root = Path.Combine(workspace, "B");
            InstallTransactionManager mgr = CreateFileBackedUninstallManager(root);
            string txId = "own-tx";
            string stagingDir = Path.Combine(root, "staging", txId);
            string candidateDir = Path.Combine(root, "versions", "1.0.0-m10");
            string unrelatedVersion = Path.Combine(root, "versions", "other", "sentinel.bin");
            string unrelatedRootFile = Path.Combine(root, "notes.csv");
            Directory.CreateDirectory(stagingDir);
            Directory.CreateDirectory(Path.GetDirectoryName(unrelatedVersion)!);
            Directory.CreateDirectory(candidateDir);
            File.WriteAllText(Path.Combine(stagingDir, "partial.bin"), "staged");
            File.WriteAllText(Path.Combine(candidateDir, "candidate.bin"), "candidate");
            File.WriteAllText(unrelatedVersion, "other-version");
            File.WriteAllText(unrelatedRootFile, "root-notes");

            bool promoted = state == InstallTransactionState.Installed;
            InstallTransactionRecord journal = CreateJournalRecord(
                transactionId: txId,
                stagingDirectory: stagingDir,
                targetVersionDirectory: candidateDir,
                state: state,
                candidateOwned: promoted,
                candidatePromoted: promoted);
            Directory.CreateDirectory(Path.GetDirectoryName(mgr.TransactionJournalPath)!);
            File.WriteAllText(
                mgr.TransactionJournalPath,
                JsonSerializer.Serialize(journal, InstallJsonContext.Default.InstallTransactionRecord));
            Dictionary<string, string> unrelatedSnapshot = SnapshotSubset(root, [unrelatedVersion, unrelatedRootFile]);

            InstallExecutionResult first = mgr.RecoverInterruptedTransaction();

            Assert.False(first.Succeeded);
            Assert.Equal("INTERRUPTED_TRANSACTION_CLEANED", first.ErrorCode);
            Assert.False(Directory.Exists(stagingDir));
            if (promoted)
            {
                Assert.False(Directory.Exists(candidateDir));
            }
            else
            {
                Assert.True(Directory.Exists(candidateDir));
            }
            AssertFilesUnchanged(unrelatedSnapshot, root);
            InstallTransactionRecord? afterFirst = mgr.ReadTransactionJournal();
            Assert.NotNull(afterFirst);
            Assert.Equal(InstallTransactionState.Failed, afterFirst!.CurrentState);

            // Recreate a staging directory after the terminal journal; repeated recovery must not delete anything.
            Directory.CreateDirectory(stagingDir);
            string lateFile = Path.Combine(stagingDir, "late.bin");
            File.WriteAllText(lateFile, "late");
            InstallExecutionResult second = mgr.RecoverInterruptedTransaction();

            Assert.True(second.Succeeded);
            Assert.Null(second.ErrorCode);
            Assert.True(File.Exists(lateFile));
            AssertFilesUnchanged(unrelatedSnapshot, root);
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
    public void InstallTransactionManager_Constructor_RequiresNonNullAdapters()
    {
        string root = Path.Combine(Path.GetTempPath(), $"NeonCat.Tests.FailClosedCtor.{Guid.NewGuid():N}");
        var svc = new FileBackedServiceAdapter(Path.Combine(root, "state", "service-config.json"));
        var arp = new FileBackedUninstallRegistryStore(Path.Combine(root, "state", "add-remove-programs.json"));

        Assert.Throws<ArgumentNullException>(() => new InstallTransactionManager(root, serviceAdapter: null!, uninstallStore: arp));
        Assert.Throws<ArgumentNullException>(() => new InstallTransactionManager(root, serviceAdapter: svc, uninstallStore: null!));
    }

    private static InstallTransactionManager CreateFileBackedUninstallManager(string root) =>
        new(
            installRoot: root,
            serviceAdapter: new FileBackedServiceAdapter(Path.Combine(root, "state", "service-config.json")),
            uninstallStore: new FileBackedUninstallRegistryStore(Path.Combine(root, "state", "add-remove-programs.json")),
            pawnIoChecker: new StubPawnIoChecker());

    private static InstallTransactionRecord CreateJournalRecord(
        string transactionId,
        string stagingDirectory,
        string targetVersionDirectory,
        InstallTransactionState state,
        bool candidateOwned,
        bool candidatePromoted) =>
        new(
            TransactionId: transactionId,
            PackageId: "NeonCat.SensorHost",
            TargetVersion: "1.0.0",
            TargetMonotonicVersion: 10,
            PreviousVersion: null,
            PreviousMonotonicVersion: null,
            PreviousVersionDirectory: null,
            TargetVersionDirectory: targetVersionDirectory,
            CurrentState: state,
            FailureCode: null,
            FailureDetail: null,
            TransitionHistory: [new TransactionStateTransition(state, DateTimeOffset.UtcNow.ToString("O"), state.ToString())])
        {
            HasCapturedPreviousReleaseSnapshot = true,
            WasFirstInstall = true,
            StagingDirectory = stagingDirectory,
            CandidateDirectoryOwnedByTx = candidateOwned,
            CandidateDirectoryPromoted = candidatePromoted
        };

    private static Dictionary<string, string> SnapshotTree(string root) =>
        Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories)
            .ToDictionary(
                file => Path.GetRelativePath(root, file).Replace('/', '\\'),
                file => File.ReadAllText(file),
                StringComparer.OrdinalIgnoreCase);

    private static Dictionary<string, string> SnapshotSubset(string root, IEnumerable<string> files) =>
        files.ToDictionary(
            file => Path.GetRelativePath(root, file).Replace('/', '\\'),
            file => File.ReadAllText(file),
            StringComparer.OrdinalIgnoreCase);

    private static void AssertFilesUnchanged(Dictionary<string, string> expected, string root)
    {
        Dictionary<string, string> actual = SnapshotTree(root);
        foreach ((string relative, string content) in expected)
        {
            Assert.True(actual.TryGetValue(relative, out string? actualContent), $"Missing file after operation: {relative}");
            Assert.Equal(content, actualContent);
        }
    }

    private static void AssertSnapshotEqual(Dictionary<string, string> expected, string root)
    {
        Dictionary<string, string> actual = SnapshotTree(root);
        Assert.Equal(expected.Count, actual.Count);
        foreach ((string relative, string content) in expected)
        {
            Assert.True(actual.TryGetValue(relative, out string? actualContent), $"Missing file after operation: {relative}");
            Assert.Equal(content, actualContent);
        }
    }

    private sealed class StubPawnIoChecker : IPawnIoPresenceChecker
    {
        public bool IsPawnIoPresent() => false;
    }

    private sealed class RecordingServiceAdapter(IServiceControllerAdapter inner) : IServiceControllerAdapter
    {
        public List<string> RecordedCalls { get; } = [];

        public ServiceRegistrationRecord? ReadRegistration() => inner.ReadRegistration();

        public LiveServiceStatus QueryLiveServiceStatus(string serviceName) => inner.QueryLiveServiceStatus(serviceName);

        public void StopService(string serviceName)
        {
            RecordedCalls.Add("StopService");
            inner.StopService(serviceName);
        }

        public ServiceRegistrationRecord RegisterOrSwitchService(
            string serviceName,
            string displayName,
            string version,
            long monotonicVersion,
            string versionDirectory,
            ServiceAccountMode accountMode) =>
            RegisterOrSwitchService(serviceName, displayName, version, monotonicVersion, versionDirectory, accountMode, enableEtwFps: false);

        public ServiceRegistrationRecord RegisterOrSwitchService(
            string serviceName,
            string displayName,
            string version,
            long monotonicVersion,
            string versionDirectory,
            ServiceAccountMode accountMode,
            bool enableEtwFps)
        {
            RecordedCalls.Add($"RegisterOrSwitchService(etw={enableEtwFps})");
            return inner.RegisterOrSwitchService(serviceName, displayName, version, monotonicVersion, versionDirectory, accountMode, enableEtwFps);
        }

        public ServiceRegistrationRecord DisableService(string serviceName)
        {
            RecordedCalls.Add("DisableService");
            return inner.DisableService(serviceName);
        }

        public void DeleteService(string serviceName)
        {
            RecordedCalls.Add("DeleteService");
            inner.DeleteService(serviceName);
        }
    }
}
