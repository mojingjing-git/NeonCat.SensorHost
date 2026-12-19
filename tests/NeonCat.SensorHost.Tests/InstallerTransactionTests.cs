using System.Security.Cryptography;
using System.Security.Principal;
using NeonCat.SensorHost.Installer.Security;
using NeonCat.SensorHost.Installer.Transactions;
using Xunit;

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
            InstallTransactionManager mgr = new(installRoot, trusted.ExportSubjectPublicKeyInfo());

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
}
