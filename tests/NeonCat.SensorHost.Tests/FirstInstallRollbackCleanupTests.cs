using System.Security.Cryptography;
using NeonCat.SensorHost.Installer.Security;
using NeonCat.SensorHost.Installer.Transactions;
using Xunit;

namespace NeonCat.SensorHost.Tests;

public sealed class FirstInstallRollbackCleanupTests
{
    [Fact]
    public void FirstInstall_HealthCheckFailure_StopsAndDeletesRegisteredService()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"nc-first-install-fail-{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);

        try
        {
            using ECDsa trusted = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string installRoot = Path.Combine(workspace, "root");
            var mgr = new InstallTransactionManager(
                installRoot,
                new FileBackedServiceAdapter(Path.Combine(installRoot, "state", "service-config.json")),
                new FileBackedUninstallRegistryStore(Path.Combine(installRoot, "state", "add-remove-programs.json")),
                trusted.ExportSubjectPublicKeyInfo());

            string src = Path.Combine(workspace, "src-v1");
            SignedManifestEnvelope env = InstallerSelfTestRunner.CreateSignedReleasePayload(src, "1.0.0", 100, trusted, "v1");

            InstallExecutionResult res = mgr.ExecuteSignedInstall(
                src,
                env,
                _ => new HealthCheckOutcome(false, "Simulated first-install health check failure"));

            Assert.False(res.Succeeded);
            Assert.Equal("HEALTH_CHECK_FAILED_NO_ROLLBACK_TARGET", res.ErrorCode);
            Assert.Equal(InstallTransactionState.Failed, res.TransactionRecord!.CurrentState);
            Assert.Null(mgr.ReadServiceRegistration());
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
    public void FirstInstall_UnexpectedExceptionDuringHealthCheck_CleansUpServiceAndPersistsFailedState()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"nc-first-install-ex-{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);

        try
        {
            using ECDsa trusted = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string installRoot = Path.Combine(workspace, "root");
            var mgr = new InstallTransactionManager(
                installRoot,
                new FileBackedServiceAdapter(Path.Combine(installRoot, "state", "service-config.json")),
                new FileBackedUninstallRegistryStore(Path.Combine(installRoot, "state", "add-remove-programs.json")),
                trusted.ExportSubjectPublicKeyInfo());

            string src = Path.Combine(workspace, "src-v1");
            SignedManifestEnvelope env = InstallerSelfTestRunner.CreateSignedReleasePayload(src, "1.0.0", 100, trusted, "v1");

            InstallExecutionResult res = mgr.ExecuteSignedInstall(
                src,
                env,
                _ => throw new IOException("Simulated unexpected I/O exception"));

            Assert.False(res.Succeeded);
            Assert.Equal("INSTALL_FAILED_NO_ROLLBACK_TARGET", res.ErrorCode);
            Assert.Equal(InstallTransactionState.Failed, res.TransactionRecord!.CurrentState);
            Assert.Null(mgr.ReadServiceRegistration());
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
