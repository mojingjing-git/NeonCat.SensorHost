using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using NeonCat.SensorHost.Installer.Security;

namespace NeonCat.SensorHost.Installer.Transactions;

/// <summary>
/// Non-elevated isolated self-test verifying the complete signed transactional install, upgrade,
/// tamper rejection, handle-locked TOCTOU defense, reparse rejection, crash recovery, automatic
/// HealthCheck rollback, SCM quoting/DACL hardening, and 3-state disable/uninstall lifecycle.
/// </summary>
public static class InstallerSelfTestRunner
{
    public static int RunAll(bool jsonOutput = false)
    {
        string workspaceRoot = Path.Combine(Path.GetTempPath(), $"NeonCat.SensorHost.Installer.SelfTest.{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspaceRoot);
        var checks = new List<InstallerSelfTestCheck>(10);

        void RecordPass(string name, string detail)
        {
            checks.Add(new InstallerSelfTestCheck(name, true, detail));
            if (!jsonOutput)
            {
                Console.WriteLine($"[PASS] {detail}");
            }
        }

        if (!jsonOutput)
        {
            Console.WriteLine("========================================================================");
            Console.WriteLine("NeonCat.SensorHost.Installer - Isolated Self-Test Suite (Non-Elevated)");
            Console.WriteLine("========================================================================");
        }

        try
        {
            // Verify embedded production ECDSA P-256 trust anchor parses cleanly
            using (ECDsa anchorCheck = ECDsa.Create())
            {
                anchorCheck.ImportSubjectPublicKeyInfo(EmbeddedReleaseTrustAnchor.GetDefaultPublicKeySpki(), out _);
            }
            RecordPass("EmbeddedTrustAnchor", "Embedded ECDSA P-256 release public key SPKI verified.");

            using ECDsa trustedKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using ECDsa untrustedKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            byte[] pinnedPublicKeySpki = trustedKey.ExportSubjectPublicKeyInfo();

            string installRoot = Path.Combine(workspaceRoot, "Program Files", "NeonCat.SensorHost");
            StubPawnIoChecker pawnIoChecker = new(present: true);
            InstallTransactionManager manager = new(
                installRoot: installRoot,
                serviceAdapter: new FileBackedServiceAdapter(Path.Combine(installRoot, "state", "service-config.json")),
                uninstallStore: new FileBackedUninstallRegistryStore(Path.Combine(installRoot, "state", "add-remove-programs.json")),
                pinnedPublicKeySpki: pinnedPublicKeySpki,
                pawnIoChecker: pawnIoChecker,
                serviceAccountMode: ServiceAccountMode.RestrictedLocalService);

            // 1. Tampered payload rejected BEFORE staging
            {
                string srcDir = Path.Combine(workspaceRoot, "src-v1.0.0-tampered");
                SignedManifestEnvelope env = CreateSignedReleasePayload(srcDir, "1.0.0", 100, trustedKey, "release-key-1");
                string helperPath = Path.Combine(srcDir, "SensorHelper.dll");
                byte[] bytes = File.ReadAllBytes(helperPath);
                bytes[0] ^= 0xFF;
                File.WriteAllBytes(helperPath, bytes);

                InstallExecutionResult res = manager.ExecuteSignedInstall(srcDir, env, _ => new HealthCheckOutcome(true, "ok"));
                Assert(!res.Succeeded && res.ErrorCode == "PAYLOAD_HASH_MISMATCH",
                    $"Expected PAYLOAD_HASH_MISMATCH, got {res.ErrorCode}.");
                Assert(Directory.GetFileSystemEntries(manager.StagingRoot).Length == 0,
                    "Staging directory must remain empty on tampered payload.");
                Assert(manager.ReadTransactionJournal() is null,
                    "Journal must not advance on tampered payload.");
                RecordPass("TamperedPayloadRejected", "1. Tampered payload (SensorHelper.dll) rejected BEFORE staging.");
            }

            // 2. Untrusted ECDSA P-256 key & mutated manifest rejected
            {
                string srcDir = Path.Combine(workspaceRoot, "src-v1.0.0-untrusted");
                SignedManifestEnvelope untrustedEnv = CreateSignedReleasePayload(srcDir, "1.0.0", 100, untrustedKey, "rogue-key");
                InstallExecutionResult res = manager.ExecuteSignedInstall(srcDir, untrustedEnv, _ => new HealthCheckOutcome(true, "ok"));
                Assert(!res.Succeeded && res.ErrorCode == "UNTRUSTED_OR_INVALID_SIGNATURE",
                    $"Expected UNTRUSTED_OR_INVALID_SIGNATURE, got {res.ErrorCode}.");

                SignedManifestEnvelope trustedEnv = CreateSignedReleasePayload(srcDir, "1.0.0", 100, trustedKey, "release-key-1");
                byte[] mutated = Convert.FromBase64String(trustedEnv.PayloadBase64);
                mutated[mutated.Length / 2] ^= 0x01;
                SignedManifestEnvelope mutatedEnv = trustedEnv with { PayloadBase64 = Convert.ToBase64String(mutated) };
                InstallExecutionResult mRes = manager.ExecuteSignedInstall(srcDir, mutatedEnv, _ => new HealthCheckOutcome(true, "ok"));
                Assert(!mRes.Succeeded && mRes.ErrorCode == "UNTRUSTED_OR_INVALID_SIGNATURE",
                    $"Expected UNTRUSTED_OR_INVALID_SIGNATURE for mutated manifest, got {mRes.ErrorCode}.");
                RecordPass("UntrustedKeyAndMutatedManifestRejected", "2. Untrusted ECDSA P-256 key & mutated manifest payload rejected.");
            }

            // 3. Initial v1.0.0 install with live handle-locked TOCTOU probes + 7-state persisted machine + SCM quoting/DACL audit
            string srcV100 = Path.Combine(workspaceRoot, "src-v1.0.0");
            SignedManifestEnvelope envV100 = CreateSignedReleasePayload(srcV100, "1.0.0", 100, trustedKey, "release-key-1");

            bool writeBlocked = false, deleteBlocked = false, renameBlocked = false;
            List<InstallTransactionState> statesV100 = [];

            InstallExecutionResult resV100 = manager.ExecuteSignedInstall(
                srcV100,
                envV100,
                healthCheck: svc =>
                {
                    Assert(svc.QuotedBinaryCommandLine.StartsWith('"') && svc.QuotedBinaryCommandLine.EndsWith("\" --service", StringComparison.Ordinal),
                        $"Service binary command line must be strictly quoted: {svc.QuotedBinaryCommandLine}");
                    Assert(svc.ScmDaclHardened && svc.ServiceAccount == @"NT AUTHORITY\LocalService",
                        "Service must use hardened SCM DACL and restricted LocalService account.");
                    return new HealthCheckOutcome(true, "v1.0.0 healthy");
                },
                onLockedFileCopyHook: (fullPath, relPath) =>
                {
                    if (!string.Equals(relPath, "NeonCat.SensorHost.exe", StringComparison.Ordinal))
                    {
                        return;
                    }
                    writeBlocked = AssertSharingViolation(() =>
                    {
                        using FileStream s = new(fullPath, FileMode.Open, FileAccess.Write, FileShare.ReadWrite);
                        s.WriteByte(0xAA);
                    });
                    deleteBlocked = AssertSharingViolation(() => File.Delete(fullPath));
                    renameBlocked = AssertSharingViolation(() => File.Move(fullPath, fullPath + ".swap", overwrite: true));
                },
                onStatePersistedObserver: state =>
                {
                    InstallTransactionRecord? disk = manager.ReadTransactionJournal();
                    Assert(disk is not null && disk.CurrentState == state, $"Journal mismatch at {state}.");
                    statesV100.Add(state);
                });

            InstallTransactionState[] expected7States =
            [
                InstallTransactionState.Verified,
                InstallTransactionState.Staged,
                InstallTransactionState.Installed,
                InstallTransactionState.ServiceStopped,
                InstallTransactionState.ServiceConfigurationSwitched,
                InstallTransactionState.HealthChecked,
                InstallTransactionState.Committed
            ];

            Assert(resV100.Succeeded, $"v1.0.0 install failed: {resV100.ErrorCode} - {resV100.ErrorDetail}");
            Assert(writeBlocked && deleteBlocked && renameBlocked, "Handle-locked TOCTOU write/delete/rename must all return Win32=32.");
            Assert(statesV100.SequenceEqual(expected7States), $"Unexpected state path: {string.Join(" -> ", statesV100)}");

            AddRemoveProgramsEntry? arp = manager.ReadAddRemoveProgramsEntry();
            Assert(arp is not null && arp.DisplayVersion == "1.0.0" && arp.QuotedUninstallCommand.StartsWith('"'),
                "Add/Remove Programs registration missing or unquoted.");

            using (NativeSecurityDescriptorBox sdBox = ScmServiceRegistrationHelper.BuildHardenedServiceSecurityDescriptor())
            {
                ServiceDaclAuditReport daclAudit = ScmServiceRegistrationHelper.AuditServiceSecurityDescriptor(sdBox);
                Assert(daclAudit.DaclProtected, "SCM service DACL must set SE_DACL_PROTECTED.");
                string authUsersSid = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null).Value;
                ServiceDaclAceAudit nonAdminAce = daclAudit.Aces.Single(a => a.SidString == authUsersSid);
                Assert(nonAdminAce.AccessMask == Win32InstallerInterop.ServiceReadOnlyAuditMask,
                    $"Non-admin SCM ACE expected 0x{Win32InstallerInterop.ServiceReadOnlyAuditMask:X8}, got 0x{nonAdminAce.AccessMask:X8}.");
                uint forbiddenScm = Win32InstallerInterop.ServiceChangeConfig | Win32InstallerInterop.ServiceStart |
                                    Win32InstallerInterop.ServiceStop | Win32InstallerInterop.Delete |
                                    Win32InstallerInterop.WriteDac | Win32InstallerInterop.WriteOwner;
                Assert((nonAdminAce.AccessMask & forbiddenScm) == 0, "Non-admin SCM ACE contains privileged bits.");
            }
            RecordPass("InitialInstallAndToctouHardening", $"3. v1.0.0 7-state install + TOCTOU lock (Win32=32) + quoted SCM path + hardened SCM DACL (0x{Win32InstallerInterop.ServiceReadOnlyAuditMask:X8}) + ARP entry.");

            // 4. Side-by-side upgrade v1.0.0 -> v1.1.0 preserving old version until Committed
            string v100Dir = manager.ReadCurrentRelease()!.VersionDirectory;
            string srcV110 = Path.Combine(workspaceRoot, "src-v1.1.0");
            SignedManifestEnvelope envV110 = CreateSignedReleasePayload(srcV110, "1.1.0", 110, trustedKey, "release-key-1");
            bool oldIntactAtHealthCheck = false;
            InstallExecutionResult resV110 = manager.ExecuteSignedInstall(
                srcV110,
                envV110,
                healthCheck: _ =>
                {
                    oldIntactAtHealthCheck = Directory.Exists(v100Dir);
                    return new HealthCheckOutcome(true, "v1.1.0 healthy");
                });
            Assert(resV110.Succeeded && oldIntactAtHealthCheck && !Directory.Exists(v100Dir),
                "Upgrade v1.0.0 -> v1.1.0 failed side-by-side retention/cleanup invariants.");
            RecordPass("SideBySideUpgrade", "4. Upgrade v1.0.0 -> v1.1.0 retained previous version through HealthChecked and pruned post-Committed.");

            // 5. NTFS directory junction reparse point rejection
            {
                string srcJunction = Path.Combine(workspaceRoot, "src-v1.1.1-junction");
                string outsideTarget = Path.Combine(workspaceRoot, "outside-target");
                Directory.CreateDirectory(srcJunction);
                Directory.CreateDirectory(outsideTarget);
                File.WriteAllText(Path.Combine(outsideTarget, "SensorHelper.dll"), "outside-bytes");
                HandleLockedFileAccess.CreateNtfsJunction(Path.Combine(srcJunction, "linked"), outsideTarget);
                File.WriteAllText(Path.Combine(srcJunction, "NeonCat.SensorHost.exe"), "exe-1.1.1");

                DeploymentManifest jManifest = new(
                    SchemaVersion: 1,
                    PackageId: "NeonCat.SensorHost",
                    Version: "1.1.1",
                    MonotonicVersion: 111,
                    RollbackPolicy: new RollbackPolicy(true, 100),
                    Files: [BuildEntry(srcJunction, "NeonCat.SensorHost.exe"), BuildEntry(srcJunction, @"linked\SensorHelper.dll")],
                    SignedAtUtc: DateTimeOffset.UtcNow.ToString("O"));
                SignedManifestEnvelope jEnv = SignedManifestCrypto.SignManifest(jManifest, trustedKey, "release-key-1");
                InstallExecutionResult jRes = manager.ExecuteSignedInstall(srcJunction, jEnv, _ => new HealthCheckOutcome(true, "ok"));
                Assert(!jRes.Succeeded && jRes.ErrorCode == "REPARSE_POINT_REJECTED",
                    $"Expected REPARSE_POINT_REJECTED, got {jRes.ErrorCode}.");
                RecordPass("NtfsJunctionRejected", "5. NTFS directory junction reparse point rejected (REPARSE_POINT_REJECTED).");
            }

            // 6. Anti-downgrade & replay rejection
            {
                string srcDown = Path.Combine(workspaceRoot, "src-v1.0.5");
                SignedManifestEnvelope downEnv = CreateSignedReleasePayload(srcDown, "1.0.5", 105, trustedKey, "release-key-1");
                InstallExecutionResult dRes = manager.ExecuteSignedInstall(srcDown, downEnv, _ => new HealthCheckOutcome(true, "ok"));
                InstallExecutionResult rRes = manager.ExecuteSignedInstall(srcV110, envV110, _ => new HealthCheckOutcome(true, "ok"));
                Assert(!dRes.Succeeded && dRes.ErrorCode == "DOWNGRADE_REJECTED", $"Expected DOWNGRADE_REJECTED, got {dRes.ErrorCode}.");
                Assert(!rRes.Succeeded && rRes.ErrorCode == "DOWNGRADE_REJECTED", $"Expected replay DOWNGRADE_REJECTED, got {rRes.ErrorCode}.");
                RecordPass("AntiDowngradeAndReplayRejected", "6. Downgrade (110 -> 105) and replay (110 -> 110) rejected.");
            }

            // 7. Failed HealthCheck on v1.2.0 triggers automatic rollback to verified v1.1.0
            {
                CurrentReleaseRecord preRb = manager.ReadCurrentRelease()!;
                string srcV120 = Path.Combine(workspaceRoot, "src-v1.2.0-bad");
                SignedManifestEnvelope envV120 = CreateSignedReleasePayload(srcV120, "1.2.0", 120, trustedKey, "release-key-1");

                InstallExecutionResult rbRes = manager.ExecuteSignedInstall(
                    srcV120,
                    envV120,
                    healthCheck: _ => new HealthCheckOutcome(false, "Simulated startup failure on v1.2.0"));

                Assert(!rbRes.Succeeded && rbRes.RolledBack && rbRes.ErrorCode == "HEALTH_CHECK_FAILED_ROLLED_BACK",
                    $"Expected automatic rollback, got Succeeded={rbRes.Succeeded}, RolledBack={rbRes.RolledBack}, Code={rbRes.ErrorCode}.");
                Assert(manager.ReadCurrentRelease()!.Version == "1.1.0", "Current release should remain v1.1.0.");
                Assert(manager.ReadServiceRegistration()!.ActiveVersion == "1.1.0" && manager.ReadServiceRegistration()!.RuntimeState == "Running",
                    "Service registration should be restored to v1.1.0 Running.");
                Assert(!Directory.Exists(Path.Combine(manager.VersionsRoot, "1.2.0-m120")),
                    "Failed v1.2.0 directory must be removed after rollback.");
                foreach (ManifestFileEntry f in preRb.Files)
                {
                    string restoredPath = Path.Combine(preRb.VersionDirectory, f.RelativePath);
                    Assert(string.Equals(SignedManifestCrypto.ComputeFileSha256Hex(restoredPath), f.Sha256Hex, StringComparison.Ordinal),
                        $"Restored file SHA-256 mismatch for {f.RelativePath}.");
                }
                RecordPass("AutomaticHealthCheckRollback", "7. Failed HealthCheck on v1.2.0 automatically rolled back to SHA-256 verified v1.1.0.");
            }

            // 8. Crash recovery from interrupted non-terminal journal
            {
                string orphanCandidateDir = Path.Combine(manager.VersionsRoot, "1.3.0-m130");
                Directory.CreateDirectory(orphanCandidateDir);
                File.WriteAllText(Path.Combine(orphanCandidateDir, "NeonCat.SensorHost.exe"), "interrupted-binary");

                InstallTransactionRecord interrupted = new(
                    TransactionId: "tx-interrupted",
                    PackageId: "NeonCat.SensorHost",
                    TargetVersion: "1.3.0",
                    TargetMonotonicVersion: 130,
                    PreviousVersion: "1.1.0",
                    PreviousMonotonicVersion: 110,
                    PreviousVersionDirectory: manager.ReadCurrentRelease()!.VersionDirectory,
                    TargetVersionDirectory: orphanCandidateDir,
                    CurrentState: InstallTransactionState.ServiceConfigurationSwitched,
                    FailureCode: null,
                    FailureDetail: null,
                    TransitionHistory:
                    [
                        new TransactionStateTransition(InstallTransactionState.ServiceConfigurationSwitched, DateTimeOffset.UtcNow.ToString("O"), "Simulated crash before HealthChecked")
                    ]);
                File.WriteAllBytes(manager.TransactionJournalPath,
                    JsonSerializer.SerializeToUtf8Bytes(interrupted, InstallJsonContext.Default.InstallTransactionRecord));

                InstallExecutionResult recRes = manager.RecoverInterruptedTransaction();
                Assert(recRes.RolledBack && !Directory.Exists(orphanCandidateDir),
                    "Interrupted transaction crash recovery did not cleanly restore previous release.");
                Assert(manager.ReadServiceRegistration()!.ActiveVersion == "1.1.0",
                    "Recovered service registration must point to v1.1.0.");
                RecordPass("InterruptedTransactionCrashRecovery", "8. Interrupted transaction crash recovery restored verified v1.1.0.");
            }

            // 9. Clean 3-state disable / re-enable / uninstall NEVER removing shared PawnIO
            {
                LifecycleActionResult disabled = manager.DisableSensorHost();
                Assert(disabled.Succeeded && disabled.ResultingState == SensorHostInstallLifecycleState.Disabled && disabled.PawnIoPreserved,
                    "DisableSensorHost failed or did not preserve PawnIO.");
                Assert(manager.ReadServiceRegistration()!.LifecycleState == SensorHostInstallLifecycleState.Disabled,
                    "Service registration should report Disabled.");

                LifecycleActionResult reenabled = manager.ReenableSensorHost();
                Assert(reenabled.Succeeded && reenabled.ResultingState == SensorHostInstallLifecycleState.Active && reenabled.PawnIoPreserved,
                    "ReenableSensorHost failed.");

                LifecycleActionResult uninstalled = manager.UninstallSensorHost();
                Assert(uninstalled.Succeeded &&
                       uninstalled.ResultingState == SensorHostInstallLifecycleState.Uninstalled &&
                       uninstalled.PawnIoDetected &&
                       uninstalled.PawnIoPreserved,
                    "UninstallSensorHost failed or did not preserve shared PawnIO.");
                Assert(manager.ReadServiceRegistration() is null && manager.ReadAddRemoveProgramsEntry() is null,
                    "Uninstall must remove service registration and Add/Remove Programs entry.");
                RecordPass("ThreeStateLifecyclePreservesPawnIo", "9. 3-state lifecycle (Active -> Disabled -> Active -> Uninstalled) verified; shared PawnIO preserved.");
            }

            if (jsonOutput)
            {
                var report = new InstallerSelfTestReport(
                    OverallPass: true,
                    PassedCount: checks.Count,
                    FailedCount: 0,
                    TotalCount: checks.Count,
                    Checks: checks);
                Console.WriteLine(JsonSerializer.Serialize(report, InstallJsonContext.Default.InstallerSelfTestReport));
            }
            else
            {
                Console.WriteLine("------------------------------------------------------------------------");
                Console.WriteLine($"SELF-TEST SUMMARY: {checks.Count}/{checks.Count} checks PASSED.");
            }

            return 0;
        }
        catch (Exception ex)
        {
            if (jsonOutput)
            {
                checks.Add(new InstallerSelfTestCheck("Failure", false, ex.Message));
                int passed = checks.Count(c => c.Passed);
                var report = new InstallerSelfTestReport(
                    OverallPass: false,
                    PassedCount: passed,
                    FailedCount: checks.Count - passed,
                    TotalCount: checks.Count,
                    Checks: checks);
                Console.WriteLine(JsonSerializer.Serialize(report, InstallJsonContext.Default.InstallerSelfTestReport));
            }
            else
            {
                Console.Error.WriteLine($"[FAIL] Self-test failed: {ex}");
            }

            return 1;
        }
        finally
        {
            CleanupWorkspace(workspaceRoot);
        }
    }

    public static SignedManifestEnvelope CreateSignedReleasePayload(
        string sourceDirectory,
        string version,
        long monotonicVersion,
        ECDsa signingKey,
        string keyId)
    {
        Directory.CreateDirectory(sourceDirectory);

        (string RelativePath, string Content)[] files =
        [
            ("NeonCat.SensorHost.exe", $"MZ-NEONCAT-SENSORHOST-EXE-V{version}-M{monotonicVersion}-" + new string('A', 4096)),
            ("NeonCat.SensorHost.dll", $"MZ-NEONCAT-SENSORHOST-DLL-V{version}-M{monotonicVersion}-" + new string('B', 8192)),
            ("NeonCat.SensorHost.deps.json", $$"""{"runtimeTarget":{"name":".NETCoreApp,Version=v10.0"},"version":"{{version}}"}"""),
            ("NeonCat.SensorHost.runtimeconfig.json", """{"runtimeOptions":{"tfm":"net10.0","framework":{"name":"Microsoft.NETCore.App","version":"10.0.0"}}}"""),
            ("SensorHelper.dll", $"MZ-SENSOR-HELPER-DLL-V{version}-M{monotonicVersion}-" + new string('P', 4096))
        ];

        List<ManifestFileEntry> entries = new(files.Length);
        foreach ((string relPath, string content) in files)
        {
            string fullPath = Path.Combine(sourceDirectory, relPath);
            string? dir = Path.GetDirectoryName(fullPath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }
            File.WriteAllText(fullPath, content, Encoding.UTF8);
            entries.Add(BuildEntry(sourceDirectory, relPath));
        }

        DeploymentManifest manifest = new(
            SchemaVersion: 1,
            PackageId: "NeonCat.SensorHost",
            Version: version,
            MonotonicVersion: monotonicVersion,
            RollbackPolicy: new RollbackPolicy(AllowControlledRollback: true, MinimumAllowedMonotonicVersion: 100),
            Files: entries,
            SignedAtUtc: DateTimeOffset.UtcNow.ToString("O"));

        return SignedManifestCrypto.SignManifest(manifest, signingKey, keyId);
    }

    public static ManifestFileEntry BuildEntry(string rootDir, string relativePath)
    {
        string fullPath = Path.Combine(rootDir, relativePath);
        FileInfo fi = new(fullPath);
        return new ManifestFileEntry(
            RelativePath: relativePath,
            SizeBytes: fi.Length,
            Sha256Hex: SignedManifestCrypto.ComputeFileSha256Hex(fullPath));
    }

    private static bool AssertSharingViolation(Action action)
    {
        try
        {
            action();
            return false;
        }
        catch (IOException ex)
        {
            int win32Code = ex.HResult & 0xFFFF;
            return win32Code == Win32InstallerInterop.ErrorSharingViolation;
        }
    }

    private static void CleanupWorkspace(string workspaceRoot)
    {
        if (!Directory.Exists(workspaceRoot))
        {
            return;
        }

        try
        {
            string junctionPath = Path.Combine(workspaceRoot, "src-v1.1.1-junction", "linked");
            if (Directory.Exists(junctionPath))
            {
                Directory.Delete(junctionPath, recursive: false);
            }
            Directory.Delete(workspaceRoot, recursive: true);
        }
        catch
        {
        }
    }

    private static void Assert([System.Diagnostics.CodeAnalysis.DoesNotReturnIf(false)] bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException($"ASSERTION FAILED: {message}");
        }
    }

    private sealed class StubPawnIoChecker(bool present) : IPawnIoPresenceChecker
    {
        public bool IsPawnIoPresent() => present;
    }
}
