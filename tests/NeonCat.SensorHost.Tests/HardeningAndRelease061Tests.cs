using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using NeonCat.SensorHost.Installer.Security;
using NeonCat.SensorHost.Installer.Transactions;
using NeonCat.SensorHost.Security;
using Xunit;
using InstallerProgram = NeonCat.SensorHost.Installer.Program;
using SensorHostProgram = NeonCat.SensorHost.Program;

namespace NeonCat.SensorHost.Tests;

public sealed partial class HardeningAndRelease061Tests
{
    [LibraryImport("kernel32.dll", EntryPoint = "CreateHardLinkW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateHardLink(string lpFileName, string lpExistingFileName, nint lpSecurityAttributes);

    [Fact]
    [Trait("Gate", "Critical")]
    [Trait("GateId", "sensorhost.version.release_061")]
    public void SensorHostProgram_ResolveHostVersion_Returns061()
    {
        Assert.Equal("0.6.1", SensorHostProgram.ResolveHostVersion());
    }

    [Fact]
    public void CrashLogDirectory_ResolvesServiceStateLogs_AndExcludesProgramData()
    {
        string versionDir = @"C:\Program Files\NeonCat.SensorHost\versions\0.6.1-m2026122801";
        string serviceLogs = SensorHostProgram.ResolveCrashLogDirectory(
            serviceModeOverride: true,
            baseDirectoryOverride: versionDir);
        Assert.Equal(@"C:\Program Files\NeonCat.SensorHost\state\Logs", serviceLogs);
        Assert.DoesNotContain("ProgramData", serviceLogs, StringComparison.OrdinalIgnoreCase);

        string consoleLogs = SensorHostProgram.ResolveCrashLogDirectory(serviceModeOverride: false);
        string expectedConsoleLogs = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "NeonCat", "SensorHost", "Logs");
        Assert.Equal(expectedConsoleLogs, consoleLogs);
        Assert.DoesNotContain("ProgramData", consoleLogs, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void CrashLogFileGuard_RejectsHardlinkedTarget_HardlinkedArchive_AndJunctionDirectory()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"NeonCat.Tests.CrashGuard.{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);

        try
        {
            // 1. Hardlinked crash-sensorhost.log MUST be rejected (NumberOfLinks > 1)
            string hardlinkDir = Path.Combine(workspace, "hardlink-logs");
            Directory.CreateDirectory(hardlinkDir);
            string decoyTarget = Path.Combine(workspace, "protected-target.txt");
            File.WriteAllText(decoyTarget, "ORIGINAL-PROTECTED-CONTENT");
            string linkedLog = Path.Combine(hardlinkDir, CrashLogFileGuard.CrashLogFileName);
            Assert.True(CreateHardLink(linkedLog, decoyTarget, nint.Zero));

            Assert.Throws<IOException>(() =>
                CrashLogFileGuard.WriteCrashLogEntry(hardlinkDir, "fault", requirePrivilegedOwner: false, maxCrashLogBytes: 512 * 1024));
            Assert.Null(SensorHostProgram.WriteCrashLog("UnitTest", "fault", isTerminating: false, logDirectoryOverride: hardlinkDir));
            Assert.Equal("ORIGINAL-PROTECTED-CONTENT", File.ReadAllText(decoyTarget));

            // 2. Hardlinked rotation archive (.1) MUST be rejected before deleting/moving
            string rotateDir = Path.Combine(workspace, "rotate-hardlink-logs");
            Directory.CreateDirectory(rotateDir);
            string activeLog = Path.Combine(rotateDir, CrashLogFileGuard.CrashLogFileName);
            File.WriteAllText(activeLog, new string('A', 2048));
            string archiveDecoy = Path.Combine(workspace, "archive-target.txt");
            File.WriteAllText(archiveDecoy, "DO-NOT-DELETE");
            Assert.True(CreateHardLink(activeLog + ".1", archiveDecoy, nint.Zero));

            Assert.Throws<IOException>(() =>
                CrashLogFileGuard.WriteCrashLogEntry(rotateDir, "trigger-rotate", requirePrivilegedOwner: false, maxCrashLogBytes: 1024));
            Assert.True(File.Exists(archiveDecoy));

            // 3. Directory junction reparse point in log path MUST be rejected
            string outsideDir = Path.Combine(workspace, "outside-target");
            Directory.CreateDirectory(outsideDir);
            string junctionParent = Path.Combine(workspace, "junction-parent");
            Directory.CreateDirectory(junctionParent);
            string junctionDir = Path.Combine(junctionParent, "Logs");
            HandleLockedFileAccess.CreateNtfsJunction(junctionDir, outsideDir);

            Assert.Throws<IOException>(() =>
                CrashLogFileGuard.WriteCrashLogEntry(junctionDir, "junction-fault", requirePrivilegedOwner: false, maxCrashLogBytes: 512 * 1024));
            Assert.Empty(Directory.GetFiles(outsideDir));
        }
        finally
        {
            CleanupWithJunctions(workspace);
        }
    }

    [Fact]
    public void SignedManifestCrypto_LoadsEncryptedPemViaEnvVar_AndEnforcesMultiKeyTrustAnchor()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"NeonCat.Tests.EncPem.{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);
        const string envVar = "NEONCAT_SIGNING_KEY_PASSPHRASE";
        string? priorEnv = Environment.GetEnvironmentVariable(envVar);

        try
        {
            using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string encryptedPem = ecdsa.ExportEncryptedPkcs8PrivateKeyPem(
                "correct-horse-battery-staple",
                new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, iterationCount: 100_000));
            string pemPath = Path.Combine(workspace, "encrypted-key.pem");
            File.WriteAllText(pemPath, encryptedPem, Encoding.UTF8);

            // Missing passphrase -> clear error
            Environment.SetEnvironmentVariable(envVar, null);
            Assert.Throws<CryptographicException>(() => SignedManifestCrypto.LoadSigningKeyFromPemFile(pemPath));

            // Passphrase supplied via env var -> loads matching P-256 key
            Environment.SetEnvironmentVariable(envVar, "correct-horse-battery-staple");
            using ECDsa loaded = SignedManifestCrypto.LoadSigningKeyFromPemFile(pemPath);
            Assert.Equal(ecdsa.ExportSubjectPublicKeyInfo(), loaded.ExportSubjectPublicKeyInfo());

            // Multi-key trust anchor dictionary validates KeyId -> SPKI mapping and rejects unknown KeyId
            using ECDsa keyV1 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using ECDsa keyV2 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            Dictionary<string, byte[]> trustAnchors = new(StringComparer.Ordinal)
            {
                ["release-v1"] = keyV1.ExportSubjectPublicKeyInfo(),
                ["release-v2"] = keyV2.ExportSubjectPublicKeyInfo(),
            };

            string srcDir = Path.Combine(workspace, "src");
            Directory.CreateDirectory(srcDir);
            File.WriteAllText(Path.Combine(srcDir, "NeonCat.SensorHost.exe"), "payload");

            (SignedManifestEnvelope envV2, _) = SignedManifestCrypto.CreateSignedManifestForDirectory(
                srcDir, keyV2, "0.6.1", 10, keyId: "release-v2");
            (bool okV2, _, string? errV2) = SignedManifestCrypto.VerifyEnvelope(envV2, trustAnchors);
            Assert.True(okV2);
            Assert.Null(errV2);

            SignedManifestEnvelope unknownKeyIdEnv = envV2 with { KeyId = "unknown-key-id" };
            (bool okUnknown, _, string? errUnknown) = SignedManifestCrypto.VerifyEnvelope(unknownKeyIdEnv, trustAnchors);
            Assert.False(okUnknown);
            Assert.Equal("UNTRUSTED_KEY_ID", errUnknown);

            // Embedded trust anchor rejects unknown KeyId even if checked against default SPKI
            (bool okEmbeddedUnknown, _, string? errEmbeddedUnknown) = SignedManifestCrypto.VerifyEnvelope(
                unknownKeyIdEnv,
                EmbeddedReleaseTrustAnchor.GetDefaultPublicKeySpki());
            Assert.False(okEmbeddedUnknown);
            Assert.Equal("UNTRUSTED_KEY_ID", errEmbeddedUnknown);
        }
        finally
        {
            Environment.SetEnvironmentVariable(envVar, priorEnv);
            if (Directory.Exists(workspace))
            {
                Directory.Delete(workspace, recursive: true);
            }
        }
    }

    [Fact]
    public void InstallTransactionManager_VerifyDirectoryMatchesManifest_RejectsExtraFilesAndReparsePoints_AndValidatesProgramFilesRoot()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"NeonCat.Tests.InstallGuard.{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);

        try
        {
            // 1. Live SCM --install-root validation requires strictly under %ProgramFiles%
            string programFiles = @"C:\Program Files";
            Assert.Throws<SecurityRejectionException>(() =>
                InstallSecurityAndAclValidator.ValidateProgramFilesInstallRoot(@"C:\Temp\NeonCat.SensorHost", programFiles));
            Assert.Throws<SecurityRejectionException>(() =>
                InstallSecurityAndAclValidator.ValidateProgramFilesInstallRoot(@"C:\Program Files", programFiles));
            Assert.Throws<SecurityRejectionException>(() =>
                InstallSecurityAndAclValidator.ValidateProgramFilesInstallRoot(@"C:\Program Files (Evil)\NeonCat.SensorHost", programFiles));
            InstallSecurityAndAclValidator.ValidateProgramFilesInstallRoot(@"C:\Program Files\NeonCat.SensorHost", programFiles);

            // 2. VerifyDirectoryMatchesManifest rejects extra unmanifested files & directory junctions
            string verDir = Path.Combine(workspace, "versions", "0.6.1-m1");
            Directory.CreateDirectory(verDir);
            string exePath = Path.Combine(verDir, "NeonCat.SensorHost.exe");
            File.WriteAllText(exePath, "valid-exe");
            ManifestFileEntry[] manifestFiles = [InstallerSelfTestRunner.BuildEntry(verDir, "NeonCat.SensorHost.exe")];

            InstallSecurityAndAclValidator.VerifyDirectoryMatchesManifest(verDir, manifestFiles);

            string extraFile = Path.Combine(verDir, "rogue.dll");
            File.WriteAllText(extraFile, "extra-unsigned");
            SecurityRejectionException extraEx = Assert.Throws<SecurityRejectionException>(() =>
                InstallSecurityAndAclValidator.VerifyDirectoryMatchesManifest(verDir, manifestFiles));
            Assert.Equal("EXTRA_UNSIGNED_FILE", extraEx.ErrorCode);
            File.Delete(extraFile);

            string outsideDir = Path.Combine(workspace, "outside");
            Directory.CreateDirectory(outsideDir);
            HandleLockedFileAccess.CreateNtfsJunction(Path.Combine(verDir, "evil-link"), outsideDir);
            SecurityRejectionException junctionEx = Assert.Throws<SecurityRejectionException>(() =>
                InstallSecurityAndAclValidator.VerifyDirectoryMatchesManifest(verDir, manifestFiles));
            Assert.Equal("REPARSE_POINT_REJECTED", junctionEx.ErrorCode);

            // 3. --status remains strictly read-only and does not create missing installRoot
            string nonexistentRoot = Path.Combine(workspace, "status-nonexistent-root");
            int statusExit = InstallerProgram.Main(["--status", "--install-root", nonexistentRoot]);
            Assert.Equal(0, statusExit);
            Assert.False(Directory.Exists(nonexistentRoot));
        }
        finally
        {
            CleanupWithJunctions(workspace);
        }
    }

    private static void CleanupWithJunctions(string root)
    {
        if (!Directory.Exists(root))
        {
            return;
        }

        try
        {
            foreach (string dir in Directory.EnumerateDirectories(root, "*", SearchOption.AllDirectories))
            {
                try
                {
                    if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0)
                    {
                        Directory.Delete(dir, recursive: false);
                    }
                }
                catch
                {
                }
            }

            Directory.Delete(root, recursive: true);
        }
        catch
        {
        }
    }
}
