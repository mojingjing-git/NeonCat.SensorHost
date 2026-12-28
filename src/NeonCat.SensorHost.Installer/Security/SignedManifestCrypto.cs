using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using NeonCat.SensorHost.Installer.Transactions;

namespace NeonCat.SensorHost.Installer.Security;

/// <summary>
/// Embedded ECDSA P-256 release verification public key (SubjectPublicKeyInfo DER).
/// </summary>
public static class EmbeddedReleaseTrustAnchor
{
    public const string DefaultKeyId = "neoncat-sensorhost-release-p256-v1";

    public const string DefaultPublicKeySpkiBase64 =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAdJqfnC5OkeTSCJxq1lxYULsxl52LWTrtABrm/qMchNj+l4865JnOdCR7KzTWb1zvIKJS0t7gbkNgKAxYtvo1Q==";

    private static readonly IReadOnlyDictionary<string, string> TrustedKeysSpkiBase64 =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [DefaultKeyId] = DefaultPublicKeySpkiBase64,
        };

    public static byte[] GetDefaultPublicKeySpki() =>
        Convert.FromBase64String(DefaultPublicKeySpkiBase64);

    public static bool TryGetPublicKeySpki(string? keyId, out byte[]? spkiBytes)
    {
        if (!string.IsNullOrWhiteSpace(keyId) &&
            TrustedKeysSpkiBase64.TryGetValue(keyId.Trim(), out string? base64))
        {
            spkiBytes = Convert.FromBase64String(base64);
            return true;
        }

        spkiBytes = null;
        return false;
    }

    public static bool IsEmbeddedTrustAnchor(ReadOnlySpan<byte> spki)
    {
        foreach (string base64 in TrustedKeysSpkiBase64.Values)
        {
            if (spki.SequenceEqual(Convert.FromBase64String(base64)))
            {
                return true;
            }
        }

        return false;
    }
}

public static class SignedManifestCrypto
{
    private static readonly byte[] DomainSeparator =
        Encoding.UTF8.GetBytes("NeonCat.SignedInstallManifest.v1\n");

    public static SignedManifestEnvelope SignManifest(
        DeploymentManifest manifest,
        ECDsa signingKey,
        string keyId)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(signingKey);

        byte[] payloadBytes = JsonSerializer.SerializeToUtf8Bytes(
            manifest,
            InstallJsonContext.Default.DeploymentManifest);

        byte[] dataToSign = BuildDomainSeparatedInput(payloadBytes);
        byte[] signature = signingKey.SignData(
            dataToSign,
            HashAlgorithmName.SHA256,
            DSASignatureFormat.Rfc3279DerSequence);

        return new SignedManifestEnvelope(
            Algorithm: "ECDSA-P256-SHA256",
            KeyId: keyId,
            PayloadBase64: Convert.ToBase64String(payloadBytes),
            SignatureBase64: Convert.ToBase64String(signature));
    }

    public static (bool Valid, DeploymentManifest? Manifest, string? ErrorCode) VerifyEnvelope(
        SignedManifestEnvelope? envelope,
        IReadOnlyDictionary<string, byte[]> trustAnchors)
    {
        ArgumentNullException.ThrowIfNull(trustAnchors);

        if (envelope is null ||
            string.IsNullOrWhiteSpace(envelope.Algorithm) ||
            string.IsNullOrWhiteSpace(envelope.KeyId) ||
            string.IsNullOrWhiteSpace(envelope.PayloadBase64) ||
            string.IsNullOrWhiteSpace(envelope.SignatureBase64))
        {
            return (false, null, "INVALID_ENVELOPE_FIELDS");
        }

        if (!trustAnchors.TryGetValue(envelope.KeyId.Trim(), out byte[]? matchedSpki))
        {
            return (false, null, "UNTRUSTED_KEY_ID");
        }

        return VerifyEnvelopeCore(envelope, matchedSpki);
    }

    public static (bool Valid, DeploymentManifest? Manifest, string? ErrorCode) VerifyEnvelope(
        SignedManifestEnvelope? envelope,
        ReadOnlySpan<byte> pinnedPublicKeySpki)
    {
        if (envelope is null ||
            string.IsNullOrWhiteSpace(envelope.Algorithm) ||
            string.IsNullOrWhiteSpace(envelope.KeyId) ||
            string.IsNullOrWhiteSpace(envelope.PayloadBase64) ||
            string.IsNullOrWhiteSpace(envelope.SignatureBase64))
        {
            return (false, null, "INVALID_ENVELOPE_FIELDS");
        }

        ReadOnlySpan<byte> effectiveSpki = pinnedPublicKeySpki;
        if (EmbeddedReleaseTrustAnchor.IsEmbeddedTrustAnchor(pinnedPublicKeySpki))
        {
            if (!EmbeddedReleaseTrustAnchor.TryGetPublicKeySpki(envelope.KeyId, out byte[]? resolvedSpki) || resolvedSpki is null)
            {
                return (false, null, "UNTRUSTED_KEY_ID");
            }

            effectiveSpki = resolvedSpki;
        }

        return VerifyEnvelopeCore(envelope, effectiveSpki);
    }

    private static (bool Valid, DeploymentManifest? Manifest, string? ErrorCode) VerifyEnvelopeCore(
        SignedManifestEnvelope envelope,
        ReadOnlySpan<byte> pinnedPublicKeySpki)
    {
        if (!string.Equals(envelope.Algorithm, "ECDSA-P256-SHA256", StringComparison.Ordinal))
        {
            return (false, null, "UNSUPPORTED_SIGNATURE_ALGORITHM");
        }

        byte[] payloadBytes;
        byte[] signatureBytes;
        try
        {
            payloadBytes = Convert.FromBase64String(envelope.PayloadBase64);
            signatureBytes = Convert.FromBase64String(envelope.SignatureBase64);
        }
        catch (FormatException)
        {
            return (false, null, "MALFORMED_ENVELOPE_BASE64");
        }

        using ECDsa verifier = ECDsa.Create();
        try
        {
            verifier.ImportSubjectPublicKeyInfo(pinnedPublicKeySpki, out _);
        }
        catch (CryptographicException)
        {
            return (false, null, "INVALID_PINNED_PUBLIC_KEY");
        }

        byte[] dataToVerify = BuildDomainSeparatedInput(payloadBytes);
        bool signatureValid = verifier.VerifyData(
            dataToVerify,
            signatureBytes,
            HashAlgorithmName.SHA256,
            DSASignatureFormat.Rfc3279DerSequence);

        if (!signatureValid)
        {
            return (false, null, "UNTRUSTED_OR_INVALID_SIGNATURE");
        }

        DeploymentManifest? manifest;
        try
        {
            manifest = JsonSerializer.Deserialize(
                payloadBytes,
                InstallJsonContext.Default.DeploymentManifest);
        }
        catch (JsonException)
        {
            return (false, null, "MALFORMED_MANIFEST_JSON");
        }

        if (manifest is null ||
            manifest.SchemaVersion != 1 ||
            string.IsNullOrWhiteSpace(manifest.PackageId) ||
            string.IsNullOrWhiteSpace(manifest.Version) ||
            manifest.MonotonicVersion <= 0 ||
            manifest.RollbackPolicy is null ||
            manifest.Files is null ||
            manifest.Files.Count == 0 ||
            string.IsNullOrWhiteSpace(manifest.SignedAtUtc))
        {
            return (false, null, "INVALID_MANIFEST_SCHEMA");
        }

        foreach (ManifestFileEntry f in manifest.Files)
        {
            if (f is null ||
                string.IsNullOrWhiteSpace(f.RelativePath) ||
                f.SizeBytes < 0 ||
                string.IsNullOrWhiteSpace(f.Sha256Hex) ||
                f.Sha256Hex.Length != 64)
            {
                return (false, null, "INVALID_MANIFEST_SCHEMA");
            }
        }

        return (true, manifest, null);
    }

    public static string ComputeFileSha256Hex(string filePath)
    {
        using FileStream fs = new(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        byte[] hash = SHA256.HashData(fs);
        return Convert.ToHexStringLower(hash);
    }

    public static (SignedManifestEnvelope Envelope, DeploymentManifest Manifest) CreateSignedManifestForDirectory(
        string sourceDirectory,
        ECDsa signingKey,
        string version,
        long monotonicVersion,
        string? keyId = null,
        string? excludeFullPath = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceDirectory);
        ArgumentNullException.ThrowIfNull(signingKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(version);
        if (monotonicVersion <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(monotonicVersion), "Monotonic version must be positive.");
        }

        string fullSourceDir = Path.GetFullPath(sourceDirectory);
        if (!Directory.Exists(fullSourceDir))
        {
            throw new DirectoryNotFoundException($"Source directory not found: '{fullSourceDir}'.");
        }

        string? normalizedExclude = string.IsNullOrWhiteSpace(excludeFullPath)
            ? null
            : Path.GetFullPath(excludeFullPath);

        List<ManifestFileEntry> entries = [];
        string[] allFiles = Directory.GetFiles(fullSourceDir, "*", SearchOption.AllDirectories);
        Array.Sort(allFiles, StringComparer.OrdinalIgnoreCase);

        foreach (string file in allFiles)
        {
            string fullFile = Path.GetFullPath(file);
            if (normalizedExclude is not null &&
                string.Equals(fullFile, normalizedExclude, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string relPath = Path.GetRelativePath(fullSourceDir, fullFile).Replace('/', '\\');
            string validatedPath = HandleLockedFileAccess.ValidateAndCheckAncestorDirectories(fullSourceDir, relPath);
            using Microsoft.Win32.SafeHandles.SafeFileHandle lockedHandle = HandleLockedFileAccess.OpenLockedSourceFile(validatedPath, fullSourceDir);
            using FileStream stream = new(lockedHandle, FileAccess.Read, bufferSize: 64 * 1024, isAsync: false);
            (long byteCount, byte[] digest) = HandleLockedFileAccess.HashLockedStreamFromStart(stream);

            entries.Add(new ManifestFileEntry(
                RelativePath: relPath,
                SizeBytes: byteCount,
                Sha256Hex: Convert.ToHexStringLower(digest)));
        }

        entries.Sort(static (a, b) => StringComparer.Ordinal.Compare(a.RelativePath, b.RelativePath));
        if (entries.Count == 0)
        {
            throw new InvalidOperationException($"Source directory '{fullSourceDir}' contains no files to sign.");
        }

        DeploymentManifest manifest = new(
            SchemaVersion: 1,
            PackageId: "NeonCat.SensorHost",
            Version: version.Trim(),
            MonotonicVersion: monotonicVersion,
            RollbackPolicy: new RollbackPolicy(
                AllowControlledRollback: true,
                MinimumAllowedMonotonicVersion: monotonicVersion),
            Files: entries,
            SignedAtUtc: DateTimeOffset.UtcNow.ToString("O"));

        SignedManifestEnvelope envelope = SignManifest(
            manifest,
            signingKey,
            string.IsNullOrWhiteSpace(keyId) ? EmbeddedReleaseTrustAnchor.DefaultKeyId : keyId.Trim());

        return (envelope, manifest);
    }

    internal static List<(ManifestFileEntry Entry, string FullSourcePath, FileStream LockedStream)> OpenAndVerifyLockedSourceInventory(
        string sourceDirectory,
        DeploymentManifest manifest,
        string? manifestFilePath = null) =>
        OpenAndVerifyLockedInventory(sourceDirectory, manifest.Files, manifestFilePath);

    internal static List<(ManifestFileEntry Entry, string FullSourcePath, FileStream LockedStream)> OpenAndVerifyLockedInventory(
        string sourceDirectory,
        IReadOnlyList<ManifestFileEntry> files,
        string? manifestFilePath = null)
    {
        string fullSourceDir = Path.GetFullPath(sourceDirectory);
        if (!Directory.Exists(fullSourceDir))
        {
            throw new SecurityRejectionException("SOURCE_DIRECTORY_NOT_FOUND", $"Source directory not found: '{fullSourceDir}'.");
        }

        string? normalizedExclude = null;
        if (!string.IsNullOrWhiteSpace(manifestFilePath))
        {
            string fullManifest = Path.GetFullPath(manifestFilePath);
            string rootPrefix = fullSourceDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
            if (fullManifest.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase))
            {
                normalizedExclude = fullManifest;
            }
        }

        // 1. Traverse directory tree checking every directory BEFORE descending to reject reparse points
        //    and detect any extra unsigned files present alongside signed payload files.
        HashSet<string> expectedRelPaths = new(StringComparer.OrdinalIgnoreCase);
        foreach (ManifestFileEntry entry in files)
        {
            string normalizedRel = entry.RelativePath.Replace('/', '\\');
            if (!expectedRelPaths.Add(normalizedRel))
            {
                throw new SecurityRejectionException("DUPLICATE_MANIFEST_ENTRY", $"Duplicate manifest entry '{entry.RelativePath}'.");
            }
        }

        List<string> discoveredFiles = [];
        CollectRegularFilesSafely(fullSourceDir, fullSourceDir, normalizedExclude, discoveredFiles);
        foreach (string discoveredFull in discoveredFiles)
        {
            string rel = Path.GetRelativePath(fullSourceDir, discoveredFull).Replace('/', '\\');
            if (!expectedRelPaths.Contains(rel))
            {
                throw new SecurityRejectionException(
                    "EXTRA_UNSIGNED_FILE",
                    $"Source directory contains unsigned file not present in manifest: '{rel}'.");
            }
        }

        // 2. Open every declared manifest entry with FILE_SHARE_READ lock and verify exact size + SHA-256.
        List<(ManifestFileEntry Entry, string FullSourcePath, FileStream LockedStream)> lockedFiles = new(files.Count);
        try
        {
            foreach (ManifestFileEntry entry in files)
            {
                string validatedPath = HandleLockedFileAccess.ValidateAndCheckAncestorDirectories(fullSourceDir, entry.RelativePath);
                SafeFileHandle lockedHandle = HandleLockedFileAccess.OpenLockedSourceFile(validatedPath, fullSourceDir);
                FileStream lockedStream = new(lockedHandle, FileAccess.Read, bufferSize: 64 * 1024, isAsync: false);
                lockedFiles.Add((entry, validatedPath, lockedStream));

                (long actualSize, byte[] actualHash) = HandleLockedFileAccess.HashLockedStreamFromStart(lockedStream);
                if (actualSize != entry.SizeBytes)
                {
                    throw new SecurityRejectionException(
                        "PAYLOAD_SIZE_MISMATCH",
                        $"Payload '{entry.RelativePath}' size mismatch: expected {entry.SizeBytes}, got {actualSize}.");
                }

                byte[] expectedHash;
                try
                {
                    expectedHash = Convert.FromHexString(entry.Sha256Hex);
                }
                catch (FormatException ex)
                {
                    throw new SecurityRejectionException("MALFORMED_MANIFEST_HASH", ex.Message);
                }

                if (!CryptographicOperations.FixedTimeEquals(actualHash, expectedHash))
                {
                    throw new SecurityRejectionException(
                        "PAYLOAD_HASH_MISMATCH",
                        $"Payload '{entry.RelativePath}' SHA-256 mismatch.");
                }
            }

            return lockedFiles;
        }
        catch
        {
            foreach ((_, _, FileStream s) in lockedFiles)
            {
                s.Dispose();
            }
            throw;
        }
    }

    private static void CollectRegularFilesSafely(
        string rootDir,
        string currentDir,
        string? normalizedExcludeFile,
        List<string> results)
    {
        HandleLockedFileAccess.EnsureDirectoryNotReparsePoint(currentDir);

        foreach (string file in Directory.GetFiles(currentDir))
        {
            string fullFile = Path.GetFullPath(file);
            if (normalizedExcludeFile is not null &&
                string.Equals(fullFile, normalizedExcludeFile, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            FileAttributes attrs = File.GetAttributes(fullFile);
            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                throw new SecurityRejectionException(
                    "REPARSE_POINT_REJECTED",
                    $"Rejected file reparse point/symlink at '{fullFile}' (Attributes=0x{(uint)attrs:X8}).");
            }

            results.Add(fullFile);
        }

        foreach (string subDir in Directory.GetDirectories(currentDir))
        {
            HandleLockedFileAccess.EnsureDirectoryNotReparsePoint(subDir);
            CollectRegularFilesSafely(rootDir, subDir, normalizedExcludeFile, results);
        }
    }

    public static (bool Valid, DeploymentManifest? Manifest, string? ErrorCode, string? ErrorDetail) VerifyEnvelopeAndSource(
        SignedManifestEnvelope envelope,
        ReadOnlySpan<byte> pinnedPublicKeySpki,
        string? sourceDirectory = null,
        string? manifestFilePath = null)
    {
        (bool sigValid, DeploymentManifest? manifest, string? sigErr) = VerifyEnvelope(envelope, pinnedPublicKeySpki);
        if (!sigValid || manifest is null)
        {
            return (false, null, sigErr ?? "SIGNATURE_VERIFICATION_FAILED", "ECDSA P-256 signature or manifest schema verification failed.");
        }

        if (string.IsNullOrWhiteSpace(sourceDirectory))
        {
            return (true, manifest, null, null);
        }

        try
        {
            List<(ManifestFileEntry Entry, string FullSourcePath, FileStream LockedStream)> lockedFiles =
                OpenAndVerifyLockedSourceInventory(sourceDirectory, manifest, manifestFilePath);
            foreach ((_, _, FileStream s) in lockedFiles)
            {
                s.Dispose();
            }
        }
        catch (SecurityRejectionException ex)
        {
            return (false, manifest, ex.ErrorCode, ex.Message);
        }
        catch (FormatException ex)
        {
            return (false, manifest, "MALFORMED_MANIFEST_HASH", ex.Message);
        }

        return (true, manifest, null, null);
    }

    public static ECDsa LoadSigningKeyFromPemFile(string keyPemPath) =>
        LoadSigningKeyFromPemFile(keyPemPath, passphraseOverride: null);

    internal static ECDsa LoadSigningKeyFromPemFile(string keyPemPath, string? passphraseOverride)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyPemPath);
        string pem = File.ReadAllText(keyPemPath);
        ECDsa ecdsa = ECDsa.Create();
        try
        {
            if (pem.Contains("-----BEGIN ENCRYPTED PRIVATE KEY-----", StringComparison.Ordinal))
            {
                string? passphrase = passphraseOverride ?? Environment.GetEnvironmentVariable("NEONCAT_SIGNING_KEY_PASSPHRASE");
                if (string.IsNullOrEmpty(passphrase))
                {
                    throw new CryptographicException(
                        $"Signing key '{keyPemPath}' is encrypted; set NEONCAT_SIGNING_KEY_PASSPHRASE environment variable.");
                }

                ecdsa.ImportFromEncryptedPem(pem, passphrase);
            }
            else
            {
                ecdsa.ImportFromPem(pem);
            }

            if (ecdsa.KeySize != 256)
            {
                throw new CryptographicException($"Expected ECDSA P-256 (256-bit) key, got {ecdsa.KeySize}-bit key.");
            }
            return ecdsa;
        }
        catch
        {
            ecdsa.Dispose();
            throw;
        }
    }

    private static byte[] BuildDomainSeparatedInput(byte[] payloadBytes)
    {
        byte[] combined = new byte[DomainSeparator.Length + payloadBytes.Length];
        Buffer.BlockCopy(DomainSeparator, 0, combined, 0, DomainSeparator.Length);
        Buffer.BlockCopy(payloadBytes, 0, combined, DomainSeparator.Length, payloadBytes.Length);
        return combined;
    }
}
