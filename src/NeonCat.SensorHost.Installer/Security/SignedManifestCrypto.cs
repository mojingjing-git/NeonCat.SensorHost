using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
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

    public static byte[] GetDefaultPublicKeySpki() =>
        Convert.FromBase64String(DefaultPublicKeySpkiBase64);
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

        if (manifest is null || manifest.SchemaVersion != 1 || manifest.Files.Count == 0)
        {
            return (false, null, "INVALID_MANIFEST_SCHEMA");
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
            using Microsoft.Win32.SafeHandles.SafeFileHandle lockedHandle = HandleLockedFileAccess.OpenLockedSourceFile(validatedPath);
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

    public static (bool Valid, DeploymentManifest? Manifest, string? ErrorCode, string? ErrorDetail) VerifyEnvelopeAndSource(
        SignedManifestEnvelope envelope,
        ReadOnlySpan<byte> pinnedPublicKeySpki,
        string? sourceDirectory = null)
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

        string fullSourceDir = Path.GetFullPath(sourceDirectory);
        if (!Directory.Exists(fullSourceDir))
        {
            return (false, manifest, "SOURCE_DIRECTORY_NOT_FOUND", $"Source directory not found: '{fullSourceDir}'.");
        }

        try
        {
            foreach (ManifestFileEntry entry in manifest.Files)
            {
                string validatedPath = HandleLockedFileAccess.ValidateAndCheckAncestorDirectories(fullSourceDir, entry.RelativePath);
                using Microsoft.Win32.SafeHandles.SafeFileHandle lockedHandle = HandleLockedFileAccess.OpenLockedSourceFile(validatedPath);
                using FileStream stream = new(lockedHandle, FileAccess.Read, bufferSize: 64 * 1024, isAsync: false);
                (long actualSize, byte[] actualHash) = HandleLockedFileAccess.HashLockedStreamFromStart(stream);

                if (actualSize != entry.SizeBytes)
                {
                    return (false, manifest, "PAYLOAD_SIZE_MISMATCH",
                        $"Payload '{entry.RelativePath}' size mismatch: expected {entry.SizeBytes}, got {actualSize}.");
                }

                byte[] expectedHash = Convert.FromHexString(entry.Sha256Hex);
                if (!CryptographicOperations.FixedTimeEquals(actualHash, expectedHash))
                {
                    return (false, manifest, "PAYLOAD_HASH_MISMATCH",
                        $"Payload '{entry.RelativePath}' SHA-256 mismatch.");
                }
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

    public static ECDsa LoadSigningKeyFromPemFile(string keyPemPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyPemPath);
        string pem = File.ReadAllText(keyPemPath);
        ECDsa ecdsa = ECDsa.Create();
        try
        {
            ecdsa.ImportFromPem(pem);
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
