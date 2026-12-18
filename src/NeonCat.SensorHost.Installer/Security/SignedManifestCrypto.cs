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
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqOQclnM5LSVA8wuTnTueIhwW+oUKqMoJeYIq+Z9VYxMuH1Xe7eDbUq6zRwUbYGlOFwyUP/O4L5rpRbuFB4Bc6Q==";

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

    private static byte[] BuildDomainSeparatedInput(byte[] payloadBytes)
    {
        byte[] combined = new byte[DomainSeparator.Length + payloadBytes.Length];
        Buffer.BlockCopy(DomainSeparator, 0, combined, 0, DomainSeparator.Length);
        Buffer.BlockCopy(payloadBytes, 0, combined, DomainSeparator.Length, payloadBytes.Length);
        return combined;
    }
}
