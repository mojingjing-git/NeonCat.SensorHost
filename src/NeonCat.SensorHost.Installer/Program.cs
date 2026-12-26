using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using NeonCat.SensorHost.Installer.Security;
using NeonCat.SensorHost.Installer.Transactions;

namespace NeonCat.SensorHost.Installer;

public static class Program
{
    internal sealed record ParsedCliOptions(
        string InstallRoot,
        string? SourceDir,
        string? ManifestPath,
        ServiceAccountMode? AccountMode,
        bool DoInstall,
        bool DoDisable,
        bool DoEnable,
        bool DoUninstall,
        bool DoRecover,
        bool DoStatus,
        bool? EnableEtwFps,
        bool DoSignManifest = false,
        bool DoVerifyManifest = false,
        string? KeyPath = null,
        string? OutputPath = null,
        string? Version = null,
        long? MonotonicVersion = null,
        string? KeyId = null);

    internal static bool TryParseCliArguments(
        string[] args,
        out ParsedCliOptions? options,
        out string? errorMessage)
    {
        string installRoot = ScmServiceRegistrationHelper.GetDefaultProgramFilesInstallRoot();
        string? sourceDir = null;
        string? manifestPath = null;
        ServiceAccountMode? accountMode = null;
        bool doInstall = false;
        bool doDisable = false;
        bool doEnable = false;
        bool doUninstall = false;
        bool doRecover = false;
        bool doStatus = false;
        bool? enableEtwFps = null;
        bool doSignManifest = false;
        bool doVerifyManifest = false;
        string? keyPath = null;
        string? outputPath = null;
        string? version = null;
        long? monotonicVersion = null;
        string? keyId = null;

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--install":
                    doInstall = true;
                    break;
                case "--disable":
                    doDisable = true;
                    break;
                case "--enable":
                    doEnable = true;
                    break;
                case "--uninstall":
                    doUninstall = true;
                    break;
                case "--recover":
                    doRecover = true;
                    break;
                case "--status":
                    doStatus = true;
                    break;
                case "--sign-manifest":
                    doSignManifest = true;
                    break;
                case "--verify-manifest":
                    doVerifyManifest = true;
                    break;
                case "--enable-etw-fps":
                    enableEtwFps = true;
                    break;
                case "--disable-etw-fps":
                    enableEtwFps = false;
                    break;
                case "--install-root":
                    if (i + 1 >= args.Length) { options = null; errorMessage = "Missing value for --install-root."; return false; }
                    installRoot = args[++i];
                    break;
                case "--source":
                    if (i + 1 >= args.Length) { options = null; errorMessage = "Missing value for --source."; return false; }
                    sourceDir = args[++i];
                    break;
                case "--manifest":
                    if (i + 1 >= args.Length) { options = null; errorMessage = "Missing value for --manifest."; return false; }
                    manifestPath = args[++i];
                    break;
                case "--key":
                    if (i + 1 >= args.Length) { options = null; errorMessage = "Missing value for --key."; return false; }
                    keyPath = args[++i];
                    break;
                case "--out":
                    if (i + 1 >= args.Length) { options = null; errorMessage = "Missing value for --out."; return false; }
                    outputPath = args[++i];
                    break;
                case "--version":
                    if (i + 1 >= args.Length) { options = null; errorMessage = "Missing value for --version."; return false; }
                    version = args[++i];
                    break;
                case "--monotonic":
                    if (i + 1 >= args.Length ||
                        !long.TryParse(args[++i], NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsedMonotonic) ||
                        parsedMonotonic <= 0)
                    {
                        options = null;
                        errorMessage = "Invalid or missing positive integer value for --monotonic.";
                        return false;
                    }
                    monotonicVersion = parsedMonotonic;
                    break;
                case "--key-id":
                    if (i + 1 >= args.Length) { options = null; errorMessage = "Missing value for --key-id."; return false; }
                    keyId = args[++i];
                    break;
                case "--account":
                    if (i + 1 >= args.Length) { options = null; errorMessage = "Missing value for --account."; return false; }
                    string acct = args[++i];
                    if (string.Equals(acct, "LocalSystem", StringComparison.OrdinalIgnoreCase))
                    {
                        accountMode = ServiceAccountMode.LocalSystemWithServiceSid;
                    }
                    else if (string.Equals(acct, "LocalService", StringComparison.OrdinalIgnoreCase))
                    {
                        accountMode = ServiceAccountMode.RestrictedLocalService;
                    }
                    else
                    {
                        options = null;
                        errorMessage = $"Invalid value '{acct}' for --account. Expected 'LocalSystem' or 'LocalService'.";
                        return false;
                    }
                    break;
                default:
                    options = null;
                    errorMessage = $"Unknown argument: {args[i]}";
                    return false;
            }
        }

        options = new ParsedCliOptions(
            installRoot,
            sourceDir,
            manifestPath,
            accountMode,
            doInstall,
            doDisable,
            doEnable,
            doUninstall,
            doRecover,
            doStatus,
            enableEtwFps,
            doSignManifest,
            doVerifyManifest,
            keyPath,
            outputPath,
            version,
            monotonicVersion,
            keyId);
        errorMessage = null;
        return true;
    }

    public static int Main(string[] args)
    {
        try
        {
            return RunMain(args);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Unhandled installer error: {ex.Message}");
            return 1;
        }
    }

    private static int RunMain(string[] args)
    {
        if (args.Length == 0 || args.Any(a => a is "-h" or "--help" or "/?"))
        {
            PrintUsage();
            return 0;
        }

        if (args.Any(a => string.Equals(a, "--self-test", StringComparison.OrdinalIgnoreCase)))
        {
            bool jsonOutput = args.Any(a => string.Equals(a, "--json", StringComparison.OrdinalIgnoreCase));
            return InstallerSelfTestRunner.RunAll(jsonOutput);
        }

        if (!TryParseCliArguments(args, out ParsedCliOptions? parsed, out string? parseError) || parsed is null)
        {
            Console.Error.WriteLine(parseError ?? "Invalid arguments.");
            if (parseError is not null && parseError.StartsWith("Unknown argument:", StringComparison.Ordinal))
            {
                PrintUsage();
            }
            return 2;
        }

        // Manifest signing and verification operate offline without touching Program Files installRoot.
        if (parsed.DoSignManifest)
        {
            return ExecuteSignManifest(parsed);
        }

        if (parsed.DoVerifyManifest)
        {
            return ExecuteVerifyManifest(parsed);
        }

        string installRoot = parsed.InstallRoot;
        string? sourceDir = parsed.SourceDir;
        string? manifestPath = parsed.ManifestPath;
        ServiceAccountMode? accountMode = parsed.AccountMode;
        bool doInstall = parsed.DoInstall;
        bool doDisable = parsed.DoDisable;
        bool doEnable = parsed.DoEnable;
        bool doUninstall = parsed.DoUninstall;
        bool doRecover = parsed.DoRecover;
        bool doStatus = parsed.DoStatus;
        bool? enableEtwFps = parsed.EnableEtwFps;

        WindowsScmServiceAdapter scmAdapter = new(Path.Combine(installRoot, "state", "service-config.json"));
        WindowsUninstallRegistryStore arpStore = new();
        InstallTransactionManager manager = new(
            installRoot: installRoot,
            pinnedPublicKeySpki: EmbeddedReleaseTrustAnchor.GetDefaultPublicKeySpki(),
            serviceAdapter: scmAdapter,
            uninstallStore: arpStore,
            serviceAccountMode: accountMode,
            enableEtwFps: enableEtwFps);

        if (doStatus)
        {
            CurrentReleaseRecord? current = manager.ReadCurrentRelease();
            ServiceRegistrationRecord? svc = manager.ReadServiceRegistration();
            Console.WriteLine($"InstallRoot : {installRoot}");
            Console.WriteLine($"Release     : {(current is null ? "Not installed" : $"{current.Version} (monotonic={current.MonotonicVersion}, account={current.AccountMode}, enableEtwFps={current.EnableEtwFps})")}");
            Console.WriteLine($"Service     : {(svc is null ? "Not registered" : $"{svc.ServiceName} [{svc.LifecycleState}/{svc.RuntimeState}] {svc.QuotedBinaryCommandLine}")}");
            return 0;
        }

        if (doRecover)
        {
            InstallExecutionResult res = manager.RecoverInterruptedTransaction();
            Console.WriteLine($"Recovery result: Succeeded={res.Succeeded}, RolledBack={res.RolledBack}, Detail={res.ErrorDetail}");
            return res.Succeeded || res.RolledBack ? 0 : 1;
        }

        if (doDisable)
        {
            LifecycleActionResult res = manager.DisableSensorHost();
            Console.WriteLine(res.Detail);
            return res.Succeeded ? 0 : 1;
        }

        if (doEnable)
        {
            LifecycleActionResult res = manager.ReenableSensorHost();
            Console.WriteLine(res.Detail);
            return res.Succeeded ? 0 : 1;
        }

        if (doUninstall)
        {
            LifecycleActionResult res = manager.UninstallSensorHost();
            Console.WriteLine(res.Detail);
            return res.Succeeded ? 0 : 1;
        }

        if (doInstall)
        {
            if (string.IsNullOrWhiteSpace(sourceDir) || string.IsNullOrWhiteSpace(manifestPath))
            {
                Console.Error.WriteLine("--install requires --source <dir> and --manifest <signed-manifest.json>.");
                return 2;
            }

            SignedManifestEnvelope? envelope = JsonSerializer.Deserialize(
                File.ReadAllBytes(manifestPath),
                InstallJsonContext.Default.SignedManifestEnvelope);
            if (envelope is null)
            {
                Console.Error.WriteLine("Failed to parse signed manifest envelope.");
                return 1;
            }

            InstallExecutionResult res = manager.ExecuteSignedInstall(
                sourceDir,
                envelope,
                svc => manager.VerifyLiveServiceHealth(svc),
                sourceManifestPath: Path.GetFullPath(manifestPath));

            Console.WriteLine(res.Succeeded
                ? "Installed NeonCat.SensorHost successfully."
                : $"Install rejected/rolled back: {res.ErrorCode} ({res.ErrorDetail})");
            return res.Succeeded ? 0 : 1;
        }

        PrintUsage();
        return 2;
    }

    internal static int ExecuteSignManifest(ParsedCliOptions parsed)
    {
        if (string.IsNullOrWhiteSpace(parsed.SourceDir) ||
            string.IsNullOrWhiteSpace(parsed.KeyPath) ||
            string.IsNullOrWhiteSpace(parsed.OutputPath) ||
            string.IsNullOrWhiteSpace(parsed.Version) ||
            !parsed.MonotonicVersion.HasValue)
        {
            Console.Error.WriteLine(
                "--sign-manifest requires --source <dir> --key <pem> --out <manifest.signed.json> --version <ver> --monotonic <n>.");
            return 2;
        }

        try
        {
            string outFullPath = Path.GetFullPath(parsed.OutputPath);
            using ECDsa signingKey = SignedManifestCrypto.LoadSigningKeyFromPemFile(parsed.KeyPath);
            (SignedManifestEnvelope envelope, DeploymentManifest manifest) =
                SignedManifestCrypto.CreateSignedManifestForDirectory(
                    sourceDirectory: parsed.SourceDir,
                    signingKey: signingKey,
                    version: parsed.Version,
                    monotonicVersion: parsed.MonotonicVersion.Value,
                    keyId: parsed.KeyId,
                    excludeFullPath: outFullPath);

            string? outDir = Path.GetDirectoryName(outFullPath);
            if (!string.IsNullOrEmpty(outDir))
            {
                Directory.CreateDirectory(outDir);
            }

            byte[] serialized = JsonSerializer.SerializeToUtf8Bytes(
                envelope,
                InstallJsonContext.Default.SignedManifestEnvelope);

            string tempPath = $"{outFullPath}.tmp.{Guid.NewGuid():N}";
            using (FileStream fs = new(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                fs.Write(serialized, 0, serialized.Length);
                fs.Flush(flushToDisk: true);
            }
            File.Move(tempPath, outFullPath, overwrite: true);

            Console.WriteLine(
                $"[OK] Signed {manifest.Files.Count} files -> {outFullPath} (version={manifest.Version}, monotonic={manifest.MonotonicVersion}, keyId={envelope.KeyId})");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[FAIL] --sign-manifest failed: {ex.Message}");
            return 1;
        }
    }

    internal static int ExecuteVerifyManifest(ParsedCliOptions parsed, byte[]? pinnedPublicKeySpkiOverride = null)
    {
        if (string.IsNullOrWhiteSpace(parsed.ManifestPath))
        {
            Console.Error.WriteLine("--verify-manifest requires --manifest <manifest.signed.json> [--source <dir>].");
            return 2;
        }

        try
        {
            if (!File.Exists(parsed.ManifestPath))
            {
                Console.Error.WriteLine($"[FAIL] Manifest file not found: {parsed.ManifestPath}");
                return 1;
            }

            SignedManifestEnvelope? envelope = JsonSerializer.Deserialize(
                File.ReadAllBytes(parsed.ManifestPath),
                InstallJsonContext.Default.SignedManifestEnvelope);
            if (envelope is null)
            {
                Console.Error.WriteLine("[FAIL] Failed to parse signed manifest envelope.");
                return 1;
            }

            byte[] spki = pinnedPublicKeySpkiOverride ?? EmbeddedReleaseTrustAnchor.GetDefaultPublicKeySpki();
            (bool valid, DeploymentManifest? manifest, string? errorCode, string? errorDetail) =
                SignedManifestCrypto.VerifyEnvelopeAndSource(
                    envelope,
                    spki,
                    parsed.SourceDir,
                    Path.GetFullPath(parsed.ManifestPath));

            if (!valid || manifest is null)
            {
                Console.Error.WriteLine($"[FAIL] Manifest verification failed: {errorCode} ({errorDetail})");
                return 1;
            }

            string payloadSummary = string.IsNullOrWhiteSpace(parsed.SourceDir)
                ? "signature-only"
                : $"{manifest.Files.Count} payload files SHA-256 verified";
            Console.WriteLine(
                $"[OK] Verified manifest {parsed.ManifestPath} (version={manifest.Version}, monotonic={manifest.MonotonicVersion}, keyId={envelope.KeyId}, {payloadSummary})");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[FAIL] --verify-manifest failed: {ex.Message}");
            return 1;
        }
    }

    private static void PrintUsage()
    {
        Console.WriteLine("NeonCat.SensorHost.Installer - Signed Transactional Service Installer");
        Console.WriteLine("Usage:");
        Console.WriteLine("  NeonCat.SensorHost.Installer --self-test");
        Console.WriteLine("  NeonCat.SensorHost.Installer --sign-manifest --source <dir> --key <pem> --out <manifest.signed.json> --version <ver> --monotonic <n> [--key-id <id>]");
        Console.WriteLine("  NeonCat.SensorHost.Installer --verify-manifest --manifest <manifest.signed.json> [--source <dir>]");
        Console.WriteLine("  NeonCat.SensorHost.Installer --install --source <dir> --manifest <manifest.json> [--install-root <dir>] [--account LocalService|LocalSystem] [--enable-etw-fps|--disable-etw-fps]");
        Console.WriteLine("  NeonCat.SensorHost.Installer --disable [--install-root <dir>]");
        Console.WriteLine("  NeonCat.SensorHost.Installer --enable [--install-root <dir>] [--account LocalService|LocalSystem] [--enable-etw-fps|--disable-etw-fps]");
        Console.WriteLine("  NeonCat.SensorHost.Installer --uninstall [--install-root <dir>]");
        Console.WriteLine("  NeonCat.SensorHost.Installer --recover [--install-root <dir>]");
        Console.WriteLine("  NeonCat.SensorHost.Installer --status [--install-root <dir>]");
    }
}
