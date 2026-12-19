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
        ServiceAccountMode AccountMode,
        bool DoInstall,
        bool DoDisable,
        bool DoEnable,
        bool DoUninstall,
        bool DoRecover,
        bool DoStatus,
        bool? EnableEtwFps);

    internal static bool TryParseCliArguments(
        string[] args,
        out ParsedCliOptions? options,
        out string? errorMessage)
    {
        string installRoot = ScmServiceRegistrationHelper.GetDefaultProgramFilesInstallRoot();
        string? sourceDir = null;
        string? manifestPath = null;
        ServiceAccountMode accountMode = ServiceAccountMode.RestrictedLocalService;
        bool doInstall = false;
        bool doDisable = false;
        bool doEnable = false;
        bool doUninstall = false;
        bool doRecover = false;
        bool doStatus = false;
        bool? enableEtwFps = null;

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
                case "--account":
                    if (i + 1 >= args.Length) { options = null; errorMessage = "Missing value for --account."; return false; }
                    string acct = args[++i];
                    accountMode = string.Equals(acct, "LocalSystem", StringComparison.OrdinalIgnoreCase)
                        ? ServiceAccountMode.LocalSystemWithServiceSid
                        : ServiceAccountMode.RestrictedLocalService;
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
            enableEtwFps);
        errorMessage = null;
        return true;
    }

    public static int Main(string[] args)
    {
        if (args.Length == 0 || args.Any(a => a is "-h" or "--help" or "/?"))
        {
            PrintUsage();
            return 0;
        }

        if (args.Any(a => string.Equals(a, "--self-test", StringComparison.OrdinalIgnoreCase)))
        {
            return InstallerSelfTestRunner.RunAll();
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

        string installRoot = parsed.InstallRoot;
        string? sourceDir = parsed.SourceDir;
        string? manifestPath = parsed.ManifestPath;
        ServiceAccountMode accountMode = parsed.AccountMode;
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
            Console.WriteLine($"Release     : {(current is null ? "Not installed" : $"{current.Version} (monotonic={current.MonotonicVersion}, enableEtwFps={current.EnableEtwFps})")}");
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
                svc => new HealthCheckOutcome(
                    string.Equals(svc.RuntimeState, "Running", StringComparison.OrdinalIgnoreCase),
                    $"Service runtime state: {svc.RuntimeState}"));

            Console.WriteLine(res.Succeeded
                ? $"Installed NeonCat.SensorHost successfully."
                : $"Install rejected/rolled back: {res.ErrorCode} ({res.ErrorDetail})");
            return res.Succeeded ? 0 : 1;
        }

        PrintUsage();
        return 2;
    }

    private static void PrintUsage()
    {
        Console.WriteLine("NeonCat.SensorHost.Installer - Signed Transactional Service Installer");
        Console.WriteLine("Usage:");
        Console.WriteLine("  NeonCat.SensorHost.Installer --self-test");
        Console.WriteLine("  NeonCat.SensorHost.Installer --install --source <dir> --manifest <manifest.json> [--install-root <dir>] [--account LocalService|LocalSystem] [--enable-etw-fps|--disable-etw-fps]");
        Console.WriteLine("  NeonCat.SensorHost.Installer --disable [--install-root <dir>]");
        Console.WriteLine("  NeonCat.SensorHost.Installer --enable [--install-root <dir>] [--enable-etw-fps|--disable-etw-fps]");
        Console.WriteLine("  NeonCat.SensorHost.Installer --uninstall [--install-root <dir>]");
        Console.WriteLine("  NeonCat.SensorHost.Installer --recover [--install-root <dir>]");
        Console.WriteLine("  NeonCat.SensorHost.Installer --status [--install-root <dir>]");
    }
}
