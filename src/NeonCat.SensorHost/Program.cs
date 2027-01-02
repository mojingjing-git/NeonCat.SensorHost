using System.Globalization;
using System.Reflection;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using NeonCat.Contracts;
using NeonCat.Protocol;
using NeonCat.SensorHost.Hosting;
using NeonCat.SensorHost.Providers;
using NeonCat.SensorHost.Security;
using NeonCat.SensorHost.SelfTest;
using NeonCat.SensorHost.Server;

namespace NeonCat.SensorHost;

public sealed record DryRunProbeReport(
    string HostVersion,
    bool IsElevatedProcess,
    PawnIoDetectionResult PawnIo,
    bool EtwFpsAuthorizedDefault,
    string EtwSessionName,
    IReadOnlyList<MetricSample> ProbedHardwareSamples);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    WriteIndented = true,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(DryRunProbeReport))]
[JsonSerializable(typeof(SensorHostSelfTestReport))]
internal sealed partial class SensorHostCliJsonContext : JsonSerializerContext
{
}

public static class Program
{
    private static readonly string HostVersion = ResolveHostVersion();
    private const long MaxCrashLogBytes = 512 * 1024;
    private static readonly Lock CrashLogLock = new();
    private static int _crashHandlersInstalled;
    private static volatile bool _isServiceMode;

    internal static string ResolveHostVersion()
    {
        string? infoVersion = typeof(Program).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?
            .InformationalVersion;
        if (!string.IsNullOrWhiteSpace(infoVersion))
        {
            int plusIndex = infoVersion.IndexOf('+');
            return plusIndex > 0 ? infoVersion[..plusIndex] : infoVersion;
        }

        return typeof(Program).Assembly.GetName().Version?.ToString(3) ?? "0.6.1";
    }

    public static async Task<int> Main(string[] args)
    {
        _isServiceMode = args.Any(a => string.Equals(a, "--service", StringComparison.Ordinal));
        InstallCrashHandlers();

        if (args.Length == 0 || args.Any(a => a is "-h" or "--help" or "/?"))
        {
            PrintUsage();
            return 0;
        }

        bool isService = false;
        bool isConsole = false;
        bool isDryRunProbe = false;
        bool isSelfTest = false;
        bool jsonOutput = false;
        bool enableEtwFps = false;
        bool disableAdvancedSensors = false;
        bool disableNetworkEtw = false;
        string? customPipeName = null;
        string? selfTestReportPath = null;
        string? runId = null;
        string? buildId = null;
        long idleSleepSeconds = 15;

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--service":
                    isService = true;
                    break;
                case "--console":
                    isConsole = true;
                    break;
                case "--dry-run-probe":
                    isDryRunProbe = true;
                    break;
                case "--self-test":
                    isSelfTest = true;
                    break;
                case "--json":
                    jsonOutput = true;
                    break;
                case "--report":
                case "--self-test-report":
                    if (i + 1 >= args.Length)
                    {
                        Console.Error.WriteLine($"Missing report path after {args[i]}.");
                        return 2;
                    }
                    selfTestReportPath = args[++i];
                    break;
                case "--run-id":
                    if (i + 1 >= args.Length)
                    {
                        Console.Error.WriteLine("Missing value after --run-id.");
                        return 2;
                    }
                    runId = args[++i];
                    break;
                case "--build-id":
                    if (i + 1 >= args.Length)
                    {
                        Console.Error.WriteLine("Missing value after --build-id.");
                        return 2;
                    }
                    buildId = args[++i];
                    break;
                case "--enable-etw-fps":
                    enableEtwFps = true;
                    break;
                case "--disable-advanced-sensors":
                    disableAdvancedSensors = true;
                    break;
                case "--disable-network-etw":
                    disableNetworkEtw = true;
                    break;
                case "--pipe":
                    if (i + 1 >= args.Length)
                    {
                        Console.Error.WriteLine("Missing pipe name after --pipe.");
                        return 2;
                    }
                    customPipeName = args[++i];
                    break;
                case "--idle-sleep-seconds":
                    if (i + 1 >= args.Length ||
                        !long.TryParse(args[++i], NumberStyles.Integer, CultureInfo.InvariantCulture, out idleSleepSeconds) ||
                        idleSleepSeconds < 0)
                    {
                        Console.Error.WriteLine("Invalid value for --idle-sleep-seconds.");
                        return 2;
                    }
                    break;
                default:
                    Console.Error.WriteLine($"Unknown argument: {args[i]}");
                    PrintUsage();
                    return 2;
            }
        }

        if (isSelfTest)
        {
            return await SensorHostSelfTestRunner.RunCliAsync(
                jsonOutput: jsonOutput,
                reportPath: selfTestReportPath,
                runId: runId,
                buildId: buildId,
                hostVersion: HostVersion).ConfigureAwait(false);
        }

        if (isDryRunProbe)
        {
            return RunDryRunProbe(jsonOutput);
        }

        List<SensorCapabilityKind> capabilities = [SensorCapabilityKind.BaselineUserMode];
        if (!disableAdvancedSensors)
        {
            capabilities.Add(SensorCapabilityKind.AdvancedHardwareSensors);
        }
        if (enableEtwFps)
        {
            capabilities.Add(SensorCapabilityKind.GameFpsEtw);
        }
        if (!disableNetworkEtw)
        {
            capabilities.Add(SensorCapabilityKind.NetworkTrafficEtw);
        }

        if (isService)
        {
            SensorHostConfiguration svcConfig = new()
            {
                PipeName = customPipeName ?? SensorProtocolConstants.OfficialPipeName,
                ServiceVersion = HostVersion,
                HostIdentityMode = "WindowsService",
                RestrictedServiceSid = PipeDaclBuilder.ResolveServiceAccountSid(WindowsServiceRunner.DefaultServiceName),
                AuthorizedCapabilities = capabilities,
                IdleSleepThresholdMs = idleSleepSeconds * 1000,
                RequireIdentificationSqos = true,
                EnforceInteractiveClientSession = true
            };
            return WindowsServiceRunner.RunService(svcConfig);
        }

        if (isConsole)
        {
            string pipeName = customPipeName ?? SensorProtocolConstants.DevPipeName;
            SensorHostConfiguration consoleConfig = new()
            {
                PipeName = pipeName,
                ServiceVersion = HostVersion,
                HostIdentityMode = "CustomConsoleHost",
                AuthorizedCapabilities = capabilities,
                IdleSleepThresholdMs = idleSleepSeconds * 1000,
                RequireIdentificationSqos = true
            };

            return await RunConsoleAsync(consoleConfig).ConfigureAwait(false);
        }

        PrintUsage();
        return 2;
    }

    private static int RunDryRunProbe(bool jsonOutput)
    {
        bool isElevated = IsCurrentProcessElevated();
        PawnIoDetector detector = new();
        PawnIoDetectionResult pawnIo = detector.Detect();

        using LhmSensorProvider lhm = new(detector);
        using NativeEtwFpsProvider fps = new(etwFpsAuthorized: false);

        string[] probeMetrics =
        [
            SensorMetricCatalog.CpuTemperaturePackage,
            SensorMetricCatalog.CpuPowerPackage,
            SensorMetricCatalog.CpuClockLhm,
            SensorMetricCatalog.CpuVoltage,
            SensorMetricCatalog.MotherboardTemperaturePrimary,
            SensorMetricCatalog.FanCpuRpm,
            SensorMetricCatalog.FanCaseRpm,
            SensorMetricCatalog.FanAioPumpRpm,
            SensorMetricCatalog.LiquidTemperatureCoolant
        ];

        ProviderSampleSnapshot snapshot = lhm.ReadSamples(probeMetrics, Environment.TickCount64);

        DryRunProbeReport report = new(
            HostVersion: HostVersion,
            IsElevatedProcess: isElevated,
            PawnIo: pawnIo,
            EtwFpsAuthorizedDefault: fps.EtwFpsAuthorized,
            EtwSessionName: fps.EtwSessionName,
            ProbedHardwareSamples: snapshot.Samples);

        if (jsonOutput)
        {
            Console.WriteLine(JsonSerializer.Serialize(report, SensorHostCliJsonContext.Default.DryRunProbeReport));
            return 0;
        }

        Console.WriteLine($"NeonCat.SensorHost v{HostVersion} - Dry-Run Capability Probe");
        Console.WriteLine($"  Elevated Process          : {report.IsElevatedProcess}");
        Console.WriteLine($"  PawnIO Registry Key       : {pawnIo.RegistryKeyPresent}");
        Console.WriteLine($"  PawnIO Installed          : {pawnIo.DriverInstalled} (Service={pawnIo.ServiceStatus}, Version={pawnIo.DriverVersion ?? "N/A"}, Supported={pawnIo.VersionSupported}, Status={pawnIo.StatusCode})");
        Console.WriteLine($"  HVCI (Memory Integrity)   : {(pawnIo.HvciEnabled ? "Enabled (compatible — keep enabled)" : "Not enabled / unknown")}");
        Console.WriteLine($"  PawnIO Guidance Action    : {pawnIo.Guidance.RecommendedActionCode}");
        Console.WriteLine($"  PawnIO Official CLI       : {pawnIo.Guidance.WingetCommand}");
        Console.WriteLine($"  PawnIO Official URL       : {pawnIo.Guidance.OfficialDownloadUrl}");
        Console.WriteLine($"  ETW FPS Authorized Default: {report.EtwFpsAuthorizedDefault} (Session={report.EtwSessionName})");
        Console.WriteLine("  Hardware Sensor Samples   :");
        foreach (MetricSample s in snapshot.Samples)
        {
            string val = s.Value.HasValue ? $"{s.Value.Value:F2} {s.Unit}" : $"Unavailable ({s.Reason ?? s.Availability.ToString()})";
            Console.WriteLine($"    - {s.MetricId,-32} : {val} [Quality={s.Quality}, Availability={s.Availability}]");
        }

        return 0;
    }

    private static async Task<int> RunConsoleAsync(SensorHostConfiguration config)
    {
        using CancellationTokenSource stopCts = new();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            stopCts.Cancel();
        };

        await using HardenedSensorPipeServer server = new(config);
        server.Start();

        Console.WriteLine($"NeonCat.SensorHost v{config.ServiceVersion} listening on \\\\.\\pipe\\{config.PipeName} (mode={config.HostIdentityMode})");
        Console.WriteLine($"Authorized capabilities: {string.Join(", ", config.AuthorizedCapabilities)}");
        Console.WriteLine("Press Ctrl+C to stop.");

        try
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, stopCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }

        Console.WriteLine("Shutting down NeonCat.SensorHost cleanly...");
        return 0;
    }

    private static bool IsCurrentProcessElevated()
    {
        try
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            WindowsPrincipal principal = new(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    private static void InstallCrashHandlers()
    {
        if (Interlocked.Exchange(ref _crashHandlersInstalled, 1) != 0)
        {
            return;
        }

        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            string detail = (args.ExceptionObject as Exception)?.ToString()
                ?? args.ExceptionObject?.ToString()
                ?? "(unknown unhandled exception)";
            WriteCrashLog("AppDomain.UnhandledException", detail, args.IsTerminating);
        };

        TaskScheduler.UnobservedTaskException += (_, args) =>
        {
            WriteCrashLog("TaskScheduler.UnobservedTaskException", args.Exception.ToString(), isTerminating: false);
            args.SetObserved();
        };
    }

    internal static string? WriteCrashLog(
        string source,
        string detail,
        bool isTerminating,
        string? logDirectoryOverride = null,
        bool? serviceModeOverride = null)
    {
        try
        {
            bool effectiveServiceMode = serviceModeOverride ?? _isServiceMode;
            bool requirePrivilegedOwner = effectiveServiceMode && string.IsNullOrWhiteSpace(logDirectoryOverride);

            lock (CrashLogLock)
            {
                string logDir = !string.IsNullOrWhiteSpace(logDirectoryOverride)
                    ? logDirectoryOverride
                    : ResolveCrashLogDirectory(effectiveServiceMode);

                StringBuilder sb = new(1024);
                sb.AppendLine("============================================================");
                sb.Append("TimestampUtc : ").AppendLine(DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture));
                sb.Append("Process      : NeonCat.SensorHost (PID ").Append(Environment.ProcessId).AppendLine(")");
                sb.Append("Source       : ").AppendLine(source);
                sb.Append("Terminating  : ").AppendLine(isTerminating ? "true" : "false");
                sb.AppendLine(detail);
                sb.AppendLine();

                return CrashLogFileGuard.WriteCrashLogEntry(
                    logDir,
                    sb.ToString(),
                    requirePrivilegedOwner,
                    MaxCrashLogBytes);
            }
        }
        catch
        {
            return null;
        }
    }

    internal static string ResolveCrashLogDirectory(bool? serviceModeOverride = null, string? baseDirectoryOverride = null) =>
        CrashLogFileGuard.ResolveCrashLogDirectory(serviceModeOverride ?? _isServiceMode, baseDirectoryOverride);

    private static void PrintUsage()
    {
        Console.WriteLine("NeonCat.SensorHost - Independent Open-Source Hardware Sensor & ETW FPS Host");
        Console.WriteLine("Usage:");
        Console.WriteLine("  NeonCat.SensorHost --service [--pipe <name>] [--enable-etw-fps] [--disable-network-etw]");
        Console.WriteLine("  NeonCat.SensorHost --console [--pipe <custom>] [--enable-etw-fps] [--disable-advanced-sensors] [--disable-network-etw] [--idle-sleep-seconds <N>]");
        Console.WriteLine("  NeonCat.SensorHost --dry-run-probe [--json]");
        Console.WriteLine("  NeonCat.SensorHost --self-test [--json] [--report <path>] [--run-id <id>] [--build-id <id>]");
    }
}
