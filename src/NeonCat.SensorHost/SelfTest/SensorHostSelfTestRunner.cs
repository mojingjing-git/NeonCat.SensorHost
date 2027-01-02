using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Management;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Principal;
using System.Text.Json;
using DiskInfoToolkit;
using HidSharp;
using Microsoft.Win32.SafeHandles;
using NeonCat.Contracts;
using NeonCat.Protocol;
using NeonCat.SensorHost.Providers;
using NeonCat.SensorHost.Security;
using NeonCat.SensorHost.Server;

namespace NeonCat.SensorHost.SelfTest;

public enum SensorHostCheckClassification
{
    Verified,
    HardwareOrPrivilegeUnavailable,
    Unverified,
    TrimOrRuntimeFault
}

public sealed record SensorHostSelfTestCheck(
    string Name,
    bool Passed,
    SensorHostCheckClassification Classification,
    string Detail,
    long DurationMs,
    IReadOnlyList<string>? ObservedFaults = null);

public sealed record SensorHostSelfTestReport(
    bool OverallPass,
    bool Passed,
    int PassedCount,
    int FailedCount,
    int TotalCount,
    int ChecksPassed,
    int ChecksTotal,
    string HostVersion,
    bool IsElevatedProcess,
    long DurationMs,
    IReadOnlyList<SensorHostSelfTestCheck> Checks,
    string? RunId = null,
    string? BuildId = null);

internal sealed record SensorHostSelfTestOptions(
    string HostVersion,
    int HardTimeoutMs = SensorHostSelfTestRunner.DefaultHardTimeoutMs,
    string? RunId = null,
    string? BuildId = null,
    Func<LibreHardwareMonitorReader>? LhmReaderFactory = null,
    Action? WmiProbeOverride = null,
    Func<int>? DiskInfoProbeOverride = null,
    Func<int>? HidSharpProbeOverride = null,
    Func<NativeEtwNetworkProvider>? NetEtwProviderFactory = null,
    Func<NativeEtwFpsProvider>? FpsEtwProviderFactory = null);

/// <summary>
/// Bounded self-test verifying NeonCat.SensorHost across two layers:
/// (a) Frozen Protocol v1.1 Named-Pipe round-trip over an ephemeral hardened pipe;
/// (b) Direct pre-fallback provider and dependency initialization observability with
/// strict fail-closed classification on trim/runtime/COM faults and unverified paths.
/// </summary>
public static class SensorHostSelfTestRunner
{
    public const int DefaultHardTimeoutMs = 15_000;
    private const int HResultAccessDenied = unchecked((int)0x80070005);

    public const string CheckProtocolRoundTrip = "Protocol.V11NamedPipeRoundTrip";
    public const string CheckLhmHardwareReader = "Provider.LhmHardwareReader";
    public const string CheckWmiSystemManagement = "Provider.WmiSystemManagement";
    public const string CheckDiskInfoToolkit = "Provider.DiskInfoToolkit";
    public const string CheckHidSharp = "Provider.HidSharp";
    public const string CheckNativeEtwNetwork = "Provider.NativeEtwNetwork";
    public const string CheckNativeEtwFps = "Provider.NativeEtwFps";

    public static readonly string[] ExpectedCheckNames =
    [
        CheckProtocolRoundTrip,
        CheckLhmHardwareReader,
        CheckWmiSystemManagement,
        CheckDiskInfoToolkit,
        CheckHidSharp,
        CheckNativeEtwNetwork,
        CheckNativeEtwFps
    ];

    public static async Task<int> RunCliAsync(
        bool jsonOutput,
        string? reportPath,
        string? runId,
        string? buildId,
        string hostVersion)
    {
        SensorHostSelfTestOptions options = new(
            HostVersion: hostVersion,
            HardTimeoutMs: DefaultHardTimeoutMs,
            RunId: runId,
            BuildId: buildId);

        SensorHostSelfTestReport report = await ExecuteAsync(options).ConfigureAwait(false);
        string serializedJson = JsonSerializer.Serialize(
            report,
            SensorHostCliJsonContext.Default.SensorHostSelfTestReport);

        if (!string.IsNullOrWhiteSpace(reportPath))
        {
            WriteReportAtomically(reportPath, serializedJson);
        }

        if (jsonOutput)
        {
            Console.WriteLine(serializedJson);
        }
        else
        {
            Console.WriteLine($"NeonCat.SensorHost v{report.HostVersion} - Self-Test ({report.DurationMs}ms, elevated={report.IsElevatedProcess})");
            foreach (SensorHostSelfTestCheck chk in report.Checks)
            {
                string tag = chk.Passed ? "PASS" : "FAIL";
                Console.WriteLine($"  [{tag}] {chk.Name,-34} [{chk.Classification}] ({chk.DurationMs}ms) {chk.Detail}");
            }
            Console.WriteLine($"SELF-TEST SUMMARY: {report.ChecksPassed}/{report.ChecksTotal} checks passed (overallPass={report.OverallPass}).");
        }

        return report.OverallPass ? 0 : 1;
    }

    internal static async Task<SensorHostSelfTestReport> ExecuteAsync(SensorHostSelfTestOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        Stopwatch totalSw = Stopwatch.StartNew();
        bool isElevated = IsCurrentProcessElevated();
        int hardTimeoutMs = Math.Clamp(options.HardTimeoutMs, 1_000, 60_000);
        using CancellationTokenSource hardCts = new(TimeSpan.FromMilliseconds(hardTimeoutMs));
        CancellationToken ct = hardCts.Token;

        List<SensorHostSelfTestCheck> checks = new(ExpectedCheckNames.Length);

        checks.Add(await RunBoundedCheckAsync(
            CheckProtocolRoundTrip,
            requiredVerified: true,
            token => RunProtocolV11RoundTripAsync(options.HostVersion, token),
            ct).ConfigureAwait(false));

        checks.Add(await RunBoundedCheckAsync(
            CheckLhmHardwareReader,
            requiredVerified: false,
            token => Task.Run(() => ProbeLhmHardwareReader(options.LhmReaderFactory), token),
            ct).ConfigureAwait(false));

        checks.Add(await RunBoundedCheckAsync(
            CheckWmiSystemManagement,
            requiredVerified: false,
            token => Task.Run(() => ProbeWmiSystemManagement(options.WmiProbeOverride), token),
            ct).ConfigureAwait(false));

        checks.Add(await RunBoundedCheckAsync(
            CheckDiskInfoToolkit,
            requiredVerified: false,
            token => Task.Run(() => ProbeDiskInfoToolkit(options.DiskInfoProbeOverride), token),
            ct).ConfigureAwait(false));

        checks.Add(await RunBoundedCheckAsync(
            CheckHidSharp,
            requiredVerified: false,
            token => Task.Run(() => ProbeHidSharp(options.HidSharpProbeOverride), token),
            ct).ConfigureAwait(false));

        checks.Add(await RunBoundedCheckAsync(
            CheckNativeEtwNetwork,
            requiredVerified: false,
            token => Task.Run(() => ProbeNativeEtwNetwork(options.NetEtwProviderFactory), token),
            ct).ConfigureAwait(false));

        checks.Add(await RunBoundedCheckAsync(
            CheckNativeEtwFps,
            requiredVerified: false,
            token => Task.Run(() => ProbeNativeEtwFps(options.FpsEtwProviderFactory), token),
            ct).ConfigureAwait(false));

        totalSw.Stop();

        int passedCount = checks.Count(static c => c.Passed);
        int totalCount = checks.Count;
        int failedCount = totalCount - passedCount;
        bool protocolVerified = checks.Any(static c =>
            string.Equals(c.Name, CheckProtocolRoundTrip, StringComparison.Ordinal) &&
            c.Passed &&
            c.Classification == SensorHostCheckClassification.Verified);
        bool noForbiddenClassification = checks.All(static c =>
            c.Passed &&
            c.Classification is SensorHostCheckClassification.Verified or SensorHostCheckClassification.HardwareOrPrivilegeUnavailable);
        bool overallPass = totalCount == ExpectedCheckNames.Length &&
                           failedCount == 0 &&
                           protocolVerified &&
                           noForbiddenClassification;

        return new SensorHostSelfTestReport(
            OverallPass: overallPass,
            Passed: overallPass,
            PassedCount: passedCount,
            FailedCount: failedCount,
            TotalCount: totalCount,
            ChecksPassed: passedCount,
            ChecksTotal: totalCount,
            HostVersion: options.HostVersion,
            IsElevatedProcess: isElevated,
            DurationMs: totalSw.ElapsedMilliseconds,
            Checks: checks,
            RunId: options.RunId,
            BuildId: options.BuildId);
    }

    internal static SensorHostCheckClassification ClassifyException(Exception ex)
    {
        ArgumentNullException.ThrowIfNull(ex);

        if (IsTrimOrRuntimeFault(ex))
        {
            return SensorHostCheckClassification.TrimOrRuntimeFault;
        }

        if (IsHardwareOrPrivilegeUnavailable(ex))
        {
            return SensorHostCheckClassification.HardwareOrPrivilegeUnavailable;
        }

        return SensorHostCheckClassification.Unverified;
    }

    internal static bool IsTrimOrRuntimeFault(Exception ex)
    {
        foreach (Exception current in EnumerateExceptionChain(ex))
        {
            if (current is MissingMethodException or
                TypeLoadException or
                MissingMemberException or
                FileNotFoundException or
                FileLoadException or
                InvalidCastException or
                BadImageFormatException or
                DllNotFoundException or
                EntryPointNotFoundException or
                InvalidProgramException or
                PlatformNotSupportedException)
            {
                return true;
            }

            if (current is COMException comEx && comEx.HResult != HResultAccessDenied)
            {
                return true;
            }

            if (current is Win32Exception w32Ex && w32Ex.NativeErrorCode is 126 or 127 or 193)
            {
                // ERROR_MOD_NOT_FOUND (126), ERROR_PROC_NOT_FOUND (127), ERROR_BAD_EXE_FORMAT (193)
                return true;
            }
        }

        return false;
    }

    private static bool IsHardwareOrPrivilegeUnavailable(Exception ex)
    {
        foreach (Exception current in EnumerateExceptionChain(ex))
        {
            if (current is UnauthorizedAccessException or SecurityException)
            {
                return true;
            }

            if (current is COMException comEx && comEx.HResult == HResultAccessDenied)
            {
                return true;
            }

            if (current is ManagementException mgmtEx &&
                mgmtEx.ErrorCode is ManagementStatus.AccessDenied or
                    ManagementStatus.PrivilegeNotHeld or
                    ManagementStatus.NotFound or
                    ManagementStatus.InvalidNamespace or
                    ManagementStatus.InvalidClass or
                    ManagementStatus.NotSupported)
            {
                return true;
            }

            if (current is Win32Exception w32Ex &&
                w32Ex.NativeErrorCode is 2 or 5 or 21 or 31 or 1167 or 1314 or 4319)
            {
                return true;
            }

            if (current is IOException &&
                current is not FileNotFoundException &&
                current is not FileLoadException)
            {
                return true;
            }
        }

        return false;
    }

    private static IEnumerable<Exception> EnumerateExceptionChain(Exception root)
    {
        Queue<Exception> queue = new();
        HashSet<Exception> visited = new(ReferenceEqualityComparer.Instance);
        queue.Enqueue(root);

        while (queue.Count > 0)
        {
            Exception current = queue.Dequeue();
            if (!visited.Add(current))
            {
                continue;
            }

            yield return current;

            if (current is AggregateException agg)
            {
                foreach (Exception inner in agg.InnerExceptions)
                {
                    queue.Enqueue(inner);
                }
            }
            else if (current.InnerException is not null)
            {
                queue.Enqueue(current.InnerException);
            }
        }
    }

    private sealed record ProbeOutcome(
        SensorHostCheckClassification Classification,
        string Detail,
        IReadOnlyList<string>? ObservedFaults = null);

    private static async Task<SensorHostSelfTestCheck> RunBoundedCheckAsync(
        string name,
        bool requiredVerified,
        Func<CancellationToken, Task<ProbeOutcome>> probeAsync,
        CancellationToken hardCt)
    {
        Stopwatch sw = Stopwatch.StartNew();
        if (hardCt.IsCancellationRequested)
        {
            return new SensorHostSelfTestCheck(
                Name: name,
                Passed: false,
                Classification: SensorHostCheckClassification.Unverified,
                Detail: "Skipped: hard self-test timeout exceeded.",
                DurationMs: 0);
        }

        try
        {
            Task<ProbeOutcome> probeTask = probeAsync(hardCt);
            ProbeOutcome outcome = await probeTask.WaitAsync(hardCt).ConfigureAwait(false);
            sw.Stop();

            bool passed = requiredVerified
                ? outcome.Classification == SensorHostCheckClassification.Verified
                : outcome.Classification is SensorHostCheckClassification.Verified or SensorHostCheckClassification.HardwareOrPrivilegeUnavailable;

            return new SensorHostSelfTestCheck(
                Name: name,
                Passed: passed,
                Classification: outcome.Classification,
                Detail: DiagnosticRedactor.Redact(outcome.Detail),
                DurationMs: sw.ElapsedMilliseconds,
                ObservedFaults: outcome.ObservedFaults);
        }
        catch (OperationCanceledException) when (hardCt.IsCancellationRequested)
        {
            sw.Stop();
            return new SensorHostSelfTestCheck(
                Name: name,
                Passed: false,
                Classification: SensorHostCheckClassification.Unverified,
                Detail: "Probe timed out against hard self-test deadline.",
                DurationMs: sw.ElapsedMilliseconds);
        }
        catch (Exception ex)
        {
            sw.Stop();
            SensorHostCheckClassification classification = ClassifyException(ex);
            bool passed = !requiredVerified &&
                          classification == SensorHostCheckClassification.HardwareOrPrivilegeUnavailable;
            string faultSummary = FormatExceptionTag(ex);
            return new SensorHostSelfTestCheck(
                Name: name,
                Passed: passed,
                Classification: classification,
                Detail: DiagnosticRedactor.Redact(faultSummary),
                DurationMs: sw.ElapsedMilliseconds,
                ObservedFaults: classification == SensorHostCheckClassification.TrimOrRuntimeFault
                    ? [DiagnosticRedactor.Redact(faultSummary)]
                    : null);
        }
    }

    private static async Task<ProbeOutcome> RunProtocolV11RoundTripAsync(string hostVersion, CancellationToken ct)
    {
        string pipeName = $"NeonCat.SelfTest.V11.{Environment.ProcessId}.{Guid.NewGuid():N}";
        using SelfTestLoopbackNetEtwRunner loopbackRunner = new();
        using NativeEtwNetworkProvider netProvider = new(
            authorized: true,
            customRunner: loopbackRunner,
            hostProcessId: Environment.ProcessId);

        SensorHostConfiguration config = new()
        {
            PipeName = pipeName,
            ServiceVersion = hostVersion,
            HostIdentityMode = "SelfTestEphemeralHost",
            AuthorizedCapabilities =
            [
                SensorCapabilityKind.BaselineUserMode,
                SensorCapabilityKind.AdvancedHardwareSensors,
                SensorCapabilityKind.NetworkTrafficEtw
            ],
            IdleSleepThresholdMs = 60_000,
            RequireIdentificationSqos = true,
            MaxPipeInstances = 2
        };

        await using HardenedSensorPipeServer server = new(
            config,
            networkExclusionProvider: netProvider);
        server.Start();

        (SafePipeHandle? clientHandle, int connectErr) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
        if (clientHandle is null || connectErr != Win32PipeInterop.ErrorSuccess)
        {
            clientHandle?.Dispose();
            return new ProbeOutcome(
                SensorHostCheckClassification.Unverified,
                $"Failed to connect to ephemeral hardened pipe (Win32={connectErr}).");
        }

        await using NamedPipeClientStream client = new(
            PipeDirection.InOut,
            isAsync: true,
            isConnected: true,
            safePipeHandle: clientHandle);

        // 1. Hello
        SensorPipeResponse hello = await SendPipeRequestAsync(
            client,
            new SensorPipeRequest(
                SensorProtocolConstants.ProtocolMajor,
                SensorProtocolConstants.ProtocolMinor,
                "st-hello",
                SensorPipeOperation.Hello),
            ct).ConfigureAwait(false);
        AssertProtocol(hello.Ok && hello.Diagnostics is not null && hello.ProtocolMajor == 1 && hello.ProtocolMinor == 1,
            $"Hello failed (ok={hello.Ok}, err={hello.ErrorCode}).");

        // 2. GetCapabilities
        SensorPipeResponse caps = await SendPipeRequestAsync(
            client,
            new SensorPipeRequest(1, 1, "st-caps", SensorPipeOperation.GetCapabilities),
            ct).ConfigureAwait(false);
        AssertProtocol(caps.Ok && caps.Capabilities is { Count: > 0 } && caps.SupportsNetworkExclusionToken == true,
            $"GetCapabilities failed (ok={caps.Ok}, tokenSupport={caps.SupportsNetworkExclusionToken}).");

        // 3. Subscribe (asserts Batch returned)
        SensorPipeResponse sub = await SendPipeRequestAsync(
            client,
            new SensorPipeRequest(
                1, 1, "st-sub", SensorPipeOperation.Subscribe,
                MetricIds: [SensorMetricCatalog.CpuTemperaturePackage]),
            ct).ConfigureAwait(false);
        AssertProtocol(sub.Ok && sub.Batch is not null && sub.Batch.Samples.Count == 1,
            $"Subscribe failed or missing Batch (ok={sub.Ok}, err={sub.ErrorCode}).");

        // 4. ConfigureNetworkExclusion (enable)
        SensorPipeResponse netEnable = await SendPipeRequestAsync(
            client,
            new SensorPipeRequest(
                1, 1, "st-net-enable", SensorPipeOperation.ConfigureNetworkExclusion,
                NetworkExclusionConfig: new NetworkExclusionConfigDto(
                    Enabled: true,
                    Rules: ["192.0.2.0/24"])),
            ct).ConfigureAwait(false);
        AssertProtocol(
            netEnable.Ok &&
            netEnable.NetworkExclusionStatus is { State: "Running", ActiveRuleCount: 1 } &&
            !string.IsNullOrWhiteSpace(netEnable.NetworkExclusionStatus.ActiveRuleToken),
            $"ConfigureNetworkExclusion enable failed (ok={netEnable.Ok}, state={netEnable.NetworkExclusionStatus?.State}, err={netEnable.ErrorCode}).");
        string ruleToken = netEnable.NetworkExclusionStatus!.ActiveRuleToken!;

        // 5. ConfigureNetworkExclusion (same-session ReuseRuleToken poll)
        SensorPipeResponse netPoll = await SendPipeRequestAsync(
            client,
            new SensorPipeRequest(
                1, 1, "st-net-poll", SensorPipeOperation.ConfigureNetworkExclusion,
                NetworkExclusionConfig: new NetworkExclusionConfigDto(
                    Enabled: true,
                    ReuseRuleToken: ruleToken)),
            ct).ConfigureAwait(false);
        AssertProtocol(
            netPoll.Ok &&
            netPoll.NetworkExclusionStatus is { State: "Running" } &&
            string.Equals(netPoll.NetworkExclusionStatus.ActiveRuleToken, ruleToken, StringComparison.Ordinal),
            $"ConfigureNetworkExclusion ReuseRuleToken poll failed (ok={netPoll.Ok}, state={netPoll.NetworkExclusionStatus?.State}, err={netPoll.ErrorCode}).");

        // 6. ConfigureNetworkExclusion (explicit disable)
        SensorPipeResponse netDisable = await SendPipeRequestAsync(
            client,
            new SensorPipeRequest(
                1, 1, "st-net-disable", SensorPipeOperation.ConfigureNetworkExclusion,
                NetworkExclusionConfig: new NetworkExclusionConfigDto(Enabled: false)),
            ct).ConfigureAwait(false);
        AssertProtocol(
            netDisable.Ok && netDisable.NetworkExclusionStatus is { State: "Disabled" },
            $"ConfigureNetworkExclusion disable failed (ok={netDisable.Ok}, state={netDisable.NetworkExclusionStatus?.State}, err={netDisable.ErrorCode}).");

        // 7. GetDiagnostics
        SensorPipeResponse diag = await SendPipeRequestAsync(
            client,
            new SensorPipeRequest(1, 1, "st-diag", SensorPipeOperation.GetDiagnostics),
            ct).ConfigureAwait(false);
        AssertProtocol(diag.Ok && diag.Diagnostics is not null && diag.Diagnostics.ProgressSeq >= 1,
            $"GetDiagnostics failed (ok={diag.Ok}, progressSeq={diag.Diagnostics?.ProgressSeq}).");

        // 8. Unsubscribe
        SensorPipeResponse unsub = await SendPipeRequestAsync(
            client,
            new SensorPipeRequest(1, 1, "st-unsub", SensorPipeOperation.Unsubscribe),
            ct).ConfigureAwait(false);
        AssertProtocol(unsub.Ok, $"Unsubscribe failed (ok={unsub.Ok}, err={unsub.ErrorCode}).");

        return new ProbeOutcome(
            SensorHostCheckClassification.Verified,
            $"Protocol v1.1 8-step pipe round-trip verified (batchSamples={sub.Batch!.Samples.Count}, progressSeq={diag.Diagnostics!.ProgressSeq}, netStarts={loopbackRunner.StartCalls}, netStops={loopbackRunner.StopCalls}).");
    }

    private static ProbeOutcome ProbeLhmHardwareReader(Func<LibreHardwareMonitorReader>? factory)
    {
        List<string> trimFaults = [];
        List<string> otherExceptions = [];
        List<string> privilegeExceptions = [];

        using LibreHardwareMonitorReader reader = factory is not null
            ? factory()
            : new LibreHardwareMonitorReader();

        reader.OnRawPollException = (hwId, ex) =>
        {
            string tag = DiagnosticRedactor.Redact($"{hwId}: {FormatExceptionTag(ex)}");
            SensorHostCheckClassification cls = ClassifyException(ex);
            if (cls == SensorHostCheckClassification.TrimOrRuntimeFault)
            {
                trimFaults.Add(tag);
            }
            else if (cls == SensorHostCheckClassification.HardwareOrPrivilegeUnavailable)
            {
                privilegeExceptions.Add(tag);
            }
            else
            {
                otherExceptions.Add(tag);
            }
        };

        reader.Open();
        try
        {
            LhmPollContext pollCtx = new(
                ActiveSubsystems: LhmHardwareSubsystems.Cpu | LhmHardwareSubsystems.Motherboard | LhmHardwareSubsystems.Gpu,
                AllowWakeDiscreteGpu: false,
                EnableControllers: false,
                ControllerExclusion: new ControllerDeviceExclusion(),
                PolicyAllowsGpu: true,
                EnableStorage: false,
                ExcludeUsbStorage: true);

            IReadOnlyList<RawHardwareSensorReading> readings =
                reader.UpdateAndReadFiltered(pollCtx, Environment.TickCount64);

            if (trimFaults.Count > 0)
            {
                return new ProbeOutcome(
                    SensorHostCheckClassification.TrimOrRuntimeFault,
                    $"LhmHardwareReader observed {trimFaults.Count} raw trim/runtime poll fault(s): {trimFaults[0]}",
                    ObservedFaults: trimFaults);
            }

            if (otherExceptions.Count > 0)
            {
                return new ProbeOutcome(
                    SensorHostCheckClassification.Unverified,
                    $"LhmHardwareReader observed {otherExceptions.Count} unclassified raw poll exception(s): {otherExceptions[0]}",
                    ObservedFaults: otherExceptions);
            }

            if (readings.Count > 0)
            {
                return new ProbeOutcome(
                    SensorHostCheckClassification.Verified,
                    $"LhmHardwareReader opened and polled {readings.Count} raw sensor reading(s) (privilegeSkipped={privilegeExceptions.Count}).");
            }

            return new ProbeOutcome(
                SensorHostCheckClassification.HardwareOrPrivilegeUnavailable,
                $"LhmHardwareReader initialized cleanly with 0 readable hardware sensors (privilegeSkipped={privilegeExceptions.Count}).");
        }
        finally
        {
            reader.Close();
        }
    }

    private static ProbeOutcome ProbeWmiSystemManagement(Action? overrideProbe)
    {
        if (overrideProbe is not null)
        {
            overrideProbe();
            return new ProbeOutcome(
                SensorHostCheckClassification.Verified,
                "System.Management WMI probe override succeeded.");
        }

        ManagementScope scope = new(@"\\.\root\cimv2");
        scope.Connect();

        ObjectQuery query = new("SELECT Caption FROM Win32_OperatingSystem");
        System.Management.EnumerationOptions enumOptions = new()
        {
            Timeout = TimeSpan.FromSeconds(5),
            ReturnImmediately = true,
            Rewindable = false
        };

        using ManagementObjectSearcher searcher = new(scope, query, enumOptions);
        using ManagementObjectCollection results = searcher.Get();
        foreach (ManagementBaseObject item in results)
        {
            using (item)
            {
                string caption = item["Caption"]?.ToString() ?? string.Empty;
                if (!string.IsNullOrWhiteSpace(caption))
                {
                    return new ProbeOutcome(
                        SensorHostCheckClassification.Verified,
                        "System.Management WMI query Win32_OperatingSystem returned OS caption cleanly.");
                }
            }
        }

        return new ProbeOutcome(
            SensorHostCheckClassification.Unverified,
            "System.Management WMI query Win32_OperatingSystem returned 0 rows.");
    }

    private static ProbeOutcome ProbeDiskInfoToolkit(Func<int>? overrideProbe)
    {
        int count;
        if (overrideProbe is not null)
        {
            count = overrideProbe();
        }
        else
        {
            StorageManager.ReloadStorages();
            count = StorageManager.Storages?.Count ?? 0;
        }

        return count > 0
            ? new ProbeOutcome(
                SensorHostCheckClassification.Verified,
                $"DiskInfoToolkit initialized cleanly and enumerated {count} storage device(s).")
            : new ProbeOutcome(
                SensorHostCheckClassification.HardwareOrPrivilegeUnavailable,
                "DiskInfoToolkit initialized cleanly (0 storage devices accessible at current privilege level).");
    }

    private static ProbeOutcome ProbeHidSharp(Func<int>? overrideProbe)
    {
        int count;
        if (overrideProbe is not null)
        {
            count = overrideProbe();
        }
        else
        {
            count = DeviceList.Local.GetHidDevices().Count();
        }

        return count > 0
            ? new ProbeOutcome(
                SensorHostCheckClassification.Verified,
                $"HidSharp initialized cleanly and enumerated {count} HID device(s).")
            : new ProbeOutcome(
                SensorHostCheckClassification.HardwareOrPrivilegeUnavailable,
                "HidSharp initialized cleanly (0 HID devices enumerated).");
    }

    private static ProbeOutcome ProbeNativeEtwNetwork(Func<NativeEtwNetworkProvider>? factory)
    {
        using NativeEtwNetworkProvider provider = factory is not null
            ? factory()
            : new NativeEtwNetworkProvider(authorized: true);

        try
        {
            NetworkExclusionStatusDto status = provider.Configure(new NetworkExclusionConfigDto(
                Enabled: true,
                Rules: ["192.0.2.0/24", "fd00::/8"]));

            if (string.Equals(status.State, "Running", StringComparison.Ordinal))
            {
                return new ProbeOutcome(
                    SensorHostCheckClassification.Verified,
                    $"NativeEtwNetworkProvider started real ETW session (activeRules={status.ActiveRuleCount}).");
            }

            if (string.Equals(status.State, "PermissionRequired", StringComparison.Ordinal))
            {
                return new ProbeOutcome(
                    SensorHostCheckClassification.HardwareOrPrivilegeUnavailable,
                    $"NativeEtwNetworkProvider initialized cleanly; ETW session requires elevated privilege ({status.Detail ?? status.State}).");
            }

            return new ProbeOutcome(
                SensorHostCheckClassification.Unverified,
                $"NativeEtwNetworkProvider entered unexpected state '{status.State}' ({status.Detail ?? "no-detail"}).");
        }
        finally
        {
            try
            {
                _ = provider.Configure(new NetworkExclusionConfigDto(Enabled: false));
            }
            catch
            {
            }
        }
    }

    private static ProbeOutcome ProbeNativeEtwFps(Func<NativeEtwFpsProvider>? factory)
    {
        using NativeEtwFpsProvider provider = factory is not null
            ? factory()
            : new NativeEtwFpsProvider(etwFpsAuthorized: true);

        try
        {
            bool started = provider.TryEnsureCaptureStarted();
            string statusCode = provider.StatusCode;

            if (started)
            {
                return new ProbeOutcome(
                    SensorHostCheckClassification.Verified,
                    $"NativeEtwFpsProvider started real ETW FPS session ({statusCode}).");
            }

            if (string.Equals(statusCode, "NATIVE_ETW_PRIVILEGE_REQUIRED", StringComparison.Ordinal))
            {
                return new ProbeOutcome(
                    SensorHostCheckClassification.HardwareOrPrivilegeUnavailable,
                    $"NativeEtwFpsProvider initialized cleanly; ETW session requires elevated privilege ({statusCode}).");
            }

            return new ProbeOutcome(
                SensorHostCheckClassification.Unverified,
                $"NativeEtwFpsProvider failed to start with unexpected status '{statusCode}'.");
        }
        finally
        {
            try
            {
                provider.DisableImmediately();
            }
            catch
            {
            }
        }
    }

    private static async Task<SensorPipeResponse> SendPipeRequestAsync(
        Stream stream,
        SensorPipeRequest request,
        CancellationToken ct)
    {
        await LengthPrefixedFrameCodec.WriteFrameAsync(
            stream,
            request,
            SensorProtocolJsonContext.Default.SensorPipeRequest,
            ct).ConfigureAwait(false);

        SensorPipeResponse? response = await LengthPrefixedFrameCodec.ReadFrameAsync(
            stream,
            SensorProtocolJsonContext.Default.SensorPipeResponse,
            ct).ConfigureAwait(false);

        return response ?? throw new EndOfStreamException($"Pipe closed before response for '{request.RequestId}'.");
    }

    private static void WriteReportAtomically(string reportPath, string jsonContent)
    {
        string fullPath = Path.GetFullPath(reportPath);
        string? parent = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(parent))
        {
            Directory.CreateDirectory(parent);
        }

        string tempPath = $"{fullPath}.tmp.{Guid.NewGuid():N}";
        File.WriteAllText(tempPath, jsonContent, new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(tempPath, fullPath, overwrite: true);
    }

    private static string FormatExceptionTag(Exception ex)
    {
        if (ex is COMException comEx)
        {
            return $"{ex.GetType().Name}(0x{comEx.HResult:X8}): {ex.Message}";
        }

        return $"{ex.GetType().Name}: {ex.Message}";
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

    private static void AssertProtocol([System.Diagnostics.CodeAnalysis.DoesNotReturnIf(false)] bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException($"PROTOCOL_ASSERTION_FAILED: {message}");
        }
    }

    private sealed class SelfTestLoopbackNetEtwRunner : INativeNetEtwSessionRunner
    {
        public int StartCalls { get; private set; }
        public int StopCalls { get; private set; }
        public bool IsRunning { get; private set; }

        public bool TryStart(
            string sessionName,
            Action<NativeEtwNetworkProvider.DecodedNetTrafficEvent> onEvent,
            Action<long> onEventsLost,
            out string stateCode,
            out string? errorDetail)
        {
            StartCalls++;
            IsRunning = true;
            stateCode = "Running";
            errorDetail = null;
            return true;
        }

        public void Stop()
        {
            if (IsRunning)
            {
                StopCalls++;
                IsRunning = false;
            }
        }

        public void Dispose() => Stop();
    }
}
