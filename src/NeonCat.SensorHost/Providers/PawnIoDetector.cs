using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using NeonCat.SensorHost.Security;

namespace NeonCat.SensorHost.Providers;

public enum PawnIoServiceStatus
{
    NotInstalled = 0,
    Stopped = 1,
    Running = 2,
    StartPending = 3,
    StopPending = 4,
    Unknown = 5
}

public sealed record PawnIoGuidanceDescriptor(
    string WingetCommand,
    string OfficialDownloadUrl,
    bool WingetAvailable,
    bool HvciEnabled,
    bool RebootRequired,
    string RecommendedActionCode,
    string Summary,
    string SecurityNote);

public sealed record PawnIoDetectionResult(
    bool RegistryKeyPresent,
    bool DriverInstalled,
    PawnIoServiceStatus ServiceStatus,
    string? DriverVersion,
    int? ServiceStartType,
    bool HvciEnabled,
    bool WingetAvailable,
    PawnIoGuidanceDescriptor Guidance,
    bool VersionSupported = true,
    bool LegacyUpgradeConflict = false,
    string StatusCode = "OK");

public sealed record PawnIoRegistrySnapshot(
    bool KeyPresent,
    string? ImagePath,
    int? StartType,
    string? DisplayName);

public interface IPawnIoProbeBackend
{
    PawnIoRegistrySnapshot ReadServiceRegistry();
    PawnIoServiceStatus QueryServiceStatus();
    (bool IsInstalled, Version? Version) QueryLhmPawnIoStatus();
    string? ReadDriverFileVersion(string? rawImagePath);
    string? ReadUninstallDisplayVersion() => null;
    bool IsHvciEnabled();
    bool IsWingetAvailable();
}

public sealed class WindowsPawnIoProbeBackend : IPawnIoProbeBackend
{
    private const string PawnIoServiceRegPath = @"SYSTEM\CurrentControlSet\Services\PawnIO";
    private const string PawnIoUninstallRegPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PawnIO";
    private const string HvciRegPath = @"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity";

    public PawnIoRegistrySnapshot ReadServiceRegistry()
    {
        try
        {
            using RegistryKey? key = Registry.LocalMachine.OpenSubKey(PawnIoServiceRegPath, writable: false);
            if (key is null)
            {
                return new PawnIoRegistrySnapshot(false, null, null, null);
            }

            string? imagePath = key.GetValue("ImagePath") as string;
            int? startType = key.GetValue("Start") is int startInt ? startInt : null;
            string? displayName = key.GetValue("DisplayName") as string;
            return new PawnIoRegistrySnapshot(true, imagePath, startType, displayName);
        }
        catch (UnauthorizedAccessException)
        {
            return new PawnIoRegistrySnapshot(false, null, null, null);
        }
        catch (System.Security.SecurityException)
        {
            return new PawnIoRegistrySnapshot(false, null, null, null);
        }
    }

    public PawnIoServiceStatus QueryServiceStatus()
    {
        nint scm = Win32PipeInterop.OpenSCManager(null, null, Win32PipeInterop.ScManagerConnect);
        if (scm == nint.Zero)
        {
            return PawnIoServiceStatus.Unknown;
        }

        try
        {
            nint svc = Win32PipeInterop.OpenService(scm, "PawnIO", Win32PipeInterop.ServiceQueryStatus);
            if (svc == nint.Zero)
            {
                int err = Marshal.GetLastPInvokeError();
                return err == Win32PipeInterop.ErrorServiceDoesNotExist
                    ? PawnIoServiceStatus.NotInstalled
                    : PawnIoServiceStatus.Unknown;
            }

            try
            {
                if (!Win32PipeInterop.QueryServiceStatusEx(
                        svc,
                        Win32PipeInterop.ScStatusProcessInfo,
                        out Win32PipeInterop.ServiceStatusProcess ssp,
                        (uint)Marshal.SizeOf<Win32PipeInterop.ServiceStatusProcess>(),
                        out _))
                {
                    return PawnIoServiceStatus.Unknown;
                }

                return ssp.CurrentState switch
                {
                    Win32PipeInterop.ServiceStopped => PawnIoServiceStatus.Stopped,
                    Win32PipeInterop.ServiceStartPending => PawnIoServiceStatus.StartPending,
                    Win32PipeInterop.ServiceStopPending => PawnIoServiceStatus.StopPending,
                    Win32PipeInterop.ServiceRunning => PawnIoServiceStatus.Running,
                    _ => PawnIoServiceStatus.Unknown
                };
            }
            finally
            {
                Win32PipeInterop.CloseServiceHandle(svc);
            }
        }
        finally
        {
            Win32PipeInterop.CloseServiceHandle(scm);
        }
    }

    public (bool IsInstalled, Version? Version) QueryLhmPawnIoStatus()
    {
        try
        {
            bool installed = LibreHardwareMonitor.PawnIo.PawnIo.IsInstalled;
            Version? version = installed ? LibreHardwareMonitor.PawnIo.PawnIo.Version : null;
            return (installed, version);
        }
        catch
        {
            return (false, null);
        }
    }

    public string? ReadDriverFileVersion(string? rawImagePath)
    {
        if (string.IsNullOrWhiteSpace(rawImagePath))
        {
            return null;
        }

        try
        {
            string normalized = rawImagePath.Trim();
            if (normalized.StartsWith(@"\??\", StringComparison.OrdinalIgnoreCase))
            {
                normalized = normalized[4..];
            }
            else if (normalized.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
            {
                string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                normalized = Path.Combine(winDir, normalized[@"\SystemRoot\".Length..]);
            }
            else if (normalized.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase))
            {
                string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                normalized = Path.Combine(winDir, normalized);
            }

            if (!File.Exists(normalized))
            {
                return null;
            }

            FileVersionInfo info = FileVersionInfo.GetVersionInfo(normalized);
            return !string.IsNullOrWhiteSpace(info.FileVersion) ? info.FileVersion.Trim() : info.ProductVersion?.Trim();
        }
        catch
        {
            return null;
        }
    }

    public string? ReadUninstallDisplayVersion()
    {
        try
        {
            foreach (RegistryView view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
            {
                using RegistryKey baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
                using RegistryKey? key = baseKey.OpenSubKey(PawnIoUninstallRegPath, writable: false);
                if (key?.GetValue("DisplayVersion") is string ver && !string.IsNullOrWhiteSpace(ver))
                {
                    return ver.Trim();
                }
            }
        }
        catch
        {
        }

        return null;
    }

    public bool IsHvciEnabled()
    {
        try
        {
            using RegistryKey? key = Registry.LocalMachine.OpenSubKey(HvciRegPath, writable: false);
            return key?.GetValue("Enabled") is int enabled && enabled != 0;
        }
        catch
        {
            return false;
        }
    }

    public bool IsWingetAvailable()
    {
        string? pathEnv = Environment.GetEnvironmentVariable("PATH");
        if (!string.IsNullOrWhiteSpace(pathEnv))
        {
            foreach (string dir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                try
                {
                    if (File.Exists(Path.Combine(dir, "winget.exe")))
                    {
                        return true;
                    }
                }
                catch
                {
                }
            }
        }

        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            string windowsAppsWinget = Path.Combine(localAppData, "Microsoft", "WindowsApps", "winget.exe");
            if (File.Exists(windowsAppsWinget))
            {
                return true;
            }
        }

        return false;
    }
}

/// <summary>
/// Read-only detector for the optional external PawnIO kernel driver and its official installation guidance.
/// Never bundles, executes, modifies, or disables OS security features (HVCI / Core Isolation / Secure Boot).
/// </summary>
public sealed class PawnIoDetector
{
    public const string OfficialWingetCommand = "winget install --id namazso.PawnIO -e";
    public const string OfficialDownloadUrl = "https://pawnio.eu/";
    public const int Win32RebootRequiredExitCode = 3010;
    public static readonly Version MinimumSupportedVersion = new(2, 2, 0, 0);
    public static readonly Version LegacyConflictThresholdVersion = new(2, 1, 0, 0);

    public const string StatusCodeOk = "OK";
    public const string StatusCodeNotInstalled = "PAWNIO_DRIVER_NOT_INSTALLED";
    public const string StatusCodeVersionUnsupported = "PAWNIO_VERSION_UNSUPPORTED";
    public const string StatusCodeLegacyUpgradeConflict = "PAWNIO_LEGACY_UPGRADE_CONFLICT";

    private const string SecurityPostureNote =
        "PawnIO is a signed external driver compatible with Windows HVCI (Memory Integrity) and Secure Boot. " +
        "Keep Core Isolation, HVCI, VBS, and Driver Signature Enforcement enabled at all times.";

    public const long DefaultCacheTtlMs = 10_000;

    private readonly IPawnIoProbeBackend _backend;
    private readonly Func<long> _monotonicClockMs;
    private readonly long _cacheTtlMs;
    private readonly object _cacheLock = new();
    private readonly object _probeLock = new();
    private bool? _cachedWingetAvailable;
    private PawnIoDetectionResult? _cachedResult;
    private long _cachedAtMonoMs = long.MinValue;
    private long _resultGeneration;

    public PawnIoDetector(
        IPawnIoProbeBackend? backend = null,
        Func<long>? monotonicClockMs = null,
        long cacheTtlMs = DefaultCacheTtlMs)
    {
        _backend = backend ?? new WindowsPawnIoProbeBackend();
        _monotonicClockMs = monotonicClockMs ?? (static () => Environment.TickCount64);
        _cacheTtlMs = Math.Max(0L, cacheTtlMs);
    }

    public static bool TryParseDriverVersion(string? rawVersion, out Version? parsedVersion)
    {
        parsedVersion = null;
        if (string.IsNullOrWhiteSpace(rawVersion))
        {
            return false;
        }

        string trimmed = rawVersion.Trim();
        if (trimmed.StartsWith('v') || trimmed.StartsWith('V'))
        {
            trimmed = trimmed[1..].Trim();
        }

        int end = 0;
        while (end < trimmed.Length && (char.IsAsciiDigit(trimmed[end]) || trimmed[end] == '.'))
        {
            end++;
        }

        if (end == 0)
        {
            return false;
        }

        string numericPart = trimmed[..end].TrimEnd('.');
        if (!Version.TryParse(numericPart, out Version? parsed))
        {
            return false;
        }

        parsedVersion = new Version(
            parsed.Major,
            parsed.Minor,
            parsed.Build >= 0 ? parsed.Build : 0,
            parsed.Revision >= 0 ? parsed.Revision : 0);
        return true;
    }

    public static (bool VersionSupported, bool LegacyUpgradeConflict, string StatusCode) EvaluateVersionStatus(
        bool driverInstalled,
        string? driverVersion)
    {
        if (!driverInstalled)
        {
            return (false, false, StatusCodeNotInstalled);
        }

        if (!TryParseDriverVersion(driverVersion, out Version? parsed) || parsed is null)
        {
            return (true, false, StatusCodeOk);
        }

        if (parsed < LegacyConflictThresholdVersion)
        {
            return (false, true, StatusCodeLegacyUpgradeConflict);
        }

        if (parsed < MinimumSupportedVersion)
        {
            return (false, false, StatusCodeVersionUnsupported);
        }

        return (true, false, StatusCodeOk);
    }

    public PawnIoDetectionResult Detect(bool forceRefresh = false) =>
        DetectWithGeneration(forceRefresh).Result;

    internal (PawnIoDetectionResult Result, long Generation) DetectWithGeneration(bool forceRefresh = false)
    {
        long nowMs = _monotonicClockMs();

        if (!forceRefresh)
        {
            lock (_cacheLock)
            {
                if (_cachedResult is not null &&
                    _cacheTtlMs > 0 &&
                    _cachedAtMonoMs != long.MinValue &&
                    nowMs >= _cachedAtMonoMs &&
                    (nowMs - _cachedAtMonoMs) < _cacheTtlMs)
                {
                    return (_cachedResult, _resultGeneration);
                }
            }
        }

        lock (_probeLock)
        {
            bool? cachedWinget;
            lock (_cacheLock)
            {
                long recheckNowMs = _monotonicClockMs();
                if (!forceRefresh &&
                    _cachedResult is not null &&
                    _cacheTtlMs > 0 &&
                    _cachedAtMonoMs != long.MinValue &&
                    recheckNowMs >= _cachedAtMonoMs &&
                    (recheckNowMs - _cachedAtMonoMs) < _cacheTtlMs)
                {
                    return (_cachedResult, _resultGeneration);
                }

                cachedWinget = _cachedWingetAvailable;
            }

            bool wingetAvailable;
            if (cachedWinget.HasValue)
            {
                wingetAvailable = cachedWinget.Value;
            }
            else
            {
                wingetAvailable = _backend.IsWingetAvailable();
                lock (_cacheLock)
                {
                    _cachedWingetAvailable ??= wingetAvailable;
                    wingetAvailable = _cachedWingetAvailable.Value;
                }
            }

            PawnIoRegistrySnapshot reg = _backend.ReadServiceRegistry();
            PawnIoServiceStatus svcStatus = _backend.QueryServiceStatus();
            (bool lhmInstalled, Version? lhmVersion) = _backend.QueryLhmPawnIoStatus();
            bool hvciEnabled = _backend.IsHvciEnabled();

            bool driverInstalled = reg.KeyPresent || lhmInstalled ||
                svcStatus is PawnIoServiceStatus.Running or PawnIoServiceStatus.Stopped or PawnIoServiceStatus.StartPending;

            string? driverVersion = lhmVersion?.ToString()
                ?? _backend.ReadDriverFileVersion(reg.ImagePath)
                ?? _backend.ReadUninstallDisplayVersion();

            (bool versionSupported, bool legacyConflict, string statusCode) =
                EvaluateVersionStatus(driverInstalled, driverVersion);

            PawnIoGuidanceDescriptor guidance = EvaluateGuidance(
                driverInstalled: driverInstalled,
                serviceStatus: svcStatus,
                wingetAvailable: wingetAvailable,
                hvciEnabled: hvciEnabled,
                lastWingetExitCode: null,
                driverVersion: driverVersion);

            var result = new PawnIoDetectionResult(
                RegistryKeyPresent: reg.KeyPresent,
                DriverInstalled: driverInstalled,
                ServiceStatus: svcStatus,
                DriverVersion: driverVersion,
                ServiceStartType: reg.StartType,
                HvciEnabled: hvciEnabled,
                WingetAvailable: wingetAvailable,
                Guidance: guidance,
                VersionSupported: versionSupported,
                LegacyUpgradeConflict: legacyConflict,
                StatusCode: statusCode);

            long committedAt = _monotonicClockMs();
            lock (_cacheLock)
            {
                _cachedResult = result;
                _cachedAtMonoMs = committedAt;
                long gen = ++_resultGeneration;
                return (result, gen);
            }
        }
    }

    public static PawnIoGuidanceDescriptor EvaluateGuidance(
        bool driverInstalled,
        PawnIoServiceStatus serviceStatus,
        bool wingetAvailable,
        bool hvciEnabled,
        int? lastWingetExitCode = null,
        string? driverVersion = null)
    {
        if (lastWingetExitCode == Win32RebootRequiredExitCode)
        {
            return new PawnIoGuidanceDescriptor(
                WingetCommand: OfficialWingetCommand,
                OfficialDownloadUrl: OfficialDownloadUrl,
                WingetAvailable: wingetAvailable,
                HvciEnabled: hvciEnabled,
                RebootRequired: true,
                RecommendedActionCode: "REBOOT_REQUIRED_AFTER_PAWNIO_INSTALL",
                Summary: "PawnIO installation completed with exit code 3010 (reboot required). Restart Windows to activate advanced hardware sensors.",
                SecurityNote: SecurityPostureNote);
        }

        if (driverInstalled)
        {
            (bool versionSupported, bool legacyConflict, _) = EvaluateVersionStatus(driverInstalled: true, driverVersion);
            if (legacyConflict)
            {
                return new PawnIoGuidanceDescriptor(
                    WingetCommand: OfficialWingetCommand,
                    OfficialDownloadUrl: OfficialDownloadUrl,
                    WingetAvailable: wingetAvailable,
                    HvciEnabled: hvciEnabled,
                    RebootRequired: true,
                    RecommendedActionCode: "UNINSTALL_LEGACY_PAWNIO_BEFORE_UPGRADE",
                    Summary: $"Installed PawnIO driver version ({driverVersion}) is below {LegacyConflictThresholdVersion} and cannot be overwritten in-place. Uninstall the legacy PawnIO driver first (reboot if prompted), then install PawnIO {MinimumSupportedVersion} or newer.",
                    SecurityNote: SecurityPostureNote);
            }

            if (!versionSupported)
            {
                return new PawnIoGuidanceDescriptor(
                    WingetCommand: OfficialWingetCommand,
                    OfficialDownloadUrl: OfficialDownloadUrl,
                    WingetAvailable: wingetAvailable,
                    HvciEnabled: hvciEnabled,
                    RebootRequired: false,
                    RecommendedActionCode: "UPGRADE_PAWNIO_TO_SUPPORTED_VERSION",
                    Summary: $"Installed PawnIO driver version ({driverVersion}) is below minimum supported version {MinimumSupportedVersion}. Upgrade via '{OfficialWingetCommand}' or {OfficialDownloadUrl}.",
                    SecurityNote: SecurityPostureNote);
            }

            string statusAction = serviceStatus == PawnIoServiceStatus.Running
                ? "PAWNIO_READY"
                : "PAWNIO_INSTALLED_ON_DEMAND";
            string summary = serviceStatus == PawnIoServiceStatus.Running
                ? "PawnIO driver is installed and running."
                : "PawnIO driver is installed and loads on demand when the SensorHost service queries hardware sensors.";

            return new PawnIoGuidanceDescriptor(
                WingetCommand: OfficialWingetCommand,
                OfficialDownloadUrl: OfficialDownloadUrl,
                WingetAvailable: wingetAvailable,
                HvciEnabled: hvciEnabled,
                RebootRequired: false,
                RecommendedActionCode: statusAction,
                Summary: summary,
                SecurityNote: SecurityPostureNote);
        }

        if (!wingetAvailable)
        {
            return new PawnIoGuidanceDescriptor(
                WingetCommand: OfficialWingetCommand,
                OfficialDownloadUrl: OfficialDownloadUrl,
                WingetAvailable: false,
                HvciEnabled: hvciEnabled,
                RebootRequired: false,
                RecommendedActionCode: "DOWNLOAD_OFFICIAL_PAWNIO_INSTALLER",
                Summary: $"winget is not available on PATH. Download and install the official signed PawnIO driver from {OfficialDownloadUrl} if you want advanced CPU/motherboard/fan/liquid sensors.",
                SecurityNote: SecurityPostureNote);
        }

        return new PawnIoGuidanceDescriptor(
            WingetCommand: OfficialWingetCommand,
            OfficialDownloadUrl: OfficialDownloadUrl,
            WingetAvailable: true,
            HvciEnabled: hvciEnabled,
            RebootRequired: false,
            RecommendedActionCode: "INSTALL_PAWNIO_VIA_WINGET_OR_OFFICIAL_SITE",
            Summary: $"PawnIO driver is not installed. Run '{OfficialWingetCommand}' or download the official signed installer from {OfficialDownloadUrl} to enable advanced hardware sensors.",
            SecurityNote: SecurityPostureNote);
    }
}
