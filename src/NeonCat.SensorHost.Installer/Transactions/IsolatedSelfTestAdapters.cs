using System.Text.Json;
using NeonCat.SensorHost.Installer.Security;

namespace NeonCat.SensorHost.Installer.Transactions;

/// <summary>
/// Isolated file-backed SCM adapter for non-elevated self-test and unit testing.
/// Validates quoted command lines and builds real SE_DACL_PROTECTED Win32 service DACLs on every registration.
/// </summary>
internal sealed class FileBackedServiceAdapter : IServiceControllerAdapter
{
    private readonly string _configPath;
    private uint _nextSimulatedPid = 10_000;
    private uint _activeSimulatedPid;

    public FileBackedServiceAdapter(string configPath)
    {
        _configPath = configPath;
    }

    public ServiceRegistrationRecord? ReadRegistration()
    {
        if (!File.Exists(_configPath))
        {
            return null;
        }

        return JsonSerializer.Deserialize(File.ReadAllBytes(_configPath), InstallJsonContext.Default.ServiceRegistrationRecord);
    }

    public LiveServiceStatus QueryLiveServiceStatus(string serviceName)
    {
        ServiceRegistrationRecord? rec = ReadRegistration();
        if (rec is null)
        {
            return new LiveServiceStatus(false, "NotInstalled", 0, null, null);
        }

        bool isRunning = string.Equals(rec.RuntimeState, "Running", StringComparison.OrdinalIgnoreCase);
        uint pid = isRunning ? (_activeSimulatedPid != 0 ? _activeSimulatedPid : (_activeSimulatedPid = ++_nextSimulatedPid)) : 0u;
        string? imagePath = ScmServiceRegistrationHelper.ExtractQuotedExecutablePath(rec.QuotedBinaryCommandLine);
        return new LiveServiceStatus(
            Exists: true,
            RuntimeState: rec.RuntimeState,
            ProcessId: pid,
            BinaryCommandLine: rec.QuotedBinaryCommandLine,
            ProcessImagePath: isRunning ? imagePath : null);
    }

    public void StopService(string serviceName)
    {
        _activeSimulatedPid = 0;
        ServiceRegistrationRecord? prev = ReadRegistration();
        if (prev is not null)
        {
            WriteAtomic(prev with { RuntimeState = "Stopped", UpdatedAtUtc = DateTimeOffset.UtcNow.ToString("O") });
        }
    }

    public ServiceRegistrationRecord RegisterOrSwitchService(
        string serviceName,
        string displayName,
        string version,
        long monotonicVersion,
        string versionDirectory,
        ServiceAccountMode accountMode) =>
        RegisterOrSwitchService(
            serviceName, displayName, version, monotonicVersion, versionDirectory, accountMode, enableEtwFps: false);

    public ServiceRegistrationRecord RegisterOrSwitchService(
        string serviceName,
        string displayName,
        string version,
        long monotonicVersion,
        string versionDirectory,
        ServiceAccountMode accountMode,
        bool enableEtwFps)
    {
        string quotedCmd = ScmServiceRegistrationHelper.FormatQuotedServiceCommandLine(versionDirectory, enableEtwFps);
        (string accountName, uint sidType) = ScmServiceRegistrationHelper.ResolveAccountConfiguration(accountMode);

        // Construct and validate the real Win32 SE_DACL_PROTECTED service security descriptor in-memory.
        using NativeSecurityDescriptorBox sdBox = ScmServiceRegistrationHelper.BuildHardenedServiceSecurityDescriptor();
        ServiceDaclAuditReport audit = ScmServiceRegistrationHelper.AuditServiceSecurityDescriptor(sdBox);
        if (!audit.DaclProtected)
        {
            throw new InvalidOperationException("Hardened SCM security descriptor must set SE_DACL_PROTECTED.");
        }

        ServiceRegistrationRecord rec = new(
            ServiceName: serviceName,
            DisplayName: displayName,
            ActiveVersion: version,
            ActiveMonotonicVersion: monotonicVersion,
            QuotedBinaryCommandLine: quotedCmd,
            ServiceAccount: accountName,
            ServiceSidType: sidType,
            ScmDaclHardened: true,
            LifecycleState: SensorHostInstallLifecycleState.Active,
            RuntimeState: "Running",
            UpdatedAtUtc: DateTimeOffset.UtcNow.ToString("O"));

        _activeSimulatedPid = ++_nextSimulatedPid;
        WriteAtomic(rec);
        return rec;
    }

    public ServiceRegistrationRecord DisableService(string serviceName)
    {
        _activeSimulatedPid = 0;
        ServiceRegistrationRecord? existing = ReadRegistration();
        if (existing is null)
        {
            // Never persist a synthetic record with an empty QuotedBinaryCommandLine when not installed.
            return new ServiceRegistrationRecord(
                serviceName,
                ScmServiceRegistrationHelper.DefaultDisplayName,
                "0.0.0",
                0,
                string.Empty,
                @"NT AUTHORITY\LocalService",
                Win32InstallerInterop.ServiceSidTypeRestricted,
                false,
                SensorHostInstallLifecycleState.Uninstalled,
                "NotInstalled",
                DateTimeOffset.UtcNow.ToString("O"));
        }

        ServiceRegistrationRecord updated = existing with
        {
            LifecycleState = SensorHostInstallLifecycleState.Disabled,
            RuntimeState = "Stopped",
            UpdatedAtUtc = DateTimeOffset.UtcNow.ToString("O")
        };
        WriteAtomic(updated);
        return updated;
    }

    public void DeleteService(string serviceName)
    {
        _activeSimulatedPid = 0;
        if (File.Exists(_configPath))
        {
            File.Delete(_configPath);
        }
    }

    private void WriteAtomic(ServiceRegistrationRecord rec)
    {
        string? dir = Path.GetDirectoryName(_configPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string tmp = $"{_configPath}.tmp.{Guid.NewGuid():N}";
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(rec, InstallJsonContext.Default.ServiceRegistrationRecord);
        using (FileStream fs = new(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        {
            fs.Write(bytes, 0, bytes.Length);
            fs.Flush(flushToDisk: true);
        }
        File.Move(tmp, _configPath, overwrite: true);
    }
}

/// <summary>
/// Isolated file-backed Add/Remove Programs store for non-elevated self-test and unit testing.
/// </summary>
internal sealed class FileBackedUninstallRegistryStore : IUninstallRegistryStore
{
    private readonly string _filePath;

    public FileBackedUninstallRegistryStore(string filePath)
    {
        _filePath = filePath;
    }

    public AddRemoveProgramsEntry? ReadEntry(string keyName)
    {
        if (!File.Exists(_filePath))
        {
            return null;
        }

        AddRemoveProgramsEntry? entry = JsonSerializer.Deserialize(
            File.ReadAllBytes(_filePath),
            InstallJsonContext.Default.AddRemoveProgramsEntry);
        return entry is not null && string.Equals(entry.RegistryKeyName, keyName, StringComparison.Ordinal)
            ? entry
            : null;
    }

    public void WriteEntry(AddRemoveProgramsEntry entry)
    {
        string? dir = Path.GetDirectoryName(_filePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        File.WriteAllBytes(_filePath, JsonSerializer.SerializeToUtf8Bytes(entry, InstallJsonContext.Default.AddRemoveProgramsEntry));
    }

    public void DeleteEntry(string keyName)
    {
        if (File.Exists(_filePath))
        {
            File.Delete(_filePath);
        }
    }
}
