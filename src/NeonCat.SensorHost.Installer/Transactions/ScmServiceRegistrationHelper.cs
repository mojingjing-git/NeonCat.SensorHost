using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32;
using NeonCat.SensorHost.Installer.Security;

namespace NeonCat.SensorHost.Installer.Transactions;

public sealed record ServiceDaclAceAudit(string SidString, byte AceType, uint AccessMask);

public sealed record ServiceDaclAuditReport(bool DaclProtected, IReadOnlyList<ServiceDaclAceAudit> Aces);

public sealed class NativeSecurityDescriptorBox : IDisposable
{
    private readonly List<nint> _allocations = [];
    private bool _disposed;

    public nint Pointer { get; }

    internal NativeSecurityDescriptorBox(nint ptr, IEnumerable<nint> allocations)
    {
        Pointer = ptr;
        _allocations.AddRange(allocations);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        foreach (nint ptr in _allocations)
        {
            if (ptr != nint.Zero)
            {
                Marshal.FreeHGlobal(ptr);
            }
        }
        _allocations.Clear();
    }
}

public sealed class ServiceStopTimeoutException : TimeoutException
{
    public string ServiceName { get; }
    public string ObservedState { get; }

    public ServiceStopTimeoutException(string serviceName, string observedState, int timeoutMs)
        : base($"Windows service '{serviceName}' did not reach Stopped state within {timeoutMs}ms (observed state={observedState}).")
    {
        ServiceName = serviceName;
        ObservedState = observedState;
    }
}

public interface IServiceControllerAdapter
{
    ServiceRegistrationRecord? ReadRegistration();
    LiveServiceStatus QueryLiveServiceStatus(string serviceName);
    void StopService(string serviceName);
    ServiceRegistrationRecord RegisterOrSwitchService(
        string serviceName,
        string displayName,
        string version,
        long monotonicVersion,
        string versionDirectory,
        ServiceAccountMode accountMode);
    ServiceRegistrationRecord RegisterOrSwitchService(
        string serviceName,
        string displayName,
        string version,
        long monotonicVersion,
        string versionDirectory,
        ServiceAccountMode accountMode,
        bool enableEtwFps) => RegisterOrSwitchService(
            serviceName, displayName, version, monotonicVersion, versionDirectory, accountMode);
    ServiceRegistrationRecord DisableService(string serviceName);
    void DeleteService(string serviceName);
}

public interface IUninstallRegistryStore
{
    AddRemoveProgramsEntry? ReadEntry(string keyName);
    void WriteEntry(AddRemoveProgramsEntry entry);
    void DeleteEntry(string keyName);
}

public interface IPawnIoPresenceChecker
{
    bool IsPawnIoPresent();
}

public sealed class WindowsPawnIoPresenceChecker : IPawnIoPresenceChecker
{
    public bool IsPawnIoPresent()
    {
        try
        {
            using RegistryKey? key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\PawnIO", writable: false);
            return key is not null;
        }
        catch
        {
            return false;
        }
    }
}

/// <summary>
/// Hardened Windows Service Control Manager (SCM) &amp; Add/Remove Programs helper.
/// Builds quoted binary paths, SE_DACL_PROTECTED service DACLs, restricted service account settings,
/// Add/Remove Programs entries, and enforces clean 3-state disable/uninstall without ever uninstalling shared PawnIO.
/// </summary>
public static unsafe class ScmServiceRegistrationHelper
{
    public const string DefaultServiceName = "NeonCatSensorHost";
    public const string DefaultDisplayName = "NeonCat Open Sensor Host";
    public const string DefaultUninstallKeyName = "NeonCat.SensorHost";
    public const string DefaultServiceDescription =
        "Independent open-source read-only hardware sensor and optional ETW FPS telemetry host for NeonCat.OpenSensors.v1.";
    public const uint DefaultServiceStartType = Win32InstallerInterop.ServiceAutoStart;
    public const bool DefaultDelayedAutoStart = true;

    public static string GetDefaultProgramFilesInstallRoot() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "NeonCat.SensorHost");

    /// <summary>
    /// Formats a strictly quoted service command line:
    /// "&lt;versionDirectory&gt;\NeonCat.SensorHost.exe" --service [--enable-etw-fps]
    /// Rejects any embedded quote, newline, or control characters to prevent unquoted path hijacking.
    /// </summary>
    public static string FormatQuotedServiceCommandLine(string versionDirectory, bool enableEtwFps = false)
    {
        if (string.IsNullOrWhiteSpace(versionDirectory))
        {
            throw new ArgumentException("Version directory must not be empty.", nameof(versionDirectory));
        }

        string fullDir = Path.GetFullPath(versionDirectory);
        string exePath = Path.Combine(fullDir, "NeonCat.SensorHost.exe");
        if (exePath.Any(c => c == '"' || char.IsControl(c)))
        {
            throw new SecurityRejectionException("UNSAFE_SERVICE_BINARY_PATH", $"Rejected unsafe characters in service path '{exePath}'.");
        }

        return enableEtwFps
            ? $"\"{exePath}\" --service --enable-etw-fps"
            : $"\"{exePath}\" --service";
    }

    public static (string ServiceAccountName, uint ServiceSidType) ResolveAccountConfiguration(ServiceAccountMode mode) =>
        mode switch
        {
            ServiceAccountMode.RestrictedLocalService => (@"NT AUTHORITY\LocalService", Win32InstallerInterop.ServiceSidTypeRestricted),
            ServiceAccountMode.LocalSystemWithServiceSid => ("LocalSystem", Win32InstallerInterop.ServiceSidTypeUnrestricted),
            _ => throw new ArgumentOutOfRangeException(nameof(mode))
        };

    /// <summary>
    /// Resolves explicit non-null lpServiceStartName and empty lpPassword for CreateServiceW and ChangeServiceConfigW.
    /// Passing explicit "LocalSystem" with "" ensures ChangeServiceConfigW switches an existing service back to LocalSystem
    /// instead of treating null as "leave existing account unchanged".
    /// </summary>
    public static (string ServiceStartName, string Password, uint ServiceSidType) ResolveScmAccountParameters(ServiceAccountMode mode)
    {
        (string accountName, uint sidType) = ResolveAccountConfiguration(mode);
        return (accountName, string.Empty, sidType);
    }

    public static AddRemoveProgramsEntry BuildAddRemoveProgramsEntry(
        string installRoot,
        string version,
        string installerExecutablePath)
    {
        if (string.IsNullOrWhiteSpace(installRoot))
        {
            throw new SecurityRejectionException("INVALID_INSTALL_ROOT", "InstallRoot cannot be empty.");
        }

        string fullInstallRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(installRoot.Trim()));
        string? rootDir = Path.GetPathRoot(fullInstallRoot)?.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (string.IsNullOrEmpty(fullInstallRoot) ||
            string.Equals(fullInstallRoot, rootDir, StringComparison.OrdinalIgnoreCase))
        {
            throw new SecurityRejectionException("INVALID_INSTALL_ROOT", "InstallRoot cannot be a drive or filesystem root.");
        }

        string fullInstaller = Path.GetFullPath(installerExecutablePath);
        if (fullInstaller.Any(c => c == '"' || char.IsControl(c)))
        {
            throw new SecurityRejectionException("UNSAFE_UNINSTALL_PATH", "Uninstall executable path contains unsafe characters.");
        }

        return new AddRemoveProgramsEntry(
            RegistryKeyName: DefaultUninstallKeyName,
            DisplayName: "NeonCat Open Sensor Host",
            DisplayVersion: version,
            Publisher: "NeonCat Project",
            InstallLocation: fullInstallRoot,
            QuotedUninstallCommand: $"\"{fullInstaller}\" --uninstall --install-root \"{fullInstallRoot}\"",
            NoModify: true,
            NoRepair: true);
    }

    /// <summary>
    /// Builds an explicit SE_DACL_PROTECTED Win32 SECURITY_DESCRIPTOR for the SCM service object:
    /// - LocalSystem (S-1-5-18): SERVICE_ALL_ACCESS (0x000F01FF)
    /// - Builtin Administrators (S-1-5-32-544): SERVICE_ALL_ACCESS (0x000F01FF)
    /// - Authenticated Users (S-1-5-11): read-only SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_INTERROGATE | READ_CONTROL (0x00020085)
    /// </summary>
    public static NativeSecurityDescriptorBox BuildHardenedServiceSecurityDescriptor()
    {
        SecurityIdentifier systemSid = new(WellKnownSidType.LocalSystemSid, null);
        SecurityIdentifier adminsSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);
        SecurityIdentifier authUsersSid = new(WellKnownSidType.AuthenticatedUserSid, null);

        (SecurityIdentifier Sid, uint Mask)[] aces =
        [
            (systemSid, Win32InstallerInterop.ServiceAllAccess),
            (adminsSid, Win32InstallerInterop.ServiceAllAccess),
            (authUsersSid, Win32InstallerInterop.ServiceReadOnlyAuditMask)
        ];

        List<nint> allocations = [];
        try
        {
            nint pSd = Marshal.AllocHGlobal(64);
            allocations.Add(pSd);
            new Span<byte>((void*)pSd, 64).Clear();

            if (!Win32InstallerInterop.InitializeSecurityDescriptor(pSd, Win32InstallerInterop.SecurityDescriptorRevision))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "InitializeSecurityDescriptor failed.");
            }

            int aclSize = 8;
            List<(nint SidPtr, uint Mask)> nativeAces = [];
            foreach ((SecurityIdentifier sid, uint mask) in aces)
            {
                byte[] sidBytes = new byte[sid.BinaryLength];
                sid.GetBinaryForm(sidBytes, 0);
                nint pSid = Marshal.AllocHGlobal(sidBytes.Length);
                allocations.Add(pSid);
                Marshal.Copy(sidBytes, 0, pSid, sidBytes.Length);
                nativeAces.Add((pSid, mask));
                aclSize += 8 + sidBytes.Length;
            }
            aclSize = (aclSize + 3) & ~3;

            nint pAcl = Marshal.AllocHGlobal(aclSize);
            allocations.Add(pAcl);
            new Span<byte>((void*)pAcl, aclSize).Clear();

            if (!Win32InstallerInterop.InitializeAcl(pAcl, (uint)aclSize, Win32InstallerInterop.AclRevision))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "InitializeAcl failed.");
            }

            foreach ((nint pSid, uint mask) in nativeAces)
            {
                if (!Win32InstallerInterop.AddAccessAllowedAce(pAcl, Win32InstallerInterop.AclRevision, mask, pSid))
                {
                    throw new Win32Exception(Marshal.GetLastPInvokeError(), "AddAccessAllowedAce failed.");
                }
            }

            if (!Win32InstallerInterop.SetSecurityDescriptorDacl(pSd, bDaclPresent: true, pAcl, bDaclDefaulted: false))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "SetSecurityDescriptorDacl failed.");
            }

            if (!Win32InstallerInterop.SetSecurityDescriptorControl(
                    pSd,
                    Win32InstallerInterop.SeDaclProtected,
                    Win32InstallerInterop.SeDaclProtected))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "SetSecurityDescriptorControl(SE_DACL_PROTECTED) failed.");
            }

            return new NativeSecurityDescriptorBox(pSd, allocations);
        }
        catch
        {
            foreach (nint ptr in allocations)
            {
                if (ptr != nint.Zero)
                {
                    Marshal.FreeHGlobal(ptr);
                }
            }
            throw;
        }
    }

    public static ServiceDaclAuditReport AuditServiceSecurityDescriptor(NativeSecurityDescriptorBox sdBox)
    {
        if (!Win32InstallerInterop.GetSecurityDescriptorControl(sdBox.Pointer, out ushort control, out _))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "GetSecurityDescriptorControl failed.");
        }

        if (!Win32InstallerInterop.GetSecurityDescriptorDacl(sdBox.Pointer, out bool daclPresent, out nint pAcl, out _) ||
            !daclPresent || pAcl == nint.Zero)
        {
            throw new InvalidOperationException("Service security descriptor has no explicit DACL.");
        }

        if (!Win32InstallerInterop.GetAclInformation(
                pAcl,
                out Win32InstallerInterop.AclSizeInformation aclInfo,
                (uint)Marshal.SizeOf<Win32InstallerInterop.AclSizeInformation>(),
                Win32InstallerInterop.AclSizeInformationClass))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "GetAclInformation failed.");
        }

        List<ServiceDaclAceAudit> aces = new((int)aclInfo.AceCount);
        for (uint i = 0; i < aclInfo.AceCount; i++)
        {
            if (!Win32InstallerInterop.GetAce(pAcl, i, out nint pAce))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), $"GetAce({i}) failed.");
            }

            Win32InstallerInterop.AccessAllowedAcePrefix prefix =
                Marshal.PtrToStructure<Win32InstallerInterop.AccessAllowedAcePrefix>(pAce);
            nint pSid = pAce + 8;
            if (!Win32InstallerInterop.ConvertSidToStringSid(pSid, out nint pStr))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "ConvertSidToStringSidW failed.");
            }

            string sidStr;
            try
            {
                sidStr = Marshal.PtrToStringUni(pStr) ?? string.Empty;
            }
            finally
            {
                Win32InstallerInterop.LocalFree(pStr);
            }

            aces.Add(new ServiceDaclAceAudit(sidStr, prefix.Header.AceType, prefix.Mask));
        }

        bool daclProtected = (control & Win32InstallerInterop.SeDaclProtected) != 0;
        return new ServiceDaclAuditReport(daclProtected, aces);
    }
}

/// <summary>
/// Live Windows SCM adapter used during elevated installation and service management.
/// </summary>
public sealed unsafe class WindowsScmServiceAdapter : IServiceControllerAdapter
{
    private readonly string _stateFilePath;

    public WindowsScmServiceAdapter(string stateFilePath)
    {
        _stateFilePath = stateFilePath;
    }

    public ServiceRegistrationRecord? ReadRegistration()
    {
        if (!File.Exists(_stateFilePath))
        {
            return null;
        }

        return JsonSerializer.Deserialize(File.ReadAllBytes(_stateFilePath), InstallJsonContext.Default.ServiceRegistrationRecord);
    }

    public LiveServiceStatus QueryLiveServiceStatus(string serviceName)
    {
        nint scm = Win32InstallerInterop.OpenSCManager(null, null, Win32InstallerInterop.ScManagerConnect);
        if (scm == nint.Zero)
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "OpenSCManagerW failed.");
        }

        try
        {
            nint svc = Win32InstallerInterop.OpenService(
                scm,
                serviceName,
                Win32InstallerInterop.ServiceQueryStatus | Win32InstallerInterop.ServiceQueryConfig);
            if (svc == nint.Zero)
            {
                int err = Marshal.GetLastPInvokeError();
                if (err == Win32InstallerInterop.ErrorServiceDoesNotExist)
                {
                    return new LiveServiceStatus(false, "NotInstalled", 0, null, null);
                }

                throw new Win32Exception(err, $"OpenServiceW('{serviceName}') failed.");
            }

            try
            {
                if (!Win32InstallerInterop.QueryServiceStatusEx(
                        svc,
                        Win32InstallerInterop.ScStatusProcessInfo,
                        out Win32InstallerInterop.ServiceStatusProcess ssp,
                        (uint)Marshal.SizeOf<Win32InstallerInterop.ServiceStatusProcess>(),
                        out _))
                {
                    throw new Win32Exception(Marshal.GetLastPInvokeError(), $"QueryServiceStatusEx('{serviceName}') failed.");
                }

                string? binaryCmd = QueryServiceBinaryCommandLine(svc);
                uint pid = ssp.CurrentState == Win32InstallerInterop.ServiceRunning ? ssp.ProcessId : 0u;
                string? imagePath = pid != 0 ? TryQueryProcessImagePath(pid) : null;
                return new LiveServiceStatus(
                    Exists: true,
                    RuntimeState: FormatServiceState(ssp.CurrentState),
                    ProcessId: pid,
                    BinaryCommandLine: binaryCmd,
                    ProcessImagePath: imagePath);
            }
            finally
            {
                Win32InstallerInterop.CloseServiceHandle(svc);
            }
        }
        finally
        {
            Win32InstallerInterop.CloseServiceHandle(scm);
        }
    }

    public void StopService(string serviceName)
    {
        nint scm = Win32InstallerInterop.OpenSCManager(null, null, Win32InstallerInterop.ScManagerConnect);
        if (scm == nint.Zero)
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "OpenSCManagerW failed.");
        }

        try
        {
            nint svc = Win32InstallerInterop.OpenService(
                scm,
                serviceName,
                Win32InstallerInterop.ServiceStop | Win32InstallerInterop.ServiceQueryStatus);
            if (svc == nint.Zero)
            {
                int err = Marshal.GetLastPInvokeError();
                if (err == Win32InstallerInterop.ErrorServiceDoesNotExist)
                {
                    return;
                }
                throw new Win32Exception(err, $"OpenServiceW('{serviceName}') failed.");
            }

            try
            {
                bool hasStatus = Win32InstallerInterop.QueryServiceStatusEx(
                    svc,
                    Win32InstallerInterop.ScStatusProcessInfo,
                    out Win32InstallerInterop.ServiceStatusProcess current,
                    (uint)Marshal.SizeOf<Win32InstallerInterop.ServiceStatusProcess>(),
                    out _);

                if (hasStatus && current.CurrentState == Win32InstallerInterop.ServiceStopped)
                {
                    return;
                }

                if (!hasStatus || current.CurrentState != Win32InstallerInterop.ServiceStopPending)
                {
                    if (!Win32InstallerInterop.ControlService(svc, Win32InstallerInterop.ServiceControlStop, out _))
                    {
                        int err = Marshal.GetLastPInvokeError();
                        if (err != Win32InstallerInterop.ErrorServiceNotActive)
                        {
                            throw new Win32Exception(err, $"ControlService(STOP, '{serviceName}') failed.");
                        }
                    }
                }

                const int stopTimeoutMs = 15_000;
                if (!WaitForServiceState(svc, Win32InstallerInterop.ServiceStopped, timeoutMs: stopTimeoutMs, out uint observedState))
                {
                    throw new ServiceStopTimeoutException(serviceName, FormatServiceState(observedState), stopTimeoutMs);
                }
            }
            finally
            {
                Win32InstallerInterop.CloseServiceHandle(svc);
            }
        }
        finally
        {
            Win32InstallerInterop.CloseServiceHandle(scm);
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
        (string scmAccountName, string scmPassword, uint sidType) = ScmServiceRegistrationHelper.ResolveScmAccountParameters(accountMode);

        nint scm = Win32InstallerInterop.OpenSCManager(null, null, Win32InstallerInterop.ScManagerAllAccess);
        if (scm == nint.Zero)
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "OpenSCManagerW(ALL_ACCESS) failed.");
        }

        try
        {
            nint svc = Win32InstallerInterop.OpenService(scm, serviceName, Win32InstallerInterop.ServiceAllAccess);
            if (svc == nint.Zero)
            {
                int openErr = Marshal.GetLastPInvokeError();
                if (openErr != Win32InstallerInterop.ErrorServiceDoesNotExist)
                {
                    throw new Win32Exception(openErr, $"OpenServiceW('{serviceName}') failed.");
                }

                svc = Win32InstallerInterop.CreateService(
                    scm,
                    serviceName,
                    displayName,
                    Win32InstallerInterop.ServiceAllAccess,
                    Win32InstallerInterop.ServiceWin32OwnProcess,
                    ScmServiceRegistrationHelper.DefaultServiceStartType,
                    Win32InstallerInterop.ServiceErrorNormal,
                    quotedCmd,
                    null,
                    nint.Zero,
                    null,
                    scmAccountName,
                    scmPassword);

                if (svc == nint.Zero)
                {
                    throw new Win32Exception(Marshal.GetLastPInvokeError(), $"CreateServiceW('{serviceName}') failed.");
                }
            }
            else
            {
                if (!Win32InstallerInterop.ChangeServiceConfig(
                        svc,
                        Win32InstallerInterop.ServiceWin32OwnProcess,
                        ScmServiceRegistrationHelper.DefaultServiceStartType,
                        Win32InstallerInterop.ServiceErrorNormal,
                        quotedCmd,
                        null,
                        nint.Zero,
                        null,
                        scmAccountName,
                        scmPassword,
                        displayName))
                {
                    int err = Marshal.GetLastPInvokeError();
                    Win32InstallerInterop.CloseServiceHandle(svc);
                    throw new Win32Exception(err, $"ChangeServiceConfigW('{serviceName}') failed.");
                }
            }

            try
            {
                Win32InstallerInterop.ServiceDelayedAutoStartInfo delayedInfo = new()
                {
                    DelayedAutostart = ScmServiceRegistrationHelper.DefaultDelayedAutoStart ? 1 : 0
                };
                if (!Win32InstallerInterop.ChangeServiceConfig2(
                        svc,
                        Win32InstallerInterop.ServiceConfigDelayedAutoStartInfo,
                        (nint)(&delayedInfo)))
                {
                    throw new Win32Exception(Marshal.GetLastPInvokeError(), "ChangeServiceConfig2W(SERVICE_CONFIG_DELAYED_AUTO_START_INFO) failed.");
                }

                Win32InstallerInterop.ServiceSidInfo sidInfo = new() { ServiceSidType = sidType };
                if (!Win32InstallerInterop.ChangeServiceConfig2(svc, Win32InstallerInterop.ServiceConfigServiceSidInfo, (nint)(&sidInfo)))
                {
                    throw new Win32Exception(Marshal.GetLastPInvokeError(), "ChangeServiceConfig2W(SERVICE_CONFIG_SERVICE_SID_INFO) failed.");
                }

                nint descStr = Marshal.StringToHGlobalUni(ScmServiceRegistrationHelper.DefaultServiceDescription);
                try
                {
                    Win32InstallerInterop.ServiceDescription desc = new() { Description = descStr };
                    Win32InstallerInterop.ChangeServiceConfig2(svc, Win32InstallerInterop.ServiceConfigDescription, (nint)(&desc));
                }
                finally
                {
                    Marshal.FreeHGlobal(descStr);
                }

                using NativeSecurityDescriptorBox sdBox = ScmServiceRegistrationHelper.BuildHardenedServiceSecurityDescriptor();
                if (!Win32InstallerInterop.SetServiceObjectSecurity(
                        svc,
                        Win32InstallerInterop.DaclSecurityInformation | Win32InstallerInterop.ProtectedDaclSecurityInformation,
                        sdBox.Pointer))
                {
                    throw new Win32Exception(Marshal.GetLastPInvokeError(), "SetServiceObjectSecurity failed.");
                }

                if (Win32InstallerInterop.QueryServiceStatusEx(
                        svc,
                        Win32InstallerInterop.ScStatusProcessInfo,
                        out Win32InstallerInterop.ServiceStatusProcess preStartStatus,
                        (uint)Marshal.SizeOf<Win32InstallerInterop.ServiceStatusProcess>(),
                        out _) &&
                    preStartStatus.CurrentState != Win32InstallerInterop.ServiceStopped)
                {
                    throw new InvalidOperationException(
                        $"Refusing to start switched service '{serviceName}' because existing service is in state {FormatServiceState(preStartStatus.CurrentState)} (pid={preStartStatus.ProcessId}).");
                }

                if (!Win32InstallerInterop.StartService(svc, 0, nint.Zero))
                {
                    int err = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(err, $"StartServiceW('{serviceName}') failed.");
                }

                if (!WaitForServiceState(svc, Win32InstallerInterop.ServiceRunning, timeoutMs: 15_000, out uint actualState))
                {
                    throw new InvalidOperationException(
                        $"Windows service '{serviceName}' did not reach Running state within 15000ms (observed state={FormatServiceState(actualState)}).");
                }

                if (!Win32InstallerInterop.QueryServiceStatusEx(
                        svc,
                        Win32InstallerInterop.ScStatusProcessInfo,
                        out Win32InstallerInterop.ServiceStatusProcess runningStatus,
                        (uint)Marshal.SizeOf<Win32InstallerInterop.ServiceStatusProcess>(),
                        out _) ||
                    runningStatus.CurrentState != Win32InstallerInterop.ServiceRunning ||
                    runningStatus.ProcessId == 0)
                {
                    throw new InvalidOperationException(
                        $"Windows service '{serviceName}' reported Running without an active process ID.");
                }
            }
            finally
            {
                Win32InstallerInterop.CloseServiceHandle(svc);
            }
        }
        finally
        {
            Win32InstallerInterop.CloseServiceHandle(scm);
        }

        ServiceRegistrationRecord rec = new(
            ServiceName: serviceName,
            DisplayName: displayName,
            ActiveVersion: version,
            ActiveMonotonicVersion: monotonicVersion,
            QuotedBinaryCommandLine: quotedCmd,
            ServiceAccount: scmAccountName,
            ServiceSidType: sidType,
            ScmDaclHardened: true,
            LifecycleState: SensorHostInstallLifecycleState.Active,
            RuntimeState: "Running",
            UpdatedAtUtc: DateTimeOffset.UtcNow.ToString("O"));

        SaveRecord(rec);
        return rec;
    }

    public ServiceRegistrationRecord DisableService(string serviceName)
    {
        StopService(serviceName);
        nint scm = Win32InstallerInterop.OpenSCManager(null, null, Win32InstallerInterop.ScManagerConnect);
        if (scm == nint.Zero)
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "OpenSCManagerW failed.");
        }

        string? liveBinaryCmd = null;
        bool serviceExisted = false;
        try
        {
            nint svc = Win32InstallerInterop.OpenService(
                scm,
                serviceName,
                Win32InstallerInterop.ServiceChangeConfig | Win32InstallerInterop.ServiceQueryConfig);
            if (svc == nint.Zero)
            {
                int err = Marshal.GetLastPInvokeError();
                if (err != Win32InstallerInterop.ErrorServiceDoesNotExist)
                {
                    throw new Win32Exception(err, $"OpenServiceW('{serviceName}') failed.");
                }
            }
            else
            {
                serviceExisted = true;
                try
                {
                    liveBinaryCmd = QueryServiceBinaryCommandLine(svc);
                    if (!Win32InstallerInterop.ChangeServiceConfig(
                            svc,
                            Win32InstallerInterop.ServiceNoChange,
                            Win32InstallerInterop.ServiceDisabled,
                            Win32InstallerInterop.ServiceNoChange,
                            null, null, nint.Zero, null, null, null, null))
                    {
                        throw new Win32Exception(Marshal.GetLastPInvokeError(), "ChangeServiceConfigW(SERVICE_DISABLED) failed.");
                    }
                }
                finally
                {
                    Win32InstallerInterop.CloseServiceHandle(svc);
                }
            }
        }
        finally
        {
            Win32InstallerInterop.CloseServiceHandle(scm);
        }

        ServiceRegistrationRecord? existing = ReadRegistration();
        if (existing is not null)
        {
            ServiceRegistrationRecord updated = existing with
            {
                LifecycleState = SensorHostInstallLifecycleState.Disabled,
                RuntimeState = "Stopped",
                UpdatedAtUtc = DateTimeOffset.UtcNow.ToString("O")
            };
            SaveRecord(updated);
            return updated;
        }

        if (serviceExisted && !string.IsNullOrWhiteSpace(liveBinaryCmd))
        {
            ServiceRegistrationRecord recovered = new(
                serviceName,
                ScmServiceRegistrationHelper.DefaultDisplayName,
                "unknown",
                0,
                liveBinaryCmd,
                @"NT AUTHORITY\LocalService",
                Win32InstallerInterop.ServiceSidTypeRestricted,
                true,
                SensorHostInstallLifecycleState.Disabled,
                "Stopped",
                DateTimeOffset.UtcNow.ToString("O"));
            SaveRecord(recovered);
            return recovered;
        }

        // Never fabricate and persist a service-config.json with an empty QuotedBinaryCommandLine
        // when no registration exists in either local state or live SCM.
        return new ServiceRegistrationRecord(
            serviceName,
            ScmServiceRegistrationHelper.DefaultDisplayName,
            "unknown",
            0,
            string.Empty,
            @"NT AUTHORITY\LocalService",
            Win32InstallerInterop.ServiceSidTypeRestricted,
            false,
            serviceExisted ? SensorHostInstallLifecycleState.Disabled : SensorHostInstallLifecycleState.Uninstalled,
            serviceExisted ? "Stopped" : "NotInstalled",
            DateTimeOffset.UtcNow.ToString("O"));
    }

    public void DeleteService(string serviceName)
    {
        StopService(serviceName);
        nint scm = Win32InstallerInterop.OpenSCManager(null, null, Win32InstallerInterop.ScManagerConnect);
        if (scm == nint.Zero)
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "OpenSCManagerW failed.");
        }

        try
        {
            nint svc = Win32InstallerInterop.OpenService(scm, serviceName, Win32InstallerInterop.Delete);
            if (svc == nint.Zero)
            {
                int err = Marshal.GetLastPInvokeError();
                if (err != Win32InstallerInterop.ErrorServiceDoesNotExist)
                {
                    throw new Win32Exception(err, $"OpenServiceW('{serviceName}') failed.");
                }
            }
            else
            {
                try
                {
                    if (!Win32InstallerInterop.DeleteService(svc))
                    {
                        int delErr = Marshal.GetLastPInvokeError();
                        if (delErr != Win32InstallerInterop.ErrorServiceDoesNotExist)
                        {
                            throw new Win32Exception(delErr, $"DeleteService('{serviceName}') failed.");
                        }
                    }
                }
                finally
                {
                    Win32InstallerInterop.CloseServiceHandle(svc);
                }
            }
        }
        finally
        {
            Win32InstallerInterop.CloseServiceHandle(scm);
        }

        if (File.Exists(_stateFilePath))
        {
            File.Delete(_stateFilePath);
        }
    }

    private static bool WaitForServiceState(nint svc, uint desiredState, int timeoutMs, out uint lastObservedState) =>
        WaitForServiceState(
            () =>
            {
                bool ok = Win32InstallerInterop.QueryServiceStatusEx(
                    svc,
                    Win32InstallerInterop.ScStatusProcessInfo,
                    out Win32InstallerInterop.ServiceStatusProcess ssp,
                    (uint)Marshal.SizeOf<Win32InstallerInterop.ServiceStatusProcess>(),
                    out _);
                return (ok, ok ? ssp.CurrentState : 0u);
            },
            desiredState,
            timeoutMs,
            out lastObservedState);

    internal static bool WaitForServiceState(
        Func<(bool Ok, uint State)> queryStatus,
        uint desiredState,
        int timeoutMs,
        out uint lastObservedState,
        Func<long>? clockMs = null,
        Action<int>? sleep = null)
    {
        Func<long> now = clockMs ?? (() => Environment.TickCount64);
        Action<int> delay = sleep ?? Thread.Sleep;
        lastObservedState = 0;

        long deadline = now() + Math.Max(0, timeoutMs);
        while (true)
        {
            (bool ok, uint currentState) = queryStatus();
            if (ok)
            {
                lastObservedState = currentState;
                if (currentState == desiredState)
                {
                    return true;
                }
            }

            if (now() >= deadline)
            {
                return false;
            }

            delay(100);
        }
    }

    internal static string FormatServiceState(uint state) =>
        state switch
        {
            Win32InstallerInterop.ServiceStopped => "Stopped",
            2 => "StartPending",
            3 => "StopPending",
            Win32InstallerInterop.ServiceRunning => "Running",
            5 => "ContinuePending",
            6 => "PausePending",
            7 => "Paused",
            _ => $"Unknown({state})"
        };

    private static string? QueryServiceBinaryCommandLine(nint svc)
    {
        uint bytesNeeded = 0;
        if (!Win32InstallerInterop.QueryServiceConfig(svc, nint.Zero, 0, out bytesNeeded))
        {
            int err = Marshal.GetLastPInvokeError();
            if (err != Win32InstallerInterop.ErrorInsufficientBuffer || bytesNeeded == 0)
            {
                return null;
            }
        }

        if (bytesNeeded == 0 || bytesNeeded > 64 * 1024)
        {
            return null;
        }

        nint buffer = Marshal.AllocHGlobal((int)bytesNeeded);
        try
        {
            if (!Win32InstallerInterop.QueryServiceConfig(svc, buffer, bytesNeeded, out _))
            {
                return null;
            }

            Win32InstallerInterop.QueryServiceConfigStruct cfg =
                Marshal.PtrToStructure<Win32InstallerInterop.QueryServiceConfigStruct>(buffer);
            return cfg.BinaryPathName != nint.Zero ? Marshal.PtrToStringUni(cfg.BinaryPathName) : null;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static string? TryQueryProcessImagePath(uint processId)
    {
        if (processId == 0)
        {
            return null;
        }

        nint hProcess = Win32InstallerInterop.OpenProcess(Win32InstallerInterop.ProcessQueryLimitedInformation, false, processId);
        if (hProcess == nint.Zero)
        {
            return null;
        }

        try
        {
            uint capacity = 1024;
            char* buf = stackalloc char[(int)capacity];
            if (!Win32InstallerInterop.QueryFullProcessImageName(hProcess, 0, buf, ref capacity) || capacity == 0)
            {
                return null;
            }

            return new string(buf, 0, (int)capacity);
        }
        finally
        {
            Win32InstallerInterop.CloseHandle(hProcess);
        }
    }

    private void SaveRecord(ServiceRegistrationRecord rec)
    {
        string? dir = Path.GetDirectoryName(_stateFilePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(rec, InstallJsonContext.Default.ServiceRegistrationRecord);
        string tempPath = $"{_stateFilePath}.tmp.{Guid.NewGuid():N}";
        using (FileStream fs = new(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        {
            fs.Write(bytes, 0, bytes.Length);
            fs.Flush(flushToDisk: true);
        }
        File.Move(tempPath, _stateFilePath, overwrite: true);
    }
}

/// <summary>
/// Isolated file-backed SCM adapter for non-elevated self-test and unit testing.
/// Validates quoted command lines and builds real SE_DACL_PROTECTED Win32 service DACLs on every registration.
/// </summary>
public sealed class FileBackedServiceAdapter : IServiceControllerAdapter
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
        string? imagePath = ExtractQuotedExecutablePath(rec.QuotedBinaryCommandLine);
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

    internal static string? ExtractQuotedExecutablePath(string? quotedCommandLine)
    {
        if (string.IsNullOrWhiteSpace(quotedCommandLine))
        {
            return null;
        }

        string trimmed = quotedCommandLine.Trim();
        if (trimmed.StartsWith('"'))
        {
            int endQuote = trimmed.IndexOf('"', 1);
            if (endQuote > 1)
            {
                return trimmed[1..endQuote];
            }
        }

        int space = trimmed.IndexOf(' ');
        return space > 0 ? trimmed[..space] : trimmed;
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

public sealed class WindowsUninstallRegistryStore : IUninstallRegistryStore
{
    private const string UninstallRootPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    public AddRemoveProgramsEntry? ReadEntry(string keyName)
    {
        using RegistryKey? key = Registry.LocalMachine.OpenSubKey($@"{UninstallRootPath}\{keyName}", writable: false);
        if (key is null)
        {
            return null;
        }

        return new AddRemoveProgramsEntry(
            RegistryKeyName: keyName,
            DisplayName: key.GetValue("DisplayName") as string ?? string.Empty,
            DisplayVersion: key.GetValue("DisplayVersion") as string ?? string.Empty,
            Publisher: key.GetValue("Publisher") as string ?? string.Empty,
            InstallLocation: key.GetValue("InstallLocation") as string ?? string.Empty,
            QuotedUninstallCommand: key.GetValue("UninstallString") as string ?? string.Empty,
            NoModify: key.GetValue("NoModify") is int nm && nm != 0,
            NoRepair: key.GetValue("NoRepair") is int nr && nr != 0);
    }

    public void WriteEntry(AddRemoveProgramsEntry entry)
    {
        using RegistryKey key = Registry.LocalMachine.CreateSubKey($@"{UninstallRootPath}\{entry.RegistryKeyName}", writable: true);
        key.SetValue("DisplayName", entry.DisplayName, RegistryValueKind.String);
        key.SetValue("DisplayVersion", entry.DisplayVersion, RegistryValueKind.String);
        key.SetValue("Publisher", entry.Publisher, RegistryValueKind.String);
        key.SetValue("InstallLocation", entry.InstallLocation, RegistryValueKind.String);
        key.SetValue("UninstallString", entry.QuotedUninstallCommand, RegistryValueKind.String);
        key.SetValue("NoModify", entry.NoModify ? 1 : 0, RegistryValueKind.DWord);
        key.SetValue("NoRepair", entry.NoRepair ? 1 : 0, RegistryValueKind.DWord);
    }

    public void DeleteEntry(string keyName)
    {
        Registry.LocalMachine.DeleteSubKeyTree($@"{UninstallRootPath}\{keyName}", throwOnMissingSubKey: false);
    }
}

public sealed class FileBackedUninstallRegistryStore : IUninstallRegistryStore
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
