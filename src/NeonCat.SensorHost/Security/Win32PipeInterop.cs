using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace NeonCat.SensorHost.Security;

public static unsafe partial class Win32PipeInterop
{
    public static readonly nint InvalidHandleValue = new(-1);

    // Win32 error codes
    public const int ErrorSuccess = 0;
    public const int ErrorAccessDenied = 5;
    public const int ErrorCallNotImplemented = 120;
    public const int ErrorInsufficientBuffer = 122;
    public const int ErrorPipeBusy = 231;
    public const int ErrorNoData = 232;
    public const int ErrorMoreData = 234;
    public const int ErrorServiceDoesNotExist = 1060;
    public const int ErrorWmiInstanceNotFound = 4201;

    // File / Pipe specific access rights (winnt.h)
    public const uint FileReadData = 0x00000001;
    public const uint FileWriteData = 0x00000002;
    public const uint FileAppendData = 0x00000004;
    public const uint FileCreatePipeInstance = 0x00000004;
    public const uint FileReadEa = 0x00000008;
    public const uint FileWriteEa = 0x00000010;
    public const uint FileExecute = 0x00000020;
    public const uint FileDeleteChild = 0x00000040;
    public const uint FileReadAttributes = 0x00000080;
    public const uint FileWriteAttributes = 0x00000100;

    // Standard & generic access rights (winnt.h)
    public const uint Delete = 0x00010000;
    public const uint ReadControl = 0x00020000;
    public const uint WriteDac = 0x00040000;
    public const uint WriteOwner = 0x00080000;
    public const uint Synchronize = 0x00100000;
    public const uint StandardRightsRequired = 0x000F0000;
    public const uint FileAllAccess = StandardRightsRequired | Synchronize | 0x000001FF; // 0x001F01FF
    public const uint GenericAll = 0x10000000;
    public const uint GenericExecute = 0x20000000;
    public const uint GenericWrite = 0x40000000;
    public const uint GenericRead = 0x80000000;

    /// <summary>
    /// Authorized client pipe DACL mask:
    /// FILE_READ_DATA (0x1) | FILE_WRITE_DATA (0x2) | FILE_READ_ATTRIBUTES (0x80) | SYNCHRONIZE (0x100000) = 0x00100083.
    /// Excludes FILE_CREATE_PIPE_INSTANCE (0x4), WRITE_DAC, WRITE_OWNER, and GENERIC_WRITE.
    /// </summary>
    public const uint AuthorizedClientPipeDaclMask =
        FileReadData | FileWriteData | FileReadAttributes | Synchronize; // 0x00100083

    /// <summary>
    /// Least-privilege client CreateFileW desired access:
    /// FILE_READ_DATA (0x1) | FILE_WRITE_DATA (0x2) | FILE_READ_ATTRIBUTES (0x80) = 0x00000083.
    /// </summary>
    public const uint AuthorizedClientPipeOpenAccess =
        FileReadData | FileWriteData | FileReadAttributes; // 0x00000083

    // Named Pipe open & pipe mode flags
    public const uint PipeAccessDuplex = 0x00000003;
    public const uint FileFlagFirstPipeInstance = 0x00080000;
    public const uint FileFlagOverlapped = 0x40000000;

    public const uint PipeTypeByte = 0x00000000;
    public const uint PipeReadModeByte = 0x00000000;
    public const uint PipeWait = 0x00000000;
    public const uint PipeRejectRemoteClients = 0x00000008;

    public const uint OpenExisting = 3;
    public const uint OpenAlways = 4;
    public const uint FileShareRead = 0x00000001;
    public const uint FileShareWrite = 0x00000002;
    public const uint FileShareDelete = 0x00000004;
    public const uint FileAttributeDirectory = 0x00000010;
    public const uint FileAttributeReparsePoint = 0x00000400;
    public const uint FileFlagOpenReparsePoint = 0x00200000;
    public const uint FileFlagBackupSemantics = 0x02000000;
    public const uint FileTypeDisk = 0x00000001;
    public const uint SecuritySqosPresent = 0x00100000;
    public const uint SecurityIdentification = 0x00010000;

    // Security descriptor & ACL constants
    public const uint SecurityDescriptorRevision = 1;
    public const uint AclRevision = 2;
    public const ushort SeDaclProtected = 0x1000;
    public const uint SeFileObject = 1;
    public const uint SeKernelObject = 6;
    public const uint OwnerSecurityInformation = 0x00000001;
    public const uint DaclSecurityInformation = 0x00000004;
    public const uint AclSizeInformationClass = 2;
    public const byte AccessAllowedAceType = 0;

    // Process & Token constants
    public const uint ProcessQueryLimitedInformation = 0x1000;
    public const uint TokenQuery = 0x0008;
    public const uint TokenUserClass = 1;
    public const uint TokenImpersonationLevelClass = 9;
    public const int SecurityImpersonationLevelAnonymous = 0;
    public const int SecurityImpersonationLevelIdentification = 1;

    // SCM read-only & service host constants
    public const uint ScManagerConnect = 0x0001;
    public const uint ServiceQueryStatus = 0x0004;
    public const uint ServiceWin32OwnProcess = 0x00000010;
    public const uint ServiceStartPending = 0x00000002;
    public const uint ServiceStopPending = 0x00000003;
    public const uint ServiceRunning = 0x00000004;
    public const uint ServiceStopped = 0x00000001;
    public const uint ServiceAcceptStop = 0x00000001;
    public const uint ServiceAcceptShutdown = 0x00000004;
    public const uint ServiceControlStop = 0x00000001;
    public const uint ServiceControlInterrogate = 0x00000004;
    public const uint ServiceControlShutdown = 0x00000005;
    public const uint ScStatusProcessInfo = 0;

    // ETW ControlTraceW constants
    public const uint EventTraceControlQuery = 0;
    public const uint EventTraceControlStop = 1;
    public const uint WnodeFlagTracedGuid = 0x00020000;

    [StructLayout(LayoutKind.Sequential)]
    public struct SecurityAttributes
    {
        public uint Length;
        public nint SecurityDescriptor;
        public int InheritHandle;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct AclSizeInformation
    {
        public uint AceCount;
        public uint AclBytesInUse;
        public uint AclBytesFree;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct AceHeader
    {
        public byte AceType;
        public byte AceFlags;
        public ushort AceSize;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct AccessAllowedAcePrefix
    {
        public AceHeader Header;
        public uint Mask;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FileTime
    {
        public uint LowDateTime;
        public uint HighDateTime;

        public ulong ToUInt64() => ((ulong)HighDateTime << 32) | LowDateTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct ByHandleFileInformation
    {
        public uint FileAttributes;
        public FileTime CreationTime;
        public FileTime LastAccessTime;
        public FileTime LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SidAndAttributes
    {
        public nint Sid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct ServiceStatus
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct ServiceStatusProcess
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
        public uint ProcessId;
        public uint ServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct ServiceTableEntry
    {
        public nint ServiceName;
        public delegate* unmanaged[Stdcall]<uint, nint, void> ServiceProc;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct WnodeHeader
    {
        public uint BufferSize;
        public uint ProviderId;
        public ulong HistoricalContext;
        public long TimeStamp;
        public Guid Guid;
        public uint ClientContext;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct EventTraceProperties
    {
        public WnodeHeader Wnode;
        public uint BufferSize;
        public uint MinimumBuffers;
        public uint MaximumBuffers;
        public uint MaximumFileSize;
        public uint LogFileMode;
        public uint FlushTimer;
        public uint EnableFlags;
        public int AgeLimit;
        public uint NumberOfBuffers;
        public uint FreeBuffers;
        public uint EventsLost;
        public uint BuffersWritten;
        public uint LogBuffersLost;
        public uint RealTimeBuffersLost;
        public nint LoggerThreadId;
        public uint LogFileNameOffset;
        public uint LoggerNameOffset;
    }

    // kernel32.dll

    [LibraryImport("kernel32.dll", EntryPoint = "CreateNamedPipeW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    public static partial nint CreateNamedPipe(
        string lpName,
        uint dwOpenMode,
        uint dwPipeMode,
        uint nMaxInstances,
        uint nOutBufferSize,
        uint nInBufferSize,
        uint nDefaultTimeOut,
        ref SecurityAttributes lpSecurityAttributes);

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    public static partial nint CreateFile(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        nint lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        nint hTemplateFile);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetFileInformationByHandle(
        SafeFileHandle hFile,
        out ByHandleFileInformation lpFileInformation);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    public static partial uint GetFileType(SafeFileHandle hFile);

    [LibraryImport("kernel32.dll", EntryPoint = "WaitNamedPipeW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool WaitNamedPipe(string lpNamedPipeName, uint nTimeOut);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetNamedPipeServerProcessId(SafeHandle pipe, out uint serverProcessId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetNamedPipeClientProcessId(SafeHandle pipe, out uint clientProcessId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetNamedPipeClientSessionId(SafeHandle pipe, out uint clientSessionId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool DisconnectNamedPipe(SafeHandle hNamedPipe);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool ProcessIdToSessionId(uint dwProcessId, out uint pSessionId);

    [LibraryImport("kernel32.dll")]
    public static partial uint WTSGetActiveConsoleSessionId();

    [LibraryImport("kernel32.dll", SetLastError = true)]
    public static partial nint OpenProcess(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        uint dwProcessId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetProcessTimes(
        nint hProcess,
        out FileTime lpCreationTime,
        out FileTime lpExitTime,
        out FileTime lpKernelTime,
        out FileTime lpUserTime);

    [LibraryImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool QueryFullProcessImageName(
        nint hProcess,
        uint dwFlags,
        char* lpExeName,
        ref uint lpdwSize);

    [LibraryImport("kernel32.dll")]
    public static partial nint GetCurrentThread();

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CloseHandle(nint hObject);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    public static partial nint LocalFree(nint hMem);

    // advapi32.dll — Security descriptors, ACLs, SIDs, Token inspection

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool InitializeSecurityDescriptor(nint pSecurityDescriptor, uint dwRevision);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool SetSecurityDescriptorDacl(
        nint pSecurityDescriptor,
        [MarshalAs(UnmanagedType.Bool)] bool bDaclPresent,
        nint pDacl,
        [MarshalAs(UnmanagedType.Bool)] bool bDaclDefaulted);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool SetSecurityDescriptorOwner(
        nint pSecurityDescriptor,
        nint pOwner,
        [MarshalAs(UnmanagedType.Bool)] bool bOwnerDefaulted);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool SetSecurityDescriptorControl(
        nint pSecurityDescriptor,
        ushort controlBitsOfInterest,
        ushort controlBitsToSet);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetSecurityDescriptorControl(
        nint pSecurityDescriptor,
        out ushort pControl,
        out uint lpdwRevision);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetSecurityDescriptorOwner(
        nint pSecurityDescriptor,
        out nint pOwner,
        [MarshalAs(UnmanagedType.Bool)] out bool lpbOwnerDefaulted);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetSecurityDescriptorDacl(
        nint pSecurityDescriptor,
        [MarshalAs(UnmanagedType.Bool)] out bool lpbDaclPresent,
        out nint pDacl,
        [MarshalAs(UnmanagedType.Bool)] out bool lpbDaclDefaulted);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool InitializeAcl(nint pAcl, uint nAclLength, uint dwAclRevision);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool AddAccessAllowedAce(nint pAcl, uint dwAceRevision, uint accessMask, nint pSid);

    [LibraryImport("advapi32.dll", SetLastError = false)]
    public static partial uint GetSecurityInfo(
        SafeHandle handle,
        uint objectType,
        uint securityInfo,
        out nint ppsidOwner,
        out nint ppsidGroup,
        out nint ppDacl,
        out nint ppSacl,
        out nint ppSecurityDescriptor);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetAclInformation(
        nint pAcl,
        out AclSizeInformation pAclInformation,
        uint nAclInformationLength,
        uint dwAclInformationClass);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetAce(nint pAcl, uint dwAceIndex, out nint pAce);

    [LibraryImport("advapi32.dll", SetLastError = false)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool IsValidSid(nint pSid);

    [LibraryImport("advapi32.dll", EntryPoint = "ConvertSidToStringSidW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool ConvertSidToStringSid(nint sid, out nint stringSid);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool ImpersonateNamedPipeClient(SafeHandle hNamedPipe);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool RevertToSelf();

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool OpenThreadToken(
        nint threadHandle,
        uint desiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool openAsSelf,
        out nint tokenHandle);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetTokenInformation(
        nint tokenHandle,
        uint tokenInformationClass,
        out int tokenInformation,
        uint tokenInformationLength,
        out uint returnLength);

    [LibraryImport("advapi32.dll", EntryPoint = "GetTokenInformation", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetTokenInformationRaw(
        nint tokenHandle,
        uint tokenInformationClass,
        nint tokenInformation,
        uint tokenInformationLength,
        out uint returnLength);

    // advapi32.dll — SCM query & Windows Service host

    [LibraryImport("advapi32.dll", EntryPoint = "OpenSCManagerW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    public static partial nint OpenSCManager(string? machineName, string? databaseName, uint desiredAccess);

    [LibraryImport("advapi32.dll", EntryPoint = "OpenServiceW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    public static partial nint OpenService(nint scManager, string serviceName, uint desiredAccess);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool QueryServiceStatusEx(
        nint serviceHandle,
        uint infoLevel,
        out ServiceStatusProcess buffer,
        uint bufSize,
        out uint bytesNeeded);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CloseServiceHandle(nint scObject);

    [LibraryImport("advapi32.dll", EntryPoint = "StartServiceCtrlDispatcherW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool StartServiceCtrlDispatcher(ServiceTableEntry* lpServiceStartTable);

    [LibraryImport("advapi32.dll", EntryPoint = "RegisterServiceCtrlHandlerExW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    public static partial nint RegisterServiceCtrlHandlerEx(
        string serviceName,
        delegate* unmanaged[Stdcall]<uint, uint, nint, nint, uint> handlerProc,
        nint context);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool SetServiceStatus(nint statusHandle, ref ServiceStatus status);

    // advapi32.dll — ETW trace session control (for clean orphan session cleanup)

    [LibraryImport("advapi32.dll", EntryPoint = "ControlTraceW", SetLastError = false, StringMarshalling = StringMarshalling.Utf16)]
    public static partial uint ControlTrace(
        ulong traceHandle,
        string? instanceName,
        nint properties,
        uint controlCode);

    [LibraryImport("advapi32.dll", EntryPoint = "QueryAllTracesW", SetLastError = false)]
    public static partial uint QueryAllTraces(
        nint* propertyArray,
        uint propertyArrayCount,
        out uint sessionCount);

    // user32.dll — Foreground window PID resolution (returns 0 / null in Session 0)

    [LibraryImport("user32.dll")]
    public static partial nint GetForegroundWindow();

    [LibraryImport("user32.dll", SetLastError = true)]
    public static partial uint GetWindowThreadProcessId(nint hWnd, out uint lpdwProcessId);
}
