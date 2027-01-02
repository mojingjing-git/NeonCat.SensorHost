using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace NeonCat.SensorHost.Security;

public sealed record PipeDaclAceEntry(
    int Index,
    string SidString,
    byte AceType,
    byte AceFlags,
    uint AccessMask);

public sealed record PipeDaclAuditReport(
    string OwnerSid,
    bool DaclProtected,
    IReadOnlyList<PipeDaclAceEntry> Aces);

public sealed record ClientPipeIdentity(
    uint ClientProcessId,
    uint ClientSessionId,
    string ClientUserSid,
    int TokenImpersonationLevel);

public sealed record ServerIdentityPin(
    uint ExpectedProcessId,
    ulong ExpectedCreationTimeFileTime,
    string ExpectedFullImagePath);

public sealed record ServerIdentityVerificationResult(
    bool Verified,
    string? FailureCode,
    uint ObservedProcessId,
    ulong ObservedCreationTimeFileTime,
    string ObservedFullImagePath);

public sealed class PipeSecurityDescriptorHandle : IDisposable
{
    private readonly List<nint> _allocations = [];
    private bool _disposed;

    public nint SecurityDescriptorPtr { get; }

    internal PipeSecurityDescriptorHandle(nint securityDescriptorPtr, IEnumerable<nint> allocations)
    {
        SecurityDescriptorPtr = securityDescriptorPtr;
        _allocations.AddRange(allocations);
    }

    public Win32PipeInterop.SecurityAttributes CreateSecurityAttributes()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return new Win32PipeInterop.SecurityAttributes
        {
            Length = (uint)Marshal.SizeOf<Win32PipeInterop.SecurityAttributes>(),
            SecurityDescriptor = SecurityDescriptorPtr,
            InheritHandle = 0
        };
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

public static unsafe class PipeDaclBuilder
{
    /// <summary>
    /// Resolves the deterministic per-service SID (NT SERVICE\&lt;serviceName&gt;, S-1-5-80-...).
    /// </summary>
    public static SecurityIdentifier ResolveServiceAccountSid(string serviceName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceName);
        try
        {
            return (SecurityIdentifier)new NTAccount($@"NT SERVICE\{serviceName}").Translate(typeof(SecurityIdentifier));
        }
        catch (IdentityNotMappedException)
        {
            byte[] nameUtf16Upper = Encoding.Unicode.GetBytes(serviceName.ToUpperInvariant());
            byte[] sha1 = SHA1.HashData(nameUtf16Upper);
            uint s0 = BinaryPrimitives.ReadUInt32LittleEndian(sha1.AsSpan(0, 4));
            uint s1 = BinaryPrimitives.ReadUInt32LittleEndian(sha1.AsSpan(4, 4));
            uint s2 = BinaryPrimitives.ReadUInt32LittleEndian(sha1.AsSpan(8, 4));
            uint s3 = BinaryPrimitives.ReadUInt32LittleEndian(sha1.AsSpan(12, 4));
            uint s4 = BinaryPrimitives.ReadUInt32LittleEndian(sha1.AsSpan(16, 4));
            return new SecurityIdentifier($"S-1-5-80-{s0}-{s1}-{s2}-{s3}-{s4}");
        }
    }

    /// <summary>
    /// Builds an explicit SE_DACL_PROTECTED Win32 SECURITY_DESCRIPTOR with distinct Owner/Service and Client ACEs:
    /// - Owner SID: actual process/service token identity so CreateNamedPipeW always succeeds.
    /// - Server ACE(s): FILE_ALL_ACCESS (0x001F01FF), including FILE_CREATE_PIPE_INSTANCE (0x0004).
    ///   When running as RestrictedLocalService (owner=LocalService + explicit serviceSid=NT SERVICE\NeonCatSensorHost),
    ///   ONLY the dedicated per-service SID receives FILE_ALL_ACCESS so other LocalService services cannot access or squat the pipe.
    /// - Authorized Client SID: ONLY FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE (0x00100083).
    /// </summary>
    public static PipeSecurityDescriptorHandle BuildSensorHostPipeDescriptor(
        SecurityIdentifier ownerServiceSid,
        SecurityIdentifier authorizedClientSid,
        SecurityIdentifier? restrictedServiceSid = null)
    {
        ArgumentNullException.ThrowIfNull(ownerServiceSid);
        ArgumentNullException.ThrowIfNull(authorizedClientSid);

        if (ownerServiceSid.Equals(authorizedClientSid))
        {
            throw new ArgumentException("Owner/Service SID and Authorized Client SID must be distinct subjects.");
        }

        List<(SecurityIdentifier Sid, uint AccessMask)> aces = [];
        if (restrictedServiceSid is not null)
        {
            if (restrictedServiceSid.Equals(authorizedClientSid))
            {
                throw new ArgumentException("Restricted Service SID and Authorized Client SID must be distinct subjects.");
            }

            bool ownerIsSharedServiceAccount =
                ownerServiceSid.IsWellKnown(WellKnownSidType.LocalServiceSid) ||
                ownerServiceSid.IsWellKnown(WellKnownSidType.NetworkServiceSid);

            if (!ownerIsSharedServiceAccount && !ownerServiceSid.Equals(restrictedServiceSid))
            {
                aces.Add((ownerServiceSid, Win32PipeInterop.FileAllAccess));
            }

            aces.Add((restrictedServiceSid, Win32PipeInterop.FileAllAccess));
        }
        else
        {
            aces.Add((ownerServiceSid, Win32PipeInterop.FileAllAccess));
        }

        aces.Add((authorizedClientSid, Win32PipeInterop.AuthorizedClientPipeDaclMask));

        return BuildDescriptorCore(
            ownerSid: ownerServiceSid,
            aces: aces);
    }

    /// <summary>
    /// Builds a pipe SECURITY_DESCRIPTOR whose DACL grants only the restricted client mask (0x00100083)
    /// to the specified SID, enabling kernel enforcement verification against GENERIC_WRITE and pipe squatting.
    /// </summary>
    public static PipeSecurityDescriptorHandle BuildClientOnlyMaskDescriptor(
        SecurityIdentifier ownerSid,
        SecurityIdentifier restrictedClientSid)
    {
        ArgumentNullException.ThrowIfNull(ownerSid);
        ArgumentNullException.ThrowIfNull(restrictedClientSid);

        return BuildDescriptorCore(
            ownerSid: ownerSid,
            aces:
            [
                (restrictedClientSid, Win32PipeInterop.AuthorizedClientPipeDaclMask)
            ]);
    }

    private static PipeSecurityDescriptorHandle BuildDescriptorCore(
        SecurityIdentifier ownerSid,
        IReadOnlyList<(SecurityIdentifier Sid, uint AccessMask)> aces)
    {
        List<nint> allocations = [];
        try
        {
            nint pSd = Marshal.AllocHGlobal(64);
            allocations.Add(pSd);
            new Span<byte>((void*)pSd, 64).Clear();

            if (!Win32PipeInterop.InitializeSecurityDescriptor(pSd, Win32PipeInterop.SecurityDescriptorRevision))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "InitializeSecurityDescriptor failed.");
            }

            nint pOwnerSid = AllocateSid(ownerSid, allocations, out _);
            if (!Win32PipeInterop.SetSecurityDescriptorOwner(pSd, pOwnerSid, bOwnerDefaulted: false))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "SetSecurityDescriptorOwner failed.");
            }

            int aclSize = 8;
            List<(nint SidPtr, uint Mask)> nativeAces = [];
            foreach ((SecurityIdentifier sid, uint mask) in aces)
            {
                nint pSid = AllocateSid(sid, allocations, out int sidLen);
                nativeAces.Add((pSid, mask));
                aclSize += 8 + sidLen;
            }
            aclSize = (aclSize + 3) & ~3;

            nint pAcl = Marshal.AllocHGlobal(aclSize);
            allocations.Add(pAcl);
            new Span<byte>((void*)pAcl, aclSize).Clear();

            if (!Win32PipeInterop.InitializeAcl(pAcl, (uint)aclSize, Win32PipeInterop.AclRevision))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "InitializeAcl failed.");
            }

            foreach ((nint pSid, uint mask) in nativeAces)
            {
                if (!Win32PipeInterop.AddAccessAllowedAce(pAcl, Win32PipeInterop.AclRevision, mask, pSid))
                {
                    throw new Win32Exception(Marshal.GetLastPInvokeError(), "AddAccessAllowedAce failed.");
                }
            }

            if (!Win32PipeInterop.SetSecurityDescriptorDacl(pSd, bDaclPresent: true, pAcl, bDaclDefaulted: false))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "SetSecurityDescriptorDacl failed.");
            }

            if (!Win32PipeInterop.SetSecurityDescriptorControl(
                    pSd,
                    Win32PipeInterop.SeDaclProtected,
                    Win32PipeInterop.SeDaclProtected))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "SetSecurityDescriptorControl(SE_DACL_PROTECTED) failed.");
            }

            return new PipeSecurityDescriptorHandle(pSd, allocations);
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

    private static nint AllocateSid(SecurityIdentifier sid, List<nint> allocations, out int binaryLength)
    {
        binaryLength = sid.BinaryLength;
        byte[] bytes = new byte[binaryLength];
        sid.GetBinaryForm(bytes, 0);

        nint pSid = Marshal.AllocHGlobal(binaryLength);
        allocations.Add(pSid);
        Marshal.Copy(bytes, 0, pSid, binaryLength);

        if (!Win32PipeInterop.IsValidSid(pSid))
        {
            throw new InvalidOperationException($"Allocated SID '{sid.Value}' failed IsValidSid.");
        }

        return pSid;
    }
}

public static unsafe class PipeDaclAuditor
{
    public static PipeDaclAuditReport AuditLivePipeHandle(SafeHandle pipeHandle)
    {
        uint err = Win32PipeInterop.GetSecurityInfo(
            pipeHandle,
            Win32PipeInterop.SeKernelObject,
            Win32PipeInterop.OwnerSecurityInformation | Win32PipeInterop.DaclSecurityInformation,
            out nint pOwnerSid,
            out _,
            out nint pDacl,
            out _,
            out nint pSecurityDescriptor);

        if (err != Win32PipeInterop.ErrorSuccess)
        {
            throw new Win32Exception((int)err, $"GetSecurityInfo failed with error {err}.");
        }

        try
        {
            if (pOwnerSid == nint.Zero || !Win32PipeInterop.IsValidSid(pOwnerSid))
            {
                throw new InvalidOperationException("Live pipe security descriptor has missing or invalid Owner SID.");
            }

            if (pDacl == nint.Zero)
            {
                throw new InvalidOperationException("Live pipe security descriptor has a NULL DACL.");
            }

            string ownerSidString = SidPointerToString(pOwnerSid);

            if (!Win32PipeInterop.GetSecurityDescriptorControl(
                    pSecurityDescriptor,
                    out ushort sdControl,
                    out _))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "GetSecurityDescriptorControl failed.");
            }

            bool daclProtected = (sdControl & Win32PipeInterop.SeDaclProtected) != 0;

            if (!Win32PipeInterop.GetAclInformation(
                    pDacl,
                    out Win32PipeInterop.AclSizeInformation aclInfo,
                    (uint)Marshal.SizeOf<Win32PipeInterop.AclSizeInformation>(),
                    Win32PipeInterop.AclSizeInformationClass))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "GetAclInformation failed.");
            }

            List<PipeDaclAceEntry> entries = new((int)aclInfo.AceCount);
            for (uint i = 0; i < aclInfo.AceCount; i++)
            {
                if (!Win32PipeInterop.GetAce(pDacl, i, out nint pAce))
                {
                    throw new Win32Exception(Marshal.GetLastPInvokeError(), $"GetAce({i}) failed.");
                }

                Win32PipeInterop.AccessAllowedAcePrefix prefix =
                    Marshal.PtrToStructure<Win32PipeInterop.AccessAllowedAcePrefix>(pAce);

                nint pAceSid = pAce + 8;
                if (!Win32PipeInterop.IsValidSid(pAceSid))
                {
                    throw new InvalidOperationException($"ACE[{i}] contains an invalid SID.");
                }

                string sidString = SidPointerToString(pAceSid);
                entries.Add(new PipeDaclAceEntry(
                    Index: (int)i,
                    SidString: sidString,
                    AceType: prefix.Header.AceType,
                    AceFlags: prefix.Header.AceFlags,
                    AccessMask: prefix.Mask));
            }

            return new PipeDaclAuditReport(ownerSidString, daclProtected, entries);
        }
        finally
        {
            if (pSecurityDescriptor != nint.Zero)
            {
                Win32PipeInterop.LocalFree(pSecurityDescriptor);
            }
        }
    }

    public static void AssertStrictClientMask(uint mask)
    {
        if (mask != Win32PipeInterop.AuthorizedClientPipeDaclMask)
        {
            throw new InvalidOperationException(
                $"Client ACE mask mismatch: expected 0x{Win32PipeInterop.AuthorizedClientPipeDaclMask:X8}, got 0x{mask:X8}.");
        }

        uint forbidden =
            Win32PipeInterop.FileCreatePipeInstance |
            Win32PipeInterop.FileAppendData |
            Win32PipeInterop.WriteDac |
            Win32PipeInterop.WriteOwner |
            Win32PipeInterop.GenericWrite |
            Win32PipeInterop.GenericAll |
            Win32PipeInterop.GenericRead |
            Win32PipeInterop.GenericExecute |
            Win32PipeInterop.Delete |
            Win32PipeInterop.FileWriteAttributes |
            Win32PipeInterop.FileWriteEa;

        uint leakedBits = mask & forbidden;
        if (leakedBits != 0)
        {
            throw new InvalidOperationException(
                $"Client ACE mask 0x{mask:X8} contains forbidden right bits 0x{leakedBits:X8}.");
        }
    }

    internal static string SidPointerToString(nint pSid)
    {
        if (!Win32PipeInterop.ConvertSidToStringSid(pSid, out nint pStr))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "ConvertSidToStringSidW failed.");
        }

        try
        {
            return Marshal.PtrToStringUni(pStr)
                ?? throw new InvalidOperationException("ConvertSidToStringSidW returned null string.");
        }
        finally
        {
            if (pStr != nint.Zero)
            {
                Win32PipeInterop.LocalFree(pStr);
            }
        }
    }
}

public static unsafe class SecurePipeFactory
{
    public static string ToWin32PipePath(string pipeName)
    {
        if (string.IsNullOrWhiteSpace(pipeName) ||
            pipeName.Contains('\\') ||
            pipeName.Contains('/') ||
            pipeName.Contains("..", StringComparison.Ordinal))
        {
            throw new ArgumentException($"Invalid named pipe name '{pipeName}'.", nameof(pipeName));
        }

        return $@"\\.\pipe\{pipeName}";
    }

    public static (SafePipeHandle? Handle, int Win32Error) TryCreateServerPipe(
        string pipeName,
        PipeSecurityDescriptorHandle securityDescriptor,
        bool firstPipeInstance,
        uint maxInstances = 4)
    {
        uint openMode = Win32PipeInterop.PipeAccessDuplex | Win32PipeInterop.FileFlagOverlapped;
        if (firstPipeInstance)
        {
            openMode |= Win32PipeInterop.FileFlagFirstPipeInstance;
        }

        uint pipeMode =
            Win32PipeInterop.PipeTypeByte |
            Win32PipeInterop.PipeReadModeByte |
            Win32PipeInterop.PipeWait |
            Win32PipeInterop.PipeRejectRemoteClients;

        Win32PipeInterop.SecurityAttributes sa = securityDescriptor.CreateSecurityAttributes();

        nint rawHandle = Win32PipeInterop.CreateNamedPipe(
            lpName: ToWin32PipePath(pipeName),
            dwOpenMode: openMode,
            dwPipeMode: pipeMode,
            nMaxInstances: maxInstances,
            nOutBufferSize: 64 * 1024,
            nInBufferSize: 64 * 1024,
            nDefaultTimeOut: 0,
            lpSecurityAttributes: ref sa);

        if (rawHandle == Win32PipeInterop.InvalidHandleValue || rawHandle == nint.Zero)
        {
            return (null, Marshal.GetLastPInvokeError());
        }

        return (new SafePipeHandle(rawHandle, ownsHandle: true), Win32PipeInterop.ErrorSuccess);
    }

    /// <summary>
    /// Opens a client pipe handle using least-privilege desired access (0x00000083)
    /// and anti-impersonation SQOS (SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION).
    /// </summary>
    public static (SafePipeHandle? Handle, int Win32Error) TryConnectHardenedClient(
        string pipeName,
        int timeoutMs = 5000)
    {
        return TryConnectClient(
            pipeName,
            desiredAccess: Win32PipeInterop.AuthorizedClientPipeOpenAccess,
            flagsAndAttributes:
                Win32PipeInterop.FileFlagOverlapped |
                Win32PipeInterop.SecuritySqosPresent |
                Win32PipeInterop.SecurityIdentification,
            timeoutMs: timeoutMs);
    }

    public static (SafePipeHandle? Handle, int Win32Error) TryConnectClient(
        string pipeName,
        uint desiredAccess,
        uint flagsAndAttributes,
        int timeoutMs = 5000)
    {
        string pipePath = ToWin32PipePath(pipeName);
        long deadlineTicks = Environment.TickCount64 + timeoutMs;

        while (true)
        {
            nint rawHandle = Win32PipeInterop.CreateFile(
                lpFileName: pipePath,
                dwDesiredAccess: desiredAccess,
                dwShareMode: 0,
                lpSecurityAttributes: nint.Zero,
                dwCreationDisposition: Win32PipeInterop.OpenExisting,
                dwFlagsAndAttributes: flagsAndAttributes,
                hTemplateFile: nint.Zero);

            if (rawHandle != Win32PipeInterop.InvalidHandleValue && rawHandle != nint.Zero)
            {
                return (new SafePipeHandle(rawHandle, ownsHandle: true), Win32PipeInterop.ErrorSuccess);
            }

            int err = Marshal.GetLastPInvokeError();
            if (err != Win32PipeInterop.ErrorPipeBusy)
            {
                return (null, err);
            }

            long remaining = deadlineTicks - Environment.TickCount64;
            if (remaining <= 0)
            {
                return (null, err);
            }

            Win32PipeInterop.WaitNamedPipe(pipePath, (uint)Math.Min(remaining, 250));
        }
    }

    /// <summary>
    /// Inspects the connected client's PID, Session ID, Token User SID, and kernel TokenImpersonationLevel.
    /// Must be invoked after the server has read at least one byte from the client. Always reverts to self.
    /// </summary>
    public static ClientPipeIdentity InspectConnectedClient(SafeHandle serverPipeHandle)
    {
        if (!Win32PipeInterop.GetNamedPipeClientProcessId(serverPipeHandle, out uint clientPid))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "GetNamedPipeClientProcessId failed.");
        }

        if (!Win32PipeInterop.GetNamedPipeClientSessionId(serverPipeHandle, out uint clientSessionId))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "GetNamedPipeClientSessionId failed.");
        }

        if (!Win32PipeInterop.ImpersonateNamedPipeClient(serverPipeHandle))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "ImpersonateNamedPipeClient failed.");
        }

        try
        {
            if (!Win32PipeInterop.OpenThreadToken(
                    Win32PipeInterop.GetCurrentThread(),
                    Win32PipeInterop.TokenQuery,
                    openAsSelf: true,
                    out nint tokenHandle))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "OpenThreadToken failed.");
            }

            try
            {
                if (!Win32PipeInterop.GetTokenInformation(
                        tokenHandle,
                        Win32PipeInterop.TokenImpersonationLevelClass,
                        out int level,
                        sizeof(int),
                        out _))
                {
                    throw new Win32Exception(Marshal.GetLastPInvokeError(), "GetTokenInformation(TokenImpersonationLevel) failed.");
                }

                string clientSid = QueryTokenUserSid(tokenHandle);
                return new ClientPipeIdentity(clientPid, clientSessionId, clientSid, level);
            }
            finally
            {
                Win32PipeInterop.CloseHandle(tokenHandle);
            }
        }
        finally
        {
            if (!Win32PipeInterop.RevertToSelf())
            {
                Environment.FailFast(
                    $"RevertToSelf failed with Win32 error {Marshal.GetLastPInvokeError()}; terminating to prevent impersonation token leak.");
            }
        }
    }

    private static string QueryTokenUserSid(nint tokenHandle)
    {
        Win32PipeInterop.GetTokenInformationRaw(tokenHandle, Win32PipeInterop.TokenUserClass, nint.Zero, 0, out uint needed);
        int err = Marshal.GetLastPInvokeError();
        if (err != Win32PipeInterop.ErrorInsufficientBuffer || needed == 0)
        {
            throw new Win32Exception(err, "GetTokenInformation(TokenUser) length query failed.");
        }

        nint buffer = Marshal.AllocHGlobal((int)needed);
        try
        {
            if (!Win32PipeInterop.GetTokenInformationRaw(tokenHandle, Win32PipeInterop.TokenUserClass, buffer, needed, out _))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "GetTokenInformation(TokenUser) failed.");
            }

            Win32PipeInterop.SidAndAttributes user = Marshal.PtrToStructure<Win32PipeInterop.SidAndAttributes>(buffer);
            if (user.Sid == nint.Zero || !Win32PipeInterop.IsValidSid(user.Sid))
            {
                throw new InvalidOperationException("Client token returned an invalid User SID.");
            }

            return PipeDaclAuditor.SidPointerToString(user.Sid);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }
}

public static unsafe class ServerIdentityVerifier
{
    public static ServerIdentityPin CaptureProcessPin(uint processId)
    {
        nint hProcess = Win32PipeInterop.OpenProcess(
            Win32PipeInterop.ProcessQueryLimitedInformation,
            bInheritHandle: false,
            dwProcessId: processId);

        if (hProcess == nint.Zero)
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), $"OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, pid={processId}) failed.");
        }

        try
        {
            (ulong creationTime, string imagePath) = QueryHandleIdentity(hProcess);
            return new ServerIdentityPin(processId, creationTime, imagePath);
        }
        finally
        {
            Win32PipeInterop.CloseHandle(hProcess);
        }
    }

    public static ServerIdentityVerificationResult VerifyPipeServerIdentity(
        SafeHandle clientPipeHandle,
        ServerIdentityPin expectedPin)
    {
        if (!Win32PipeInterop.GetNamedPipeServerProcessId(clientPipeHandle, out uint serverPid))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "GetNamedPipeServerProcessId failed.");
        }

        nint hProcess = Win32PipeInterop.OpenProcess(
            Win32PipeInterop.ProcessQueryLimitedInformation,
            bInheritHandle: false,
            dwProcessId: serverPid);

        if (hProcess == nint.Zero)
        {
            return new ServerIdentityVerificationResult(
                Verified: false,
                FailureCode: $"OPEN_PROCESS_FAILED_{Marshal.GetLastPInvokeError()}",
                ObservedProcessId: serverPid,
                ObservedCreationTimeFileTime: 0,
                ObservedFullImagePath: string.Empty);
        }

        try
        {
            (ulong creationTime, string imagePath) = QueryHandleIdentity(hProcess);

            if (!Win32PipeInterop.GetNamedPipeServerProcessId(clientPipeHandle, out uint recheckedPid) ||
                recheckedPid != serverPid)
            {
                return new ServerIdentityVerificationResult(
                    Verified: false,
                    FailureCode: "SERVER_PID_CHANGED_DURING_INSPECTION",
                    ObservedProcessId: serverPid,
                    ObservedCreationTimeFileTime: creationTime,
                    ObservedFullImagePath: imagePath);
            }

            if (serverPid != expectedPin.ExpectedProcessId)
            {
                return new ServerIdentityVerificationResult(
                    Verified: false,
                    FailureCode: "SERVER_PID_MISMATCH",
                    ObservedProcessId: serverPid,
                    ObservedCreationTimeFileTime: creationTime,
                    ObservedFullImagePath: imagePath);
            }

            if (creationTime != expectedPin.ExpectedCreationTimeFileTime)
            {
                return new ServerIdentityVerificationResult(
                    Verified: false,
                    FailureCode: "SERVER_CREATION_TIME_MISMATCH_PID_REUSE_SUSPECTED",
                    ObservedProcessId: serverPid,
                    ObservedCreationTimeFileTime: creationTime,
                    ObservedFullImagePath: imagePath);
            }

            if (!string.Equals(imagePath, expectedPin.ExpectedFullImagePath, StringComparison.OrdinalIgnoreCase))
            {
                return new ServerIdentityVerificationResult(
                    Verified: false,
                    FailureCode: "SERVER_IMAGE_PATH_MISMATCH",
                    ObservedProcessId: serverPid,
                    ObservedCreationTimeFileTime: creationTime,
                    ObservedFullImagePath: imagePath);
            }

            return new ServerIdentityVerificationResult(
                Verified: true,
                FailureCode: null,
                ObservedProcessId: serverPid,
                ObservedCreationTimeFileTime: creationTime,
                ObservedFullImagePath: imagePath);
        }
        finally
        {
            Win32PipeInterop.CloseHandle(hProcess);
        }
    }

    private static (ulong CreationTimeFileTime, string FullImagePath) QueryHandleIdentity(nint hProcess)
    {
        if (!Win32PipeInterop.GetProcessTimes(hProcess, out Win32PipeInterop.FileTime creationTime, out _, out _, out _))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "GetProcessTimes failed.");
        }

        uint charCapacity = 1024;
        char[] buffer = new char[charCapacity];
        fixed (char* pBuffer = buffer)
        {
            uint size = charCapacity;
            if (!Win32PipeInterop.QueryFullProcessImageName(hProcess, dwFlags: 0, pBuffer, ref size))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "QueryFullProcessImageNameW failed.");
            }

            return (creationTime.ToUInt64(), new string(buffer, 0, (int)size));
        }
    }
}
