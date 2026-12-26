using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace NeonCat.SensorHost.Installer.Security;

public sealed class SecurityRejectionException(string errorCode, string message) : Exception(message)
{
    public string ErrorCode { get; } = errorCode;
}

public static unsafe class HandleLockedFileAccess
{
    /// <summary>
    /// Validates relative path syntax (no traversal, no drive/UNC rooting, no NTFS ADS colon)
    /// and inspects every intermediate directory under rootDirectory with FILE_FLAG_OPEN_REPARSE_POINT
    /// to reject NTFS directory junctions and directory symlinks.
    /// </summary>
    public static string ValidateAndCheckAncestorDirectories(string rootDirectory, string relativePath)
    {
        if (string.IsNullOrWhiteSpace(relativePath) ||
            Path.IsPathRooted(relativePath) ||
            relativePath.Contains(':') ||
            relativePath.Contains('/'))
        {
            throw new SecurityRejectionException("UNSAFE_RELATIVE_PATH", $"Rejected unsafe relative path '{relativePath}'.");
        }

        string[] segments = relativePath.Split('\\');
        foreach (string seg in segments)
        {
            if (string.IsNullOrEmpty(seg) || seg == "." || seg == "..")
            {
                throw new SecurityRejectionException("UNSAFE_RELATIVE_PATH", $"Rejected path traversal segment in '{relativePath}'.");
            }
        }

        string fullRoot = Path.GetFullPath(rootDirectory);
        string current = fullRoot;

        EnsureDirectoryNotReparsePoint(current);
        for (int i = 0; i < segments.Length - 1; i++)
        {
            current = Path.Combine(current, segments[i]);
            EnsureDirectoryNotReparsePoint(current);
        }

        string fullTarget = Path.GetFullPath(Path.Combine(fullRoot, relativePath));
        string rootPrefix = fullRoot.EndsWith(Path.DirectorySeparatorChar)
            ? fullRoot
            : fullRoot + Path.DirectorySeparatorChar;

        if (!fullTarget.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase))
        {
            throw new SecurityRejectionException("PATH_ESCAPES_ROOT", $"Path '{relativePath}' escapes source root.");
        }

        return fullTarget;
    }

    internal static void EnsureDirectoryNotReparsePoint(string directoryPath)
    {
        nint rawHandle = Win32InstallerInterop.CreateFile(
            lpFileName: directoryPath,
            dwDesiredAccess: Win32InstallerInterop.FileReadAttributes,
            dwShareMode:
                Win32InstallerInterop.FileShareRead |
                Win32InstallerInterop.FileShareWrite |
                Win32InstallerInterop.FileShareDelete,
            lpSecurityAttributes: nint.Zero,
            dwCreationDisposition: Win32InstallerInterop.OpenExisting,
            dwFlagsAndAttributes:
                Win32InstallerInterop.FileFlagBackupSemantics |
                Win32InstallerInterop.FileFlagOpenReparsePoint,
            hTemplateFile: nint.Zero);

        if (rawHandle == Win32InstallerInterop.InvalidHandleValue || rawHandle == nint.Zero)
        {
            int err = Marshal.GetLastPInvokeError();
            throw new SecurityRejectionException("SOURCE_DIRECTORY_OPEN_FAILED", $"Cannot open directory '{directoryPath}' (Win32={err}).");
        }

        using SafeFileHandle dirHandle = new(rawHandle, ownsHandle: true);
        if (!Win32InstallerInterop.GetFileInformationByHandle(dirHandle, out Win32InstallerInterop.ByHandleFileInformation info))
        {
            int err = Marshal.GetLastPInvokeError();
            throw new SecurityRejectionException("SOURCE_DIRECTORY_STAT_FAILED", $"GetFileInformationByHandle failed on '{directoryPath}' (Win32={err}).");
        }

        if ((info.FileAttributes & Win32InstallerInterop.FileAttributeReparsePoint) != 0)
        {
            throw new SecurityRejectionException(
                "REPARSE_POINT_REJECTED",
                $"Rejected directory reparse point/junction at '{directoryPath}' (Attributes=0x{info.FileAttributes:X8}).");
        }
    }

    /// <summary>
    /// Opens a source payload file with FILE_SHARE_READ ONLY (blocking concurrent write, truncate,
    /// delete, and rename-swap TOCTOU attacks) and FILE_FLAG_OPEN_REPARSE_POINT, then inspects the live
    /// handle via GetFileInformationByHandle to reject any FILE_ATTRIBUTE_REPARSE_POINT or directory.
    /// </summary>
    public static SafeFileHandle OpenLockedSourceFile(string fullFilePath, string? expectedRootDirectory = null)
    {
        nint rawHandle = Win32InstallerInterop.CreateFile(
            lpFileName: fullFilePath,
            dwDesiredAccess:
                Win32InstallerInterop.FileReadData |
                Win32InstallerInterop.FileReadAttributes |
                Win32InstallerInterop.Synchronize,
            dwShareMode: Win32InstallerInterop.FileShareRead,
            lpSecurityAttributes: nint.Zero,
            dwCreationDisposition: Win32InstallerInterop.OpenExisting,
            dwFlagsAndAttributes:
                Win32InstallerInterop.FileFlagOpenReparsePoint |
                Win32InstallerInterop.FileFlagSequentialScan,
            hTemplateFile: nint.Zero);

        if (rawHandle == Win32InstallerInterop.InvalidHandleValue || rawHandle == nint.Zero)
        {
            int err = Marshal.GetLastPInvokeError();
            throw new SecurityRejectionException("SOURCE_FILE_OPEN_FAILED", $"Failed to open '{fullFilePath}' with FILE_SHARE_READ lock (Win32={err}).");
        }

        SafeFileHandle handle = new(rawHandle, ownsHandle: true);
        try
        {
            if (Win32InstallerInterop.GetFileType(handle) != Win32InstallerInterop.FileTypeDisk)
            {
                throw new SecurityRejectionException(
                    "NON_DISK_FILE_REJECTED",
                    $"Payload entry '{fullFilePath}' did not resolve to a disk file handle.");
            }

            if (!Win32InstallerInterop.GetFileInformationByHandle(handle, out Win32InstallerInterop.ByHandleFileInformation info))
            {
                int err = Marshal.GetLastPInvokeError();
                throw new SecurityRejectionException("SOURCE_FILE_STAT_FAILED", $"GetFileInformationByHandle failed on '{fullFilePath}' (Win32={err}).");
            }

            if ((info.FileAttributes & Win32InstallerInterop.FileAttributeReparsePoint) != 0)
            {
                throw new SecurityRejectionException(
                    "REPARSE_POINT_REJECTED",
                    $"Rejected file reparse point/symlink at '{fullFilePath}' (Attributes=0x{info.FileAttributes:X8}).");
            }

            if ((info.FileAttributes & Win32InstallerInterop.FileAttributeDirectory) != 0)
            {
                throw new SecurityRejectionException(
                    "DIRECTORY_NOT_ALLOWED_AS_PAYLOAD",
                    $"Payload entry '{fullFilePath}' is a directory, not a regular file.");
            }

            if (!string.IsNullOrWhiteSpace(expectedRootDirectory))
            {
                VerifyFinalHandlePathInsideRoot(handle, expectedRootDirectory, fullFilePath);
            }

            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    private static void VerifyFinalHandlePathInsideRoot(SafeFileHandle handle, string expectedRootDirectory, string displayPath)
    {
        char[] buf = new char[1024];
        uint len;
        fixed (char* pBuf = buf)
        {
            len = Win32InstallerInterop.GetFinalPathNameByHandle(handle, pBuf, (uint)buf.Length, Win32InstallerInterop.VolumeNameDos);
        }

        if (len == 0 || len >= buf.Length)
        {
            throw new SecurityRejectionException("FINAL_PATH_RESOLUTION_FAILED", $"Unable to resolve final path for '{displayPath}'.");
        }

        string finalPath = NormalizeDosPath(new string(buf, 0, (int)len));
        string normRoot = NormalizeDosPath(Path.GetFullPath(expectedRootDirectory));
        string rootPrefix = normRoot.EndsWith(Path.DirectorySeparatorChar) ? normRoot : normRoot + Path.DirectorySeparatorChar;
        if (!finalPath.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase))
        {
            throw new SecurityRejectionException("PATH_ESCAPES_ROOT", $"Resolved handle path '{finalPath}' escapes source root '{normRoot}'.");
        }
    }

    private static string NormalizeDosPath(string path)
    {
        if (path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            return @"\\" + path[8..];
        }

        return path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path[4..] : path;
    }

    public static (long ByteCount, byte[] Sha256Digest) HashLockedStreamFromStart(FileStream lockedSourceStream)
    {
        lockedSourceStream.Seek(0, SeekOrigin.Begin);
        using IncrementalHash hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = new byte[64 * 1024];
        long totalBytes = 0;

        int bytesRead;
        while ((bytesRead = lockedSourceStream.Read(buffer, 0, buffer.Length)) > 0)
        {
            hasher.AppendData(buffer, 0, bytesRead);
            totalBytes += bytesRead;
        }

        return (totalBytes, hasher.GetHashAndReset());
    }

    public static (long ByteCount, byte[] Sha256Digest) CopyAndHashFromLockedStream(
        FileStream lockedSourceStream,
        string destinationFilePath,
        Action<string>? onLockedCopyInProgressHook = null)
    {
        string? destDir = Path.GetDirectoryName(destinationFilePath);
        if (!string.IsNullOrEmpty(destDir))
        {
            Directory.CreateDirectory(destDir);
        }

        lockedSourceStream.Seek(0, SeekOrigin.Begin);
        using IncrementalHash hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using FileStream destStream = new(
            destinationFilePath,
            FileMode.CreateNew,
            FileAccess.Write,
            FileShare.None,
            bufferSize: 64 * 1024,
            FileOptions.None);

        byte[] buffer = new byte[64 * 1024];
        long totalBytes = 0;
        bool hookInvoked = false;

        int bytesRead;
        while ((bytesRead = lockedSourceStream.Read(buffer, 0, buffer.Length)) > 0)
        {
            if (!hookInvoked && onLockedCopyInProgressHook is not null)
            {
                hookInvoked = true;
                onLockedCopyInProgressHook(destinationFilePath);
            }

            hasher.AppendData(buffer, 0, bytesRead);
            destStream.Write(buffer, 0, bytesRead);
            totalBytes += bytesRead;
        }

        if (!hookInvoked && onLockedCopyInProgressHook is not null)
        {
            onLockedCopyInProgressHook(destinationFilePath);
        }

        destStream.Flush(flushToDisk: true);
        return (totalBytes, hasher.GetHashAndReset());
    }

    /// <summary>
    /// Creates an unprivileged NTFS directory junction (IO_REPARSE_TAG_MOUNT_POINT) via
    /// DeviceIoControl(FSCTL_SET_REPARSE_POINT) for isolated self-test verification.
    /// </summary>
    public static void CreateNtfsJunction(string junctionDirectoryPath, string targetDirectoryPath)
    {
        Directory.CreateDirectory(junctionDirectoryPath);
        string fullTarget = Path.GetFullPath(targetDirectoryPath);
        string substituteName = @"\??\" + fullTarget;

        byte[] subBytes = Encoding.Unicode.GetBytes(substituteName);
        byte[] printBytes = Encoding.Unicode.GetBytes(fullTarget);

        int pathBufferLen = subBytes.Length + 2 + printBytes.Length + 2;
        int reparseDataLen = 8 + pathBufferLen;
        int totalLen = 8 + reparseDataLen;

        byte[] buffer = new byte[totalLen];
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(0, 4), Win32InstallerInterop.IoReparseTagMountPoint);
        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(4, 2), (ushort)reparseDataLen);
        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(6, 2), 0);

        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(8, 2), 0);
        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(10, 2), (ushort)subBytes.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(12, 2), (ushort)(subBytes.Length + 2));
        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(14, 2), (ushort)printBytes.Length);

        Buffer.BlockCopy(subBytes, 0, buffer, 16, subBytes.Length);
        Buffer.BlockCopy(printBytes, 0, buffer, 16 + subBytes.Length + 2, printBytes.Length);

        nint rawDir = Win32InstallerInterop.CreateFile(
            lpFileName: junctionDirectoryPath,
            dwDesiredAccess: Win32InstallerInterop.GenericWrite,
            dwShareMode:
                Win32InstallerInterop.FileShareRead |
                Win32InstallerInterop.FileShareWrite |
                Win32InstallerInterop.FileShareDelete,
            lpSecurityAttributes: nint.Zero,
            dwCreationDisposition: Win32InstallerInterop.OpenExisting,
            dwFlagsAndAttributes:
                Win32InstallerInterop.FileFlagBackupSemantics |
                Win32InstallerInterop.FileFlagOpenReparsePoint,
            hTemplateFile: nint.Zero);

        if (rawDir == Win32InstallerInterop.InvalidHandleValue || rawDir == nint.Zero)
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "Failed to open directory for FSCTL_SET_REPARSE_POINT.");
        }

        using SafeFileHandle dirHandle = new(rawDir, ownsHandle: true);
        fixed (byte* pBuf = buffer)
        {
            if (!Win32InstallerInterop.DeviceIoControl(
                    dirHandle,
                    Win32InstallerInterop.FsctlSetReparsePoint,
                    pBuf,
                    (uint)totalLen,
                    nint.Zero,
                    0,
                    out _,
                    nint.Zero))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "DeviceIoControl(FSCTL_SET_REPARSE_POINT) failed.");
            }
        }
    }
}
