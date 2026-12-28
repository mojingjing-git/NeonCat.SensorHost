using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace NeonCat.SensorHost.Security;

/// <summary>
/// Hardened crash-log path resolver and file-handle guard defending privileged
/// LocalSystem/LocalService crash logging against junction/symlink redirection and NTFS hardlink EoP.
/// </summary>
internal static unsafe class CrashLogFileGuard
{
    public const string CrashLogFileName = "crash-sensorhost.log";
    private const int ErrorFileNotFound = 2;
    private const string LocalSystemSidString = "S-1-5-18";
    private const string BuiltinAdminsSidString = "S-1-5-32-544";

    public static string ResolveCrashLogDirectory(bool isServiceMode, string? baseDirectoryOverride = null)
    {
        if (isServiceMode)
        {
            string baseDir = Path.TrimEndingDirectorySeparator(
                Path.GetFullPath(string.IsNullOrWhiteSpace(baseDirectoryOverride)
                    ? AppContext.BaseDirectory
                    : baseDirectoryOverride));

            DirectoryInfo currentDir = new(baseDir);
            if (currentDir.Parent is { } versionsDir &&
                string.Equals(versionsDir.Name, "versions", StringComparison.OrdinalIgnoreCase) &&
                versionsDir.Parent is { } installRootDir)
            {
                return Path.Combine(installRootDir.FullName, "state", "Logs");
            }

            string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            if (!string.IsNullOrWhiteSpace(programFiles))
            {
                return Path.Combine(programFiles, "NeonCat.SensorHost", "state", "Logs");
            }

            return Path.Combine(baseDir, "state", "Logs");
        }

        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            return Path.Combine(localAppData, "NeonCat", "SensorHost", "Logs");
        }

        return Path.Combine(Path.GetTempPath(), "NeonCat.SensorHost.Logs");
    }

    public static string WriteCrashLogEntry(
        string logDirectory,
        string content,
        bool requirePrivilegedOwner,
        long maxCrashLogBytes)
    {
        string safeDir = EnsureLogDirectorySafe(logDirectory, requirePrivilegedOwner);
        string logPath = Path.Combine(safeDir, CrashLogFileName);

        RotateCrashLogIfNeeded(logPath, maxCrashLogBytes);

        using SafeFileHandle handle = OpenValidatedAppendHandle(logPath);
        using FileStream fs = new(handle, FileAccess.Write, bufferSize: 4096, isAsync: false);
        fs.Seek(0, SeekOrigin.End);
        byte[] utf8 = Encoding.UTF8.GetBytes(content);
        fs.Write(utf8, 0, utf8.Length);
        fs.Flush(flushToDisk: true);
        return logPath;
    }

    public static string EnsureLogDirectorySafe(string logDirectory, bool requirePrivilegedOwner)
    {
        if (string.IsNullOrWhiteSpace(logDirectory))
        {
            throw new ArgumentException("Log directory must not be empty.", nameof(logDirectory));
        }

        string fullDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(logDirectory));
        string? root = Path.GetPathRoot(fullDir);
        if (string.IsNullOrWhiteSpace(root))
        {
            throw new IOException($"Unable to determine path root for '{fullDir}'.");
        }

        string trimmedRoot = Path.TrimEndingDirectorySeparator(root);
        if (string.Equals(fullDir, trimmedRoot, StringComparison.OrdinalIgnoreCase))
        {
            throw new IOException($"Crash log directory cannot be a filesystem root: '{fullDir}'.");
        }

        if ((File.GetAttributes(root) & FileAttributes.ReparsePoint) != 0)
        {
            throw new IOException($"Rejected reparse point on path root '{root}'.");
        }

        string remainder = fullDir[root.Length..].TrimStart(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string[] segments = remainder.Split(
            [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar],
            StringSplitOptions.RemoveEmptyEntries);

        string current = root;
        foreach (string seg in segments)
        {
            current = Path.Combine(current, seg);
            if (!Directory.Exists(current))
            {
                Directory.CreateDirectory(current);
            }

            EnsureDirectoryNotReparsePoint(current);
        }

        if (requirePrivilegedOwner)
        {
            VerifyDirectoryOwnedBySystemOrAdmins(fullDir);
        }

        return fullDir;
    }

    public static void RotateCrashLogIfNeeded(string logPath, long maxCrashLogBytes)
    {
        if (!TryGetValidatedExistingFileInfo(logPath, out Win32PipeInterop.ByHandleFileInformation info))
        {
            return;
        }

        long length = ((long)info.FileSizeHigh << 32) | info.FileSizeLow;
        if (length < maxCrashLogBytes)
        {
            return;
        }

        string archivePath = logPath + ".1";
        if (TryGetValidatedExistingFileInfo(archivePath, out _))
        {
            File.Delete(archivePath);
        }

        File.Move(logPath, archivePath, overwrite: true);
    }

    public static SafeFileHandle OpenValidatedAppendHandle(string logPath)
    {
        uint appendAccess =
            Win32PipeInterop.FileWriteData |
            Win32PipeInterop.FileAppendData |
            Win32PipeInterop.FileWriteEa |
            Win32PipeInterop.FileWriteAttributes |
            Win32PipeInterop.FileReadAttributes |
            Win32PipeInterop.Synchronize;

        nint rawHandle = Win32PipeInterop.CreateFile(
            lpFileName: logPath,
            dwDesiredAccess: appendAccess,
            dwShareMode: Win32PipeInterop.FileShareRead,
            lpSecurityAttributes: nint.Zero,
            dwCreationDisposition: Win32PipeInterop.OpenAlways,
            dwFlagsAndAttributes: Win32PipeInterop.FileFlagOpenReparsePoint,
            hTemplateFile: nint.Zero);

        if (rawHandle == Win32PipeInterop.InvalidHandleValue || rawHandle == nint.Zero)
        {
            int err = Marshal.GetLastPInvokeError();
            throw new IOException($"Failed to open crash log '{logPath}' safely (Win32={err}).");
        }

        SafeFileHandle handle = new(rawHandle, ownsHandle: true);
        try
        {
            ValidateRegularNonHardlinkedFileHandle(handle, logPath, out _);
            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    private static bool TryGetValidatedExistingFileInfo(
        string filePath,
        out Win32PipeInterop.ByHandleFileInformation info)
    {
        nint rawHandle = Win32PipeInterop.CreateFile(
            lpFileName: filePath,
            dwDesiredAccess: Win32PipeInterop.FileReadAttributes,
            dwShareMode:
                Win32PipeInterop.FileShareRead |
                Win32PipeInterop.FileShareWrite |
                Win32PipeInterop.FileShareDelete,
            lpSecurityAttributes: nint.Zero,
            dwCreationDisposition: Win32PipeInterop.OpenExisting,
            dwFlagsAndAttributes: Win32PipeInterop.FileFlagOpenReparsePoint,
            hTemplateFile: nint.Zero);

        if (rawHandle == Win32PipeInterop.InvalidHandleValue || rawHandle == nint.Zero)
        {
            int err = Marshal.GetLastPInvokeError();
            if (err == ErrorFileNotFound)
            {
                info = default;
                return false;
            }

            throw new IOException($"Failed to inspect crash log path '{filePath}' (Win32={err}).");
        }

        using SafeFileHandle handle = new(rawHandle, ownsHandle: true);
        ValidateRegularNonHardlinkedFileHandle(handle, filePath, out info);
        return true;
    }

    private static void ValidateRegularNonHardlinkedFileHandle(
        SafeFileHandle handle,
        string displayPath,
        out Win32PipeInterop.ByHandleFileInformation info)
    {
        if (Win32PipeInterop.GetFileType(handle) != Win32PipeInterop.FileTypeDisk)
        {
            throw new IOException($"Crash log path '{displayPath}' did not resolve to a disk file.");
        }

        if (!Win32PipeInterop.GetFileInformationByHandle(handle, out info))
        {
            int err = Marshal.GetLastPInvokeError();
            throw new IOException($"GetFileInformationByHandle failed for '{displayPath}' (Win32={err}).");
        }

        if ((info.FileAttributes & Win32PipeInterop.FileAttributeReparsePoint) != 0)
        {
            throw new IOException(
                $"Rejected reparse point/symlink at crash log path '{displayPath}' (Attributes=0x{info.FileAttributes:X8}).");
        }

        if ((info.FileAttributes & Win32PipeInterop.FileAttributeDirectory) != 0)
        {
            throw new IOException($"Crash log path '{displayPath}' is a directory.");
        }

        if (info.NumberOfLinks > 1)
        {
            throw new IOException(
                $"Rejected hardlinked crash log file '{displayPath}' (NumberOfLinks={info.NumberOfLinks}).");
        }
    }

    private static void EnsureDirectoryNotReparsePoint(string directoryPath)
    {
        nint rawHandle = Win32PipeInterop.CreateFile(
            lpFileName: directoryPath,
            dwDesiredAccess: Win32PipeInterop.FileReadAttributes,
            dwShareMode:
                Win32PipeInterop.FileShareRead |
                Win32PipeInterop.FileShareWrite |
                Win32PipeInterop.FileShareDelete,
            lpSecurityAttributes: nint.Zero,
            dwCreationDisposition: Win32PipeInterop.OpenExisting,
            dwFlagsAndAttributes:
                Win32PipeInterop.FileFlagBackupSemantics |
                Win32PipeInterop.FileFlagOpenReparsePoint,
            hTemplateFile: nint.Zero);

        if (rawHandle == Win32PipeInterop.InvalidHandleValue || rawHandle == nint.Zero)
        {
            int err = Marshal.GetLastPInvokeError();
            throw new IOException($"Failed to inspect directory '{directoryPath}' (Win32={err}).");
        }

        using SafeFileHandle dirHandle = new(rawHandle, ownsHandle: true);
        if (!Win32PipeInterop.GetFileInformationByHandle(dirHandle, out Win32PipeInterop.ByHandleFileInformation info))
        {
            int err = Marshal.GetLastPInvokeError();
            throw new IOException($"GetFileInformationByHandle failed on directory '{directoryPath}' (Win32={err}).");
        }

        if ((info.FileAttributes & Win32PipeInterop.FileAttributeReparsePoint) != 0)
        {
            throw new IOException(
                $"Rejected directory reparse point/junction at '{directoryPath}' (Attributes=0x{info.FileAttributes:X8}).");
        }

        if ((info.FileAttributes & Win32PipeInterop.FileAttributeDirectory) == 0)
        {
            throw new IOException($"Expected directory at '{directoryPath}'.");
        }
    }

    private static void VerifyDirectoryOwnedBySystemOrAdmins(string directoryPath)
    {
        nint rawHandle = Win32PipeInterop.CreateFile(
            lpFileName: directoryPath,
            dwDesiredAccess: Win32PipeInterop.ReadControl | Win32PipeInterop.FileReadAttributes,
            dwShareMode:
                Win32PipeInterop.FileShareRead |
                Win32PipeInterop.FileShareWrite |
                Win32PipeInterop.FileShareDelete,
            lpSecurityAttributes: nint.Zero,
            dwCreationDisposition: Win32PipeInterop.OpenExisting,
            dwFlagsAndAttributes:
                Win32PipeInterop.FileFlagBackupSemantics |
                Win32PipeInterop.FileFlagOpenReparsePoint,
            hTemplateFile: nint.Zero);

        if (rawHandle == Win32PipeInterop.InvalidHandleValue || rawHandle == nint.Zero)
        {
            int err = Marshal.GetLastPInvokeError();
            throw new UnauthorizedAccessException($"Cannot verify owner of service log directory '{directoryPath}' (Win32={err}).");
        }

        using SafeFileHandle dirHandle = new(rawHandle, ownsHandle: true);
        uint secStatus = Win32PipeInterop.GetSecurityInfo(
            dirHandle,
            Win32PipeInterop.SeFileObject,
            Win32PipeInterop.OwnerSecurityInformation,
            out nint ownerSidPtr,
            out _,
            out _,
            out _,
            out nint pSd);

        if (secStatus != Win32PipeInterop.ErrorSuccess)
        {
            if (pSd != nint.Zero)
            {
                Win32PipeInterop.LocalFree(pSd);
            }
            throw new UnauthorizedAccessException(
                $"GetSecurityInfo failed for service log directory '{directoryPath}' (Win32={secStatus}).");
        }

        try
        {
            if (ownerSidPtr == nint.Zero || !Win32PipeInterop.IsValidSid(ownerSidPtr))
            {
                throw new UnauthorizedAccessException($"Invalid owner SID on service log directory '{directoryPath}'.");
            }

            if (!Win32PipeInterop.ConvertSidToStringSid(ownerSidPtr, out nint pStr))
            {
                throw new UnauthorizedAccessException($"ConvertSidToStringSidW failed for '{directoryPath}'.");
            }

            string ownerSid;
            try
            {
                ownerSid = Marshal.PtrToStringUni(pStr) ?? string.Empty;
            }
            finally
            {
                Win32PipeInterop.LocalFree(pStr);
            }

            if (!string.Equals(ownerSid, LocalSystemSidString, StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(ownerSid, BuiltinAdminsSidString, StringComparison.OrdinalIgnoreCase))
            {
                throw new UnauthorizedAccessException(
                    $"Service crash log directory '{directoryPath}' has untrusted owner SID '{ownerSid}'; expected SYSTEM or Builtin Administrators.");
            }
        }
        finally
        {
            if (pSd != nint.Zero)
            {
                Win32PipeInterop.LocalFree(pSd);
            }
        }
    }
}
