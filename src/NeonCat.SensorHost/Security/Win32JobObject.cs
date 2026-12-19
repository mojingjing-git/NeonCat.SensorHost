using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace NeonCat.SensorHost.Security;

/// <summary>
/// Wraps a Windows Job Object configured with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE so helper child processes
/// (such as PresentMon.exe) are terminated by the kernel immediately if NeonCat.SensorHost exits or crashes.
/// </summary>
public sealed unsafe partial class Win32JobObject : IDisposable
{
    private const int JobObjectExtendedLimitInformationClass = 9;
    private const uint JobObjectLimitKillOnJobClose = 0x00002000;

    private nint _jobHandle;
    private bool _disposed;

    private Win32JobObject(nint jobHandle)
    {
        _jobHandle = jobHandle;
    }

    public bool IsValid => !_disposed && _jobHandle != nint.Zero;

    public static Win32JobObject? TryCreateKillOnClose(out int win32Error)
    {
        nint handle = CreateJobObjectW(nint.Zero, null);
        if (handle == nint.Zero)
        {
            win32Error = Marshal.GetLastPInvokeError();
            return null;
        }

        JobObjectExtendedLimitInformation info = default;
        info.BasicLimitInformation.LimitFlags = JobObjectLimitKillOnJobClose;

        if (!SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformationClass,
                &info,
                (uint)sizeof(JobObjectExtendedLimitInformation)))
        {
            win32Error = Marshal.GetLastPInvokeError();
            CloseHandle(handle);
            return null;
        }

        win32Error = 0;
        return new Win32JobObject(handle);
    }

    public bool TryAssignProcess(Process process, out int win32Error)
    {
        ArgumentNullException.ThrowIfNull(process);

        if (_disposed || _jobHandle == nint.Zero)
        {
            win32Error = 6; // ERROR_INVALID_HANDLE
            return false;
        }

        try
        {
            return TryAssignProcessHandle(process.Handle, out win32Error);
        }
        catch (InvalidOperationException)
        {
            win32Error = 87;
            return false;
        }
        catch (Win32Exception ex)
        {
            win32Error = ex.NativeErrorCode;
            return false;
        }
    }

    public bool TryAssignProcessHandle(nint processHandle, out int win32Error)
    {
        if (_disposed || _jobHandle == nint.Zero || processHandle == nint.Zero)
        {
            win32Error = 6;
            return false;
        }

        if (!AssignProcessToJobObject(_jobHandle, processHandle))
        {
            win32Error = Marshal.GetLastPInvokeError();
            return false;
        }

        win32Error = 0;
        return true;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        nint handle = Interlocked.Exchange(ref _jobHandle, nint.Zero);
        if (handle != nint.Zero)
        {
            CloseHandle(handle);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobObjectBasicLimitInformation
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public nuint MinimumWorkingSetSize;
        public nuint MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public nuint Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoCounters
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobObjectExtendedLimitInformation
    {
        public JobObjectBasicLimitInformation BasicLimitInformation;
        public IoCounters IoInfo;
        public nuint ProcessMemoryLimit;
        public nuint JobMemoryLimit;
        public nuint PeakProcessMemoryUsed;
        public nuint PeakJobMemoryUsed;
    }

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint CreateJobObjectW(nint lpJobAttributes, string? lpName);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetInformationJobObject(
        nint hJob,
        int jobObjectInformationClass,
        void* lpJobObjectInformation,
        uint cbJobObjectInformationLength);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AssignProcessToJobObject(nint hJob, nint hProcess);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(nint hObject);
}
