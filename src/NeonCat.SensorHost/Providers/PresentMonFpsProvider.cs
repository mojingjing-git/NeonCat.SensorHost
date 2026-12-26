using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using NeonCat.Contracts;
using NeonCat.SensorHost.Security;

namespace NeonCat.SensorHost.Providers;

public sealed record PresentMonFrameEvent(
    uint ProcessId,
    double FrameTimeMs,
    long MonotonicTimestampMs);

public interface IEtwSessionController
{
    bool TryStopSession(string sessionName);
    IReadOnlyList<string> CleanupOrphanSessions(string sessionPrefix, int currentProcessId);
}

public interface IInteractiveSessionFilter
{
    bool IsInteractiveUserProcess(uint processId, string? processName);
}

public interface IPresentMonProcessHandle : IDisposable
{
    bool IsRunning { get; }
    void TerminateImmediately();
}

public interface IPresentMonProcessRunner
{
    bool IsBinaryAvailable(string executablePath);
    IPresentMonProcessHandle StartCapture(
        string executablePath,
        string sessionName,
        Action<string> onStdoutLine);
}

public sealed unsafe class WindowsEtwSessionController : IEtwSessionController
{
    private const int MaxSessionNameChars = 128;

    public bool TryStopSession(string sessionName)
    {
        if (string.IsNullOrWhiteSpace(sessionName))
        {
            return false;
        }

        int propsSize = Marshal.SizeOf<Win32PipeInterop.EventTraceProperties>();
        int nameBytes = (MaxSessionNameChars + 1) * 2;
        int totalSize = propsSize + nameBytes;
        nint buffer = Marshal.AllocHGlobal(totalSize);

        try
        {
            new Span<byte>((void*)buffer, totalSize).Clear();
            Win32PipeInterop.EventTraceProperties props = new()
            {
                Wnode = new Win32PipeInterop.WnodeHeader
                {
                    BufferSize = (uint)totalSize,
                    Flags = Win32PipeInterop.WnodeFlagTracedGuid
                },
                LoggerNameOffset = (uint)propsSize
            };
            Marshal.StructureToPtr(props, buffer, fDeleteOld: false);

            uint err = Win32PipeInterop.ControlTrace(
                0,
                sessionName,
                buffer,
                Win32PipeInterop.EventTraceControlStop);

            return err == Win32PipeInterop.ErrorSuccess;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    public IReadOnlyList<string> CleanupOrphanSessions(string sessionPrefix, int currentProcessId)
    {
        List<string> stopped = [];

        // Stop our own current session name first if left over from an earlier abnormal exit of same PID.
        string ownName = $"{sessionPrefix}{currentProcessId}";
        if (TryStopSession(ownName))
        {
            stopped.Add(ownName);
        }

        // Enumerate active ETW sessions via QueryAllTracesW (retrying up to 512 buffers on overflow).
        int propsSize = Marshal.SizeOf<Win32PipeInterop.EventTraceProperties>();
        int strBytes = 512 * 2;
        int entrySize = propsSize + strBytes * 2;

        for (int maxSessions = 64; maxSessions <= 512; maxSessions *= 2)
        {
            nint[] buffers = new nint[maxSessions];
            try
            {
                for (int i = 0; i < maxSessions; i++)
                {
                    buffers[i] = Marshal.AllocHGlobal(entrySize);
                    new Span<byte>((void*)buffers[i], entrySize).Clear();
                    Win32PipeInterop.EventTraceProperties props = new()
                    {
                        Wnode = new Win32PipeInterop.WnodeHeader
                        {
                            BufferSize = (uint)entrySize,
                            Flags = Win32PipeInterop.WnodeFlagTracedGuid
                        },
                        LoggerNameOffset = (uint)propsSize,
                        LogFileNameOffset = (uint)(propsSize + strBytes)
                    };
                    Marshal.StructureToPtr(props, buffers[i], fDeleteOld: false);
                }

                fixed (nint* pArray = buffers)
                {
                    uint status = Win32PipeInterop.QueryAllTraces(pArray, (uint)maxSessions, out uint count);
                    if ((status == Win32PipeInterop.ErrorMoreData ||
                         status == Win32PipeInterop.ErrorInsufficientBuffer ||
                         count > (uint)maxSessions) &&
                        maxSessions < 512)
                    {
                        continue;
                    }

                    if (status != Win32PipeInterop.ErrorSuccess &&
                        status != Win32PipeInterop.ErrorMoreData &&
                        status != Win32PipeInterop.ErrorInsufficientBuffer)
                    {
                        return stopped;
                    }

                    uint inspectCount = Math.Min(count, (uint)maxSessions);
                    for (uint i = 0; i < inspectCount; i++)
                    {
                        Win32PipeInterop.EventTraceProperties p =
                            Marshal.PtrToStructure<Win32PipeInterop.EventTraceProperties>(buffers[i]);
                        if (p.LoggerNameOffset == 0 || p.LoggerNameOffset >= (uint)entrySize)
                        {
                            continue;
                        }

                        string? name = Marshal.PtrToStringUni(buffers[i] + (nint)p.LoggerNameOffset);
                        if (string.IsNullOrWhiteSpace(name) ||
                            !name.StartsWith(sessionPrefix, StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        string suffix = name[sessionPrefix.Length..];
                        int underscoreIdx = suffix.IndexOf('_');
                        ReadOnlySpan<char> pidPart = underscoreIdx >= 0 ? suffix.AsSpan(0, underscoreIdx) : suffix.AsSpan();
                        if (int.TryParse(pidPart, NumberStyles.Integer, CultureInfo.InvariantCulture, out int ownerPid) &&
                            ownerPid != currentProcessId &&
                            !IsProcessAlive(ownerPid))
                        {
                            if (TryStopSession(name))
                            {
                                stopped.Add(name);
                            }
                        }
                    }

                    return stopped;
                }
            }
            finally
            {
                for (int i = 0; i < maxSessions; i++)
                {
                    if (buffers[i] != nint.Zero)
                    {
                        Marshal.FreeHGlobal(buffers[i]);
                    }
                }
            }
        }

        return stopped;
    }

    private static bool IsProcessAlive(int pid)
    {
        try
        {
            using Process p = Process.GetProcessById(pid);
            return !p.HasExited;
        }
        catch
        {
            return false;
        }
    }
}

public sealed class WindowsInteractiveSessionFilter : IInteractiveSessionFilter
{
    private static readonly HashSet<string> ExcludedShellProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "dwm.exe",
        "explorer.exe",
        "ShellExperienceHost.exe",
        "SearchHost.exe",
        "StartMenuExperienceHost.exe",
        "TextInputHost.exe",
        "LockApp.exe",
        "ApplicationFrameHost.exe",
        "NeonCat.Desktop.exe",
        "NeonCat.SensorHost.exe",
        "PresentMon.exe"
    };

    private readonly Func<uint, (bool Ok, uint SessionId)> _pidToSessionResolver;
    private readonly Func<uint> _activeInteractiveSessionResolver;

    public WindowsInteractiveSessionFilter(
        Func<uint, (bool Ok, uint SessionId)>? pidToSessionResolver = null,
        Func<uint>? activeInteractiveSessionResolver = null)
    {
        _pidToSessionResolver = pidToSessionResolver ?? DefaultResolveSession;
        _activeInteractiveSessionResolver = activeInteractiveSessionResolver ?? Win32PipeInterop.WTSGetActiveConsoleSessionId;
    }

    public bool IsInteractiveUserProcess(uint processId, string? processName)
    {
        if (processId == 0)
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(processName))
        {
            string baseName = Path.GetFileName(processName);
            if (ExcludedShellProcesses.Contains(baseName))
            {
                return false;
            }
        }

        uint activeSession = _activeInteractiveSessionResolver();
        if (activeSession == uint.MaxValue || activeSession == 0)
        {
            return false;
        }

        (bool ok, uint procSession) = _pidToSessionResolver(processId);
        if (!ok || procSession == 0)
        {
            return false;
        }

        return procSession == activeSession;
    }

    private static (bool Ok, uint SessionId) DefaultResolveSession(uint pid)
    {
        bool ok = Win32PipeInterop.ProcessIdToSessionId(pid, out uint sessionId);
        return (ok, sessionId);
    }
}

public sealed unsafe partial class OfficialPresentMonProcessRunner : IPresentMonProcessRunner
{
    internal const long AvailabilityCacheTtlMs = 5_000;

    private readonly Func<string, bool> _trustVerifier;
    private readonly Func<long> _monotonicClockMs;
    private readonly object _availabilitySync = new();
    private string? _cachedAvailabilityPath;
    private bool _cachedAvailabilityResult;
    private long _cachedAvailabilityCheckedAtMs = long.MinValue;

    public OfficialPresentMonProcessRunner()
        : this(IsTrustedOfficialPresentMonBinary, static () => Environment.TickCount64)
    {
    }

    internal OfficialPresentMonProcessRunner(
        Func<string, bool> trustVerifier,
        Func<long> monotonicClockMs)
    {
        _trustVerifier = trustVerifier ?? throw new ArgumentNullException(nameof(trustVerifier));
        _monotonicClockMs = monotonicClockMs ?? throw new ArgumentNullException(nameof(monotonicClockMs));
    }

    public bool IsBinaryAvailable(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return false;
        }

        string normalizedPath;
        try
        {
            normalizedPath = Path.GetFullPath(executablePath);
        }
        catch
        {
            return false;
        }

        long nowMs = _monotonicClockMs();
        lock (_availabilitySync)
        {
            if (_cachedAvailabilityPath is not null &&
                string.Equals(_cachedAvailabilityPath, normalizedPath, StringComparison.OrdinalIgnoreCase) &&
                nowMs >= _cachedAvailabilityCheckedAtMs &&
                nowMs - _cachedAvailabilityCheckedAtMs < AvailabilityCacheTtlMs)
            {
                return _cachedAvailabilityResult;
            }
        }

        // Availability is an advisory status cache only. Actual process creation always performs
        // the complete path, reparse-point, handle, and Authenticode verification again.
        bool verified = _trustVerifier(executablePath);
        lock (_availabilitySync)
        {
            _cachedAvailabilityPath = normalizedPath;
            _cachedAvailabilityResult = verified;
            _cachedAvailabilityCheckedAtMs = nowMs;
        }

        return verified;
    }

    public IPresentMonProcessHandle StartCapture(
        string executablePath,
        string sessionName,
        Action<string> onStdoutLine)
    {
        if (!_trustVerifier(executablePath))
        {
            UpdateAvailabilityCache(executablePath, verified: false);
            throw new UnauthorizedAccessException(
                "PresentMon helper executable failed trust, reparse-point, or Authenticode verification.");
        }
        UpdateAvailabilityCache(executablePath, verified: true);

        ProcessStartInfo psi = new()
        {
            FileName = executablePath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = false
        };

        // Read-only ETW capture arguments only — zero DLL injection, zero hooking.
        psi.ArgumentList.Add("--session_name");
        psi.ArgumentList.Add(sessionName);
        psi.ArgumentList.Add("--output_stdout");
        psi.ArgumentList.Add("--stop_existing_session");
        psi.ArgumentList.Add("--no_top");
        psi.ArgumentList.Add("--qpc_time");

        Process proc = new() { StartInfo = psi, EnableRaisingEvents = true };
        proc.OutputDataReceived += (_, e) =>
        {
            if (!string.IsNullOrWhiteSpace(e.Data))
            {
                onStdoutLine(e.Data);
            }
        };

        if (!proc.Start())
        {
            proc.Dispose();
            throw new InvalidOperationException("Failed to start PresentMon ETW helper process.");
        }

        Win32JobObject? jobObject = Win32JobObject.TryCreateKillOnClose(out _);
        if (jobObject is not null && !jobObject.TryAssignProcess(proc, out _))
        {
            jobObject.Dispose();
            jobObject = null;
        }

        proc.BeginOutputReadLine();
        proc.BeginErrorReadLine();
        return new ProcessBackedPresentMonHandle(proc, jobObject);
    }

    private void UpdateAvailabilityCache(string executablePath, bool verified)
    {
        string? normalizedPath = null;
        try
        {
            normalizedPath = Path.GetFullPath(executablePath);
        }
        catch
        {
        }

        if (normalizedPath is null)
        {
            return;
        }

        lock (_availabilitySync)
        {
            _cachedAvailabilityPath = normalizedPath;
            _cachedAvailabilityResult = verified;
            _cachedAvailabilityCheckedAtMs = _monotonicClockMs();
        }
    }

    internal static bool IsTrustedOfficialPresentMonBinary(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath) ||
            executablePath.StartsWith(@"\\", StringComparison.Ordinal) ||
            !Path.IsPathFullyQualified(executablePath))
        {
            return false;
        }

        string fullPath;
        string baseDir;
        try
        {
            fullPath = Path.GetFullPath(executablePath);
            baseDir = Path.GetFullPath(AppContext.BaseDirectory);
        }
        catch
        {
            return false;
        }

        string basePrefix = baseDir.EndsWith(Path.DirectorySeparatorChar)
            ? baseDir
            : baseDir + Path.DirectorySeparatorChar;
        if (!fullPath.StartsWith(basePrefix, StringComparison.OrdinalIgnoreCase) || !File.Exists(fullPath))
        {
            return false;
        }

        if (HasReparsePointOnRelativeSegments(baseDir, Path.GetRelativePath(baseDir, fullPath)))
        {
            return false;
        }

        nint rawHandle = Win32PipeInterop.CreateFile(
            lpFileName: fullPath,
            dwDesiredAccess: Win32PipeInterop.FileReadData | Win32PipeInterop.FileReadAttributes,
            dwShareMode: FileShareRead,
            lpSecurityAttributes: nint.Zero,
            dwCreationDisposition: Win32PipeInterop.OpenExisting,
            dwFlagsAndAttributes: FileFlagOpenReparsePoint,
            hTemplateFile: nint.Zero);
        if (rawHandle == Win32PipeInterop.InvalidHandleValue || rawHandle == nint.Zero)
        {
            return false;
        }

        using var handle = new SafeFileHandle(rawHandle, ownsHandle: true);
        if (GetFileType(handle) != FileTypeDisk)
        {
            return false;
        }

        if (!GetFileInformationByHandle(handle, out ByHandleFileInformation fileInfo) ||
            (fileInfo.FileAttributes & FileAttributeReparsePoint) != 0 ||
            (fileInfo.FileAttributes & FileAttributeDirectory) != 0)
        {
            return false;
        }

        char[] pathBuf = new char[1024];
        uint finalLen;
        fixed (char* pPathBuf = pathBuf)
        {
            finalLen = GetFinalPathNameByHandle(handle, pPathBuf, (uint)pathBuf.Length, VolumeNameDos);
        }

        if (finalLen == 0 || finalLen >= pathBuf.Length)
        {
            return false;
        }

        string resolvedFinal = NormalizeDosPath(new string(pathBuf, 0, (int)finalLen));
        string normBasePrefix = NormalizeDosPath(basePrefix);
        if (!resolvedFinal.StartsWith(normBasePrefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return VerifyAuthenticodeSignature(fullPath);
    }

    private static bool HasReparsePointOnRelativeSegments(string baseDir, string relativePath)
    {
        if (Path.IsPathRooted(relativePath))
        {
            return true;
        }

        string current = baseDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
        {
            return true;
        }

        string[] segments = relativePath.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
        foreach (string seg in segments)
        {
            if (seg is "." or "..")
            {
                return true;
            }

            current = Path.Combine(current, seg);
            try
            {
                if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                {
                    return true;
                }
            }
            catch
            {
                return true;
            }
        }

        return false;
    }

    private static string NormalizeDosPath(string path)
    {
        if (path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            return @"\\" + path[8..];
        }

        return path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path[4..] : path;
    }

    private static bool VerifyAuthenticodeSignature(string filePath)
    {
        Guid actionGuid = new(0x00AAC56B, 0xCD44, 0x11d0, 0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE);
        fixed (char* pFilePath = filePath)
        {
            WintrustFileInfo fileInfo = new()
            {
                cbStruct = (uint)sizeof(WintrustFileInfo),
                pcwszFilePath = pFilePath,
                hFile = nint.Zero,
                pgKnownSubject = nint.Zero
            };

            WintrustData trustData = new()
            {
                cbStruct = (uint)sizeof(WintrustData),
                pPolicyCallbackData = nint.Zero,
                pSIPClientData = nint.Zero,
                dwUIChoice = WtdUiNone,
                fdwRevocationChecks = WtdRevokeNone,
                dwUnionChoice = WtdChoiceFile,
                pFile = (nint)(&fileInfo),
                dwStateAction = WtdStateActionVerify,
                hWVTStateData = nint.Zero,
                pwszURLReference = nint.Zero,
                dwProvFlags = WtdCacheOnlyUrlRetrieval,
                dwUIContext = 0,
                pSignatureSettings = nint.Zero
            };

            int verifyRc;
            try
            {
                verifyRc = WinVerifyTrust(InvalidHandleValue, &actionGuid, &trustData);
            }
            finally
            {
                if (trustData.hWVTStateData != nint.Zero)
                {
                    trustData.dwStateAction = WtdStateActionClose;
                    _ = WinVerifyTrust(InvalidHandleValue, &actionGuid, &trustData);
                }
            }

            return verifyRc == 0;
        }
    }

    private static readonly nint InvalidHandleValue = new(-1);
    private const uint FileShareRead = 0x00000001;
    private const uint FileAttributeDirectory = 0x00000010;
    private const uint FileAttributeReparsePoint = 0x00000400;
    private const uint FileFlagOpenReparsePoint = 0x00200000;
    private const uint FileTypeDisk = 0x00000001;
    private const uint VolumeNameDos = 0x00000000;
    private const uint WtdUiNone = 2;
    private const uint WtdRevokeNone = 0;
    private const uint WtdChoiceFile = 1;
    private const uint WtdStateActionVerify = 1;
    private const uint WtdStateActionClose = 2;
    private const uint WtdCacheOnlyUrlRetrieval = 0x00001000;

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint FileAttributes;
        public ulong CreationTime;
        public ulong LastAccessTime;
        public ulong LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WintrustFileInfo
    {
        public uint cbStruct;
        public char* pcwszFilePath;
        public nint hFile;
        public nint pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WintrustData
    {
        public uint cbStruct;
        public nint pPolicyCallbackData;
        public nint pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public nint pFile;
        public uint dwStateAction;
        public nint hWVTStateData;
        public nint pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public nint pSignatureSettings;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial uint GetFileType(SafeFileHandle hFile);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileInformationByHandle(SafeFileHandle hFile, out ByHandleFileInformation lpFileInformation);

    [LibraryImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", SetLastError = true)]
    private static partial uint GetFinalPathNameByHandle(SafeFileHandle hFile, char* lpszFilePath, uint cchFilePath, uint dwFlags);

    [LibraryImport("wintrust.dll")]
    private static partial int WinVerifyTrust(nint hwnd, Guid* pgActionID, WintrustData* pWVTData);

    private sealed class ProcessBackedPresentMonHandle(Process process, Win32JobObject? jobObject) : IPresentMonProcessHandle
    {
        private bool _disposed;

        public bool IsRunning
        {
            get
            {
                if (_disposed)
                {
                    return false;
                }
                try
                {
                    return !process.HasExited;
                }
                catch
                {
                    return false;
                }
            }
        }

        public void TerminateImmediately()
        {
            if (_disposed)
            {
                return;
            }

            try
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                    process.WaitForExit(1000);
                }
            }
            catch
            {
            }
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            TerminateImmediately();
            jobObject?.Dispose();
            process.Dispose();
        }
    }
}

/// <summary>
/// Independent PresentMon ETW FPS telemetry provider.
/// Completely decoupled from PawnIO and LHM; gated strictly by EtwFpsAuthorized, uses a unique
/// per-host ETW session name (NeonCatFps_&lt;pid&gt;), cleans up orphan sessions on start/stop,
/// filters to interactive user processes only, leaks zero paths or command lines, and supports
/// instant one-click disable for anti-cheat compatibility.
/// </summary>
public sealed class PresentMonFpsProvider : ISensorProvider
{
    public const string SessionNamePrefix = "NeonCatFps_";
    public const long CrashRestartBackoffMs = 30_000;
    private const string ProviderSource = "NeonCat.SensorHost.PresentMonEtw";

    private static readonly string[] SupportedMetrics =
    [
        SensorMetricCatalog.GameFps,
        SensorMetricCatalog.GameFrameTimeMs,
        SensorMetricCatalog.GameFrameTimeP99Ms
    ];

    private readonly string _presentMonExecutablePath;
    private readonly IEtwSessionController _etwController;
    private readonly IInteractiveSessionFilter _sessionFilter;
    private readonly IPresentMonProcessRunner _processRunner;
    private readonly Func<long> _monotonicClockMs;
    private readonly EtwFpsFrameAggregator _aggregator;
    private readonly INativeEtwFpsBackend _nativeFallback;
    private readonly bool _ownsNativeFallback;
    private readonly object _sync = new();
    private readonly object _aggregationSync = new();

    private const long PidFilterCacheTtlMs = 1000;
    private readonly record struct PidFilterCacheKey(uint Pid, ulong AppNameHash);
    private readonly record struct PidFilterCacheEntry(bool Allowed, long ExpiresAtMs);

    private readonly ConcurrentDictionary<PidFilterCacheKey, PidFilterCacheEntry> _pidFilterCache = new();
    private IPresentMonProcessHandle? _activeProcess;
    private volatile bool _etwFpsAuthorized;
    private volatile bool _instantlyDisabled;
    private volatile bool _systemSuspended;
    private volatile bool _captureActive;
    private bool _usingNativeFallback;
    private bool _pendingCrashRestart;
    private long _lastStartAttemptMs = long.MinValue;
    private int _activationCount;
    private int _orphanCleanupCount;
    private int _crashRestartCount;
    private bool _disposed;

    // Parsed column indices from PresentMon CSV header
    private int _colApplication = 0;
    private int _colProcessId = 1;
    private int _colMsBetweenPresents = 9;

    public string EtwSessionName { get; }
    public SensorCapabilityKind CapabilityKind => SensorCapabilityKind.GameFpsEtw;
    public IReadOnlyList<string> SupportedMetricIds => SupportedMetrics;

    public bool EtwFpsAuthorized
        => _etwFpsAuthorized && !_instantlyDisabled;

    public bool IsCaptureActive
    {
        get
        {
            lock (_sync)
            {
                if (_usingNativeFallback)
                {
                    return _nativeFallback.IsCaptureActive;
                }
                return _captureActive && _activeProcess is { IsRunning: true };
            }
        }
    }

    public bool UsingNativeFallback
    {
        get
        {
            lock (_sync)
            {
                return _usingNativeFallback;
            }
        }
    }

    public int ActivationCount => Volatile.Read(ref _activationCount);
    public int OrphanCleanupCount => Volatile.Read(ref _orphanCleanupCount);
    public int CrashRestartCount => Volatile.Read(ref _crashRestartCount);

    public bool IsAvailable
    {
        get
        {
            lock (_sync)
            {
                if (!_etwFpsAuthorized || _instantlyDisabled)
                {
                    return false;
                }
            }

            bool binaryAvailable = _processRunner.IsBinaryAvailable(_presentMonExecutablePath);
            lock (_sync)
            {
                return _etwFpsAuthorized &&
                       !_instantlyDisabled &&
                       (binaryAvailable || _nativeFallback.IsAvailable);
            }
        }
    }

    public string StatusCode
    {
        get
        {
            lock (_sync)
            {
                if (_instantlyDisabled)
                {
                    return "ETW_FPS_DISABLED_FOR_ANTICHEAT";
                }
                if (!_etwFpsAuthorized)
                {
                    return "CAPABILITY_NOT_AUTHORIZED";
                }
            }

            bool binaryAvailable = _processRunner.IsBinaryAvailable(_presentMonExecutablePath);
            lock (_sync)
            {
                if (_instantlyDisabled)
                {
                    return "ETW_FPS_DISABLED_FOR_ANTICHEAT";
                }
                if (!_etwFpsAuthorized)
                {
                    return "CAPABILITY_NOT_AUTHORIZED";
                }
                if (!binaryAvailable)
                {
                    return _nativeFallback.StatusCode;
                }
                return _captureActive && _activeProcess is { IsRunning: true } ? "OK" : "STANDBY";
            }
        }
    }

    public PresentMonFpsProvider(
        bool etwFpsAuthorized,
        string? presentMonExecutablePath = null,
        IEtwSessionController? etwController = null,
        IInteractiveSessionFilter? sessionFilter = null,
        IPresentMonProcessRunner? processRunner = null,
        Func<long>? monotonicClockMs = null,
        int? hostProcessId = null,
        INativeEtwFpsBackend? nativeEtwFallback = null,
        Func<uint, ulong>? processStartKeyResolver = null,
        Func<uint?>? foregroundPidResolver = null)
    {
        int pid = hostProcessId ?? Environment.ProcessId;
        EtwSessionName = $"{SessionNamePrefix}{pid}";
        _etwFpsAuthorized = etwFpsAuthorized;
        _presentMonExecutablePath = presentMonExecutablePath
            ?? Path.Combine(AppContext.BaseDirectory, "PresentMon.exe");
        _etwController = etwController ?? new WindowsEtwSessionController();
        _sessionFilter = sessionFilter ?? new WindowsInteractiveSessionFilter();
        _processRunner = processRunner ?? new OfficialPresentMonProcessRunner();
        _monotonicClockMs = monotonicClockMs ?? (() => Environment.TickCount64);
        _aggregator = new EtwFpsFrameAggregator(
            windowMs: EtwFpsFrameAggregator.DefaultWindowMs,
            perPidCapacity: EtwFpsFrameAggregator.DefaultPerPidCapacity,
            processStartKeyResolver: processStartKeyResolver ?? ResolveProcessCreationTime,
            foregroundPidResolver: foregroundPidResolver);

        if (nativeEtwFallback is not null)
        {
            _nativeFallback = nativeEtwFallback;
            _ownsNativeFallback = false;
        }
        else
        {
            _nativeFallback = new NativeEtwFpsProvider(
                etwFpsAuthorized: etwFpsAuthorized,
                etwController: _etwController,
                sessionFilter: _sessionFilter,
                monotonicClockMs: _monotonicClockMs,
                foregroundPidResolver: foregroundPidResolver,
                hostProcessId: pid);
            _ownsNativeFallback = true;
        }
    }

    /// <summary>
    /// Starts ETW capture ONLY if EtwFpsAuthorized is explicitly enabled and not instantly disabled.
    /// Uses PresentMon.exe when available (with crash auto-restart + 30s backoff) and seamlessly falls back
    /// to NativeEtwFpsProvider when PresentMon.exe is absent.
    /// </summary>
    public bool TryEnsureCaptureStarted()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        bool activePresentMon;
        lock (_sync)
        {
            if (!_etwFpsAuthorized || _instantlyDisabled || _systemSuspended)
            {
                return false;
            }

            activePresentMon = _captureActive && _activeProcess is { IsRunning: true };
        }

        if (activePresentMon)
        {
            return true;
        }

        bool binaryAvailable = _processRunner.IsBinaryAvailable(_presentMonExecutablePath);
        bool delegateToNativeFallback;
        bool stopNativeFallback = false;
        bool stopNativeAfterPresentMonStart = false;
        bool result = false;
        lock (_sync)
        {
            if (!_etwFpsAuthorized || _instantlyDisabled || _systemSuspended)
            {
                return false;
            }

            if (_captureActive && _activeProcess is { IsRunning: true })
            {
                return true;
            }

            if (!binaryAvailable)
            {
                stopNativeFallback = StopCaptureLocked();
                _usingNativeFallback = true;
                delegateToNativeFallback = true;
            }
            else
            {
                bool wasUsingNativeFallback = _usingNativeFallback;
                result = TryEnsureCaptureStartedLocked(_monotonicClockMs(), out delegateToNativeFallback);
                stopNativeAfterPresentMonStart = wasUsingNativeFallback && result;
                if (!result && wasUsingNativeFallback)
                {
                    delegateToNativeFallback = true;
                }
            }
        }

        if (stopNativeFallback && !delegateToNativeFallback)
        {
            _nativeFallback.StopCapture();
        }
        if (stopNativeAfterPresentMonStart)
        {
            _nativeFallback.StopCapture();
        }

        if (delegateToNativeFallback)
        {
            bool wasActive = _nativeFallback.IsCaptureActive;
            bool started = wasActive || _nativeFallback.TryEnsureCaptureStarted();
            lock (_sync)
            {
                _captureActive = started && _etwFpsAuthorized && !_instantlyDisabled && !_systemSuspended;
                if (started && !wasActive && _captureActive)
                {
                    Interlocked.Increment(ref _activationCount);
                }

                return _captureActive;
            }
        }

        return result;
    }

    private bool TryEnsureCaptureStartedLocked(long nowMs, out bool delegateToNativeFallback)
    {
        delegateToNativeFallback = false;
        if (!_etwFpsAuthorized || _instantlyDisabled || _systemSuspended)
        {
            return false;
        }

        if (_captureActive && _activeProcess is { IsRunning: true })
        {
            _usingNativeFallback = false;
            return true;
        }

        if (_activeProcess is not null && !_activeProcess.IsRunning)
        {
            _pendingCrashRestart = true;
            _captureActive = false;
            try
            {
                _activeProcess.Dispose();
            }
            finally
            {
                _activeProcess = null;
            }
            _etwController.TryStopSession(EtwSessionName);
        }

        if (_lastStartAttemptMs != long.MinValue &&
            nowMs - _lastStartAttemptMs < CrashRestartBackoffMs)
        {
            return false;
        }

        _lastStartAttemptMs = nowMs;

        // Clean up any orphaned sessions before starting a fresh session.
        _etwController.CleanupOrphanSessions(SessionNamePrefix, ExtractPidFromSessionName());
        Interlocked.Increment(ref _orphanCleanupCount);

        try
        {
            _activeProcess = _processRunner.StartCapture(
                _presentMonExecutablePath,
                EtwSessionName,
                OnPresentMonCsvLine);
            _usingNativeFallback = false;
            _captureActive = true;
            Interlocked.Increment(ref _activationCount);
            if (_pendingCrashRestart)
            {
                _pendingCrashRestart = false;
                Interlocked.Increment(ref _crashRestartCount);
            }
            return true;
        }
        catch
        {
            _activeProcess = null;
            _captureActive = false;
            return false;
        }
    }

    /// <summary>
    /// Instant one-click disable for anti-cheat compatibility:
    /// revokes runtime capture immediately, kills helper process, stops ETW trace session, and clears frame state.
    /// </summary>
    public void DisableImmediately()
    {
        bool stopNative;
        lock (_sync)
        {
            _instantlyDisabled = true;
            _etwFpsAuthorized = false;
            stopNative = StopCaptureLocked();
        }

        if (stopNative)
        {
            _nativeFallback.StopCapture();
        }

        _nativeFallback.DisableImmediately();
    }

    public void StopCapture()
    {
        bool stopNative;
        lock (_sync)
        {
            stopNative = StopCaptureLocked();
            _lastStartAttemptMs = long.MinValue;
        }

        if (stopNative)
        {
            _nativeFallback.StopCapture();
        }
    }

    public void SetSystemSuspended(bool suspended)
    {
        bool stopNative = false;
        lock (_sync)
        {
            _systemSuspended = suspended;
            if (suspended)
            {
                stopNative = StopCaptureLocked();
                _lastStartAttemptMs = long.MinValue;
            }
        }

        if (stopNative)
        {
            _nativeFallback.StopCapture();
        }

        _nativeFallback.SetSystemSuspended(suspended);
    }

    public void EnterIdleSleep()
    {
        StopCapture();
        _nativeFallback.EnterIdleSleep();
    }

    public void WakeFromIdle()
    {
        _nativeFallback.WakeFromIdle();
    }

    public ProviderSampleSnapshot ReadSamples(IReadOnlyCollection<string> requestedMetricIds, long monotonicTimestampMs)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        bool activePresentMon;
        lock (_sync)
        {
            if (!_etwFpsAuthorized || _instantlyDisabled)
            {
                string reason = _instantlyDisabled ? "ETW_FPS_DISABLED_FOR_ANTICHEAT" : "ETW_FPS_NOT_AUTHORIZED";
                return BuildUnavailableSnapshot(requestedMetricIds, monotonicTimestampMs, MetricAvailability.PermissionDenied, reason);
            }

            if (_systemSuspended)
            {
                return BuildUnavailableSnapshot(requestedMetricIds, monotonicTimestampMs, MetricAvailability.Unavailable, "SYSTEM_POWER_SUSPENDED");
            }

            activePresentMon = _captureActive && _activeProcess is { IsRunning: true };
        }

        bool useNativeFallback = false;
        bool stopNative = false;
        bool stopNativeAfterPresentMonStart = false;
        if (!activePresentMon)
        {
            bool binaryAvailable = _processRunner.IsBinaryAvailable(_presentMonExecutablePath);
            lock (_sync)
            {
                if (!_etwFpsAuthorized || _instantlyDisabled)
                {
                    string reason = _instantlyDisabled ? "ETW_FPS_DISABLED_FOR_ANTICHEAT" : "ETW_FPS_NOT_AUTHORIZED";
                    return BuildUnavailableSnapshot(requestedMetricIds, monotonicTimestampMs, MetricAvailability.PermissionDenied, reason);
                }

                if (_systemSuspended)
                {
                    return BuildUnavailableSnapshot(requestedMetricIds, monotonicTimestampMs, MetricAvailability.Unavailable, "SYSTEM_POWER_SUSPENDED");
                }

                if (!binaryAvailable)
                {
                    if (!_usingNativeFallback)
                    {
                        stopNative = StopCaptureLocked();
                    }
                    _usingNativeFallback = true;
                    useNativeFallback = true;
                }
                else
                {
                    bool wasUsingNativeFallback = _usingNativeFallback;
                    bool restarted = TryEnsureCaptureStartedLocked(monotonicTimestampMs, out bool delegateToNative);
                    stopNativeAfterPresentMonStart = wasUsingNativeFallback && restarted;
                    if (delegateToNative)
                    {
                        useNativeFallback = true;
                    }
                    else if (!restarted && wasUsingNativeFallback && _usingNativeFallback)
                    {
                        useNativeFallback = true;
                    }
                    else if (!restarted)
                    {
                        return BuildUnavailableSnapshot(
                            requestedMetricIds,
                            monotonicTimestampMs,
                            MetricAvailability.Unavailable,
                            "PRESENTMON_CRASH_RESTART_BACKOFF");
                    }
                }
            }
        }

        if (stopNative && !useNativeFallback)
        {
            _nativeFallback.StopCapture();
        }
        if (stopNativeAfterPresentMonStart)
        {
            _nativeFallback.StopCapture();
        }

        if (useNativeFallback)
        {
            if (!_nativeFallback.IsCaptureActive)
            {
                _ = TryEnsureCaptureStarted();
            }

            return _nativeFallback.ReadSamples(requestedMetricIds, monotonicTimestampMs);
        }

        AggregatedFpsMetrics? metrics = null;
        string? unavailableReason = null;
        MetricAvailability unavailableAvailability = MetricAvailability.Unavailable;
        lock (_aggregationSync)
        {
            if (!_etwFpsAuthorized || _instantlyDisabled)
            {
                unavailableReason = _instantlyDisabled ? "ETW_FPS_DISABLED_FOR_ANTICHEAT" : "ETW_FPS_NOT_AUTHORIZED";
                unavailableAvailability = MetricAvailability.PermissionDenied;
            }
            else if (_systemSuspended)
            {
                unavailableReason = "SYSTEM_POWER_SUSPENDED";
            }
            else
            {
                metrics = _aggregator.TryComputeMetrics(monotonicTimestampMs);
                if (metrics is null)
                {
                    unavailableReason = "NO_ACTIVE_INTERACTIVE_GAME_PRESENT";
                }
            }
        }

        if (unavailableReason is not null)
        {
            return BuildUnavailableSnapshot(
                requestedMetricIds,
                monotonicTimestampMs,
                unavailableAvailability,
                unavailableReason);
        }

        // Anonymized device descriptor: never emits executable path, command line, or window title.
        DeviceDescriptor anonGameDevice = new(
            DeviceId: "game:foreground",
            Kind: "game_session",
            Name: "Interactive Foreground Render Session",
            Vendor: "PresentMon.ETW",
            VendorId: 0,
            DeviceIdHex: 0,
            AdapterLuid: null,
            PciBus: null,
            PciDevice: null,
            PciFunction: null,
            IsDiscrete: false,
            DedicatedVramMiB: null,
            PowerState: "Active");

        List<MetricSample> samples = new(requestedMetricIds.Count);
        foreach (string metricId in requestedMetricIds)
        {
            samples.Add(metricId switch
            {
                SensorMetricCatalog.GameFps => new MetricSample(
                    MetricId: SensorMetricCatalog.GameFps,
                    DeviceId: "game:foreground",
                    Source: ProviderSource,
                    Value: Math.Round(metrics!.Fps, 1),
                    Unit: "fps",
                    Quality: SampleQuality.Good,
                    Availability: MetricAvailability.Available,
                    Reason: null,
                    MonotonicTimestampMs: monotonicTimestampMs),
                SensorMetricCatalog.GameFrameTimeMs => new MetricSample(
                    MetricId: SensorMetricCatalog.GameFrameTimeMs,
                    DeviceId: "game:foreground",
                    Source: ProviderSource,
                    Value: Math.Round(metrics!.AverageFrameTimeMs, 2),
                    Unit: "ms",
                    Quality: SampleQuality.Good,
                    Availability: MetricAvailability.Available,
                    Reason: null,
                    MonotonicTimestampMs: monotonicTimestampMs),
                SensorMetricCatalog.GameFrameTimeP99Ms => new MetricSample(
                    MetricId: SensorMetricCatalog.GameFrameTimeP99Ms,
                    DeviceId: "game:foreground",
                    Source: ProviderSource,
                    Value: Math.Round(metrics!.P99FrameTimeMs, 2),
                    Unit: "ms",
                    Quality: SampleQuality.Good,
                    Availability: MetricAvailability.Available,
                    Reason: null,
                    MonotonicTimestampMs: monotonicTimestampMs),
                _ => new MetricSample(
                    MetricId: metricId,
                    DeviceId: "game:foreground",
                    Source: ProviderSource,
                    Value: null,
                    Unit: null,
                    Quality: SampleQuality.Missing,
                    Availability: MetricAvailability.Unsupported,
                    Reason: "UNSUPPORTED_METRIC",
                    MonotonicTimestampMs: monotonicTimestampMs)
            });
        }

        return new ProviderSampleSnapshot([anonGameDevice], samples);
    }

    /// <summary>
    /// Parses a single stdout CSV line emitted by official PresentMon.
    /// Applies interactive-session filtering and discards all process path/name metadata immediately.
    /// </summary>
    internal void OnPresentMonCsvLine(string csvLine)
    {
        if (string.IsNullOrWhiteSpace(csvLine))
        {
            return;
        }

        ReadOnlySpan<char> line = csvLine.AsSpan();
        int firstComma = line.IndexOf(',');
        if (firstComma < 0)
        {
            return;
        }

        ReadOnlySpan<char> col0 = line[..firstComma].Trim();

        // Detect header row dynamically (compatible across PresentMon 1.9.x CSV schemas)
        if (col0.Equals("Application", StringComparison.OrdinalIgnoreCase))
        {
            int colIdx = 0;
            ReadOnlySpan<char> remaining = line;
            while (true)
            {
                int comma = remaining.IndexOf(',');
                ReadOnlySpan<char> token = (comma >= 0 ? remaining[..comma] : remaining).Trim();
                if (token.Equals("Application", StringComparison.OrdinalIgnoreCase))
                {
                    Volatile.Write(ref _colApplication, colIdx);
                }
                else if (token.Equals("ProcessID", StringComparison.OrdinalIgnoreCase))
                {
                    Volatile.Write(ref _colProcessId, colIdx);
                }
                else if (token.Equals("MsBetweenPresents", StringComparison.OrdinalIgnoreCase))
                {
                    Volatile.Write(ref _colMsBetweenPresents, colIdx);
                }

                if (comma < 0)
                {
                    break;
                }

                remaining = remaining[(comma + 1)..];
                colIdx++;
            }
            return;
        }

        if (!_etwFpsAuthorized || _instantlyDisabled || !_captureActive)
        {
            return;
        }

        int colApp = Volatile.Read(ref _colApplication);
        int colPid = Volatile.Read(ref _colProcessId);
        int colMs = Volatile.Read(ref _colMsBetweenPresents);
        int maxCol = Math.Max(colApp, Math.Max(colPid, colMs));
        ReadOnlySpan<char> appSpan = default;
        ReadOnlySpan<char> pidSpan = default;
        ReadOnlySpan<char> msSpan = default;
        bool hasApp = false;
        bool hasPid = false;
        bool hasMs = false;

        int idx = 0;
        ReadOnlySpan<char> cursor = line;
        while (idx <= maxCol)
        {
            int comma = cursor.IndexOf(',');
            ReadOnlySpan<char> field = (comma >= 0 ? cursor[..comma] : cursor).Trim();
            if (idx == colApp) { appSpan = field; hasApp = true; }
            if (idx == colPid) { pidSpan = field; hasPid = true; }
            if (idx == colMs) { msSpan = field; hasMs = true; }

            if (comma < 0)
            {
                break;
            }

            cursor = cursor[(comma + 1)..];
            idx++;
        }

        if (!hasApp || !hasPid || !hasMs)
        {
            return;
        }

        if (!uint.TryParse(pidSpan, NumberStyles.Integer, CultureInfo.InvariantCulture, out uint pid))
        {
            return;
        }

        if (!double.TryParse(msSpan, NumberStyles.Float, CultureInfo.InvariantCulture, out double msBetweenPresents) ||
            double.IsNaN(msBetweenPresents) ||
            double.IsInfinity(msBetweenPresents) ||
            msBetweenPresents <= 0.0 ||
            msBetweenPresents > 10_000.0)
        {
            return;
        }

        long nowMs = _monotonicClockMs();

        // Evaluate interactive session filter outside _sync with 1000ms privacy-safe hash cache (stores zero strings).
        ulong appHash = ComputeFnv1a64IgnoreCase(appSpan);
        var cacheKey = new PidFilterCacheKey(pid, appHash);
        bool allowed;
        if (_pidFilterCache.TryGetValue(cacheKey, out PidFilterCacheEntry cached) && nowMs < cached.ExpiresAtMs)
        {
            allowed = cached.Allowed;
        }
        else
        {
            string tempAppName = appSpan.IsEmpty ? string.Empty : appSpan.ToString();
            allowed = _sessionFilter.IsInteractiveUserProcess(pid, tempAppName);
            if (_pidFilterCache.Count >= 256)
            {
                _pidFilterCache.Clear();
            }
            _pidFilterCache[cacheKey] = new PidFilterCacheEntry(allowed, nowMs + PidFilterCacheTtlMs);
        }

        if (!allowed)
        {
            return;
        }

        lock (_aggregationSync)
        {
            if (!_etwFpsAuthorized || _instantlyDisabled || !_captureActive)
            {
                return;
            }

            _aggregator.RecordFrameTime(pid, msBetweenPresents, nowMs);
        }
    }

    private static ulong ComputeFnv1a64IgnoreCase(ReadOnlySpan<char> text)
    {
        ulong hash = 14695981039346656037UL;
        for (int i = 0; i < text.Length; i++)
        {
            char c = char.ToLowerInvariant(text[i]);
            hash ^= (byte)(c & 0xFF);
            hash *= 1099511628211UL;
            hash ^= (byte)((c >> 8) & 0xFF);
            hash *= 1099511628211UL;
        }
        return hash;
    }

    private bool StopCaptureLocked()
    {
        bool wasActive = _captureActive || _activeProcess is not null;
        _captureActive = false;
        _pendingCrashRestart = false;
        lock (_aggregationSync)
        {
            _aggregator.Clear();
            _pidFilterCache.Clear();
        }

        bool stopNativeFallback = _usingNativeFallback;
        if (_usingNativeFallback)
        {
            _usingNativeFallback = false;
        }

        if (_activeProcess is not null)
        {
            try
            {
                _activeProcess.TerminateImmediately();
                _activeProcess.Dispose();
            }
            finally
            {
                _activeProcess = null;
            }
        }

        if (wasActive)
        {
            _etwController.TryStopSession(EtwSessionName);
            Interlocked.Increment(ref _orphanCleanupCount);
        }

        return stopNativeFallback;
    }

    private static ulong ResolveProcessCreationTime(uint pid) =>
        EtwSessionHelpers.ResolveProcessCreationAndName(pid, resolveExeBaseName: false).CreationTime;

    private int ExtractPidFromSessionName() =>
        EtwSessionHelpers.ExtractPidFromSessionName(EtwSessionName, SessionNamePrefix);

    private static ProviderSampleSnapshot BuildUnavailableSnapshot(
        IReadOnlyCollection<string> requestedMetricIds,
        long monotonicTimestampMs,
        MetricAvailability availability,
        string reason)
    {
        List<MetricSample> samples = new(requestedMetricIds.Count);
        foreach (string metricId in requestedMetricIds)
        {
            samples.Add(new MetricSample(
                MetricId: metricId,
                DeviceId: "game:foreground",
                Source: ProviderSource,
                Value: null,
                Unit: metricId == SensorMetricCatalog.GameFps ? "fps" : "ms",
                Quality: SampleQuality.Missing,
                Availability: availability,
                Reason: reason,
                MonotonicTimestampMs: monotonicTimestampMs));
        }

        return new ProviderSampleSnapshot(Array.Empty<DeviceDescriptor>(), samples);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        bool stopNative;
        lock (_sync)
        {
            stopNative = StopCaptureLocked();
        }

        if (_ownsNativeFallback)
        {
            _nativeFallback.Dispose();
        }
        else if (stopNative)
        {
            _nativeFallback.StopCapture();
        }
    }
}
