using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using NeonCat.SensorHost.Security;

namespace NeonCat.SensorHost.Providers;

public interface IEtwSessionController
{
    bool TryStopSession(string sessionName);
    IReadOnlyList<string> CleanupOrphanSessions(string sessionPrefix, int currentProcessId);
}

public interface IInteractiveSessionFilter
{
    bool IsInteractiveUserProcess(uint processId, string? processName);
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
