using System.Globalization;
using System.Runtime.InteropServices;
using NeonCat.Contracts;
using NeonCat.SensorHost.Security;

namespace NeonCat.SensorHost.Providers;

/// <summary>
/// Shared native Windows ETW session control, process creation metadata, and trace-thread shutdown helpers.
/// </summary>
internal static unsafe partial class EtwSessionHelpers
{
    internal static bool StopNativeSessionByHandle(ulong sessionHandle)
    {
        if (sessionHandle == 0)
        {
            return false;
        }

        int propsSize = sizeof(Win32PipeInterop.EventTraceProperties);
        int totalSize = propsSize + 258;
        nint buf = Marshal.AllocHGlobal(totalSize);
        try
        {
            new Span<byte>((void*)buf, totalSize).Clear();
            Win32PipeInterop.EventTraceProperties props = new()
            {
                Wnode = new Win32PipeInterop.WnodeHeader
                {
                    BufferSize = (uint)totalSize,
                    Flags = Win32PipeInterop.WnodeFlagTracedGuid
                }
            };
            Marshal.StructureToPtr(props, buf, fDeleteOld: false);
            return Win32PipeInterop.ControlTrace(sessionHandle, null, buf, Win32PipeInterop.EventTraceControlStop) == Win32PipeInterop.ErrorSuccess;
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    internal static (bool Ok, uint EventsLost) QueryEventsLost(ulong sessionHandle, string sessionName)
    {
        if (sessionHandle == 0)
        {
            return (false, 0u);
        }

        int propsSize = sizeof(Win32PipeInterop.EventTraceProperties);
        int nameBytes = ((sessionName?.Length ?? 0) + 2) * 2;
        int totalSize = propsSize + nameBytes;
        nint buf = Marshal.AllocHGlobal(totalSize);
        try
        {
            new Span<byte>((void*)buf, totalSize).Clear();
            Win32PipeInterop.EventTraceProperties props = new()
            {
                Wnode = new Win32PipeInterop.WnodeHeader
                {
                    BufferSize = (uint)totalSize,
                    Flags = Win32PipeInterop.WnodeFlagTracedGuid
                },
                LoggerNameOffset = (uint)propsSize
            };
            Marshal.StructureToPtr(props, buf, fDeleteOld: false);
            uint err = Win32PipeInterop.ControlTrace(sessionHandle, null, buf, Win32PipeInterop.EventTraceControlQuery);
            if (err != Win32PipeInterop.ErrorSuccess)
            {
                return (false, 0u);
            }

            Win32PipeInterop.EventTraceProperties resultProps = Marshal.PtrToStructure<Win32PipeInterop.EventTraceProperties>(buf);
            return (true, resultProps.EventsLost);
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    internal static void JoinThreadOutsideLock(
        Thread? thread,
        int stopJoinTimeoutMs,
        object sync,
        Action<Thread> clearIfDraining)
    {
        if (thread is null || thread == Thread.CurrentThread || !thread.IsAlive)
        {
            return;
        }

        if (thread.Join(stopJoinTimeoutMs))
        {
            lock (sync)
            {
                clearIfDraining(thread);
            }
        }
    }

    internal static int ExtractPidFromSessionName(string sessionName, string sessionNamePrefix)
    {
        string suffix = sessionName[sessionNamePrefix.Length..];
        return int.TryParse(suffix, NumberStyles.Integer, CultureInfo.InvariantCulture, out int pid)
            ? pid
            : Environment.ProcessId;
    }

    internal static (ulong CreationTime, string? ExeBaseName) ResolveProcessCreationAndName(uint pid, bool resolveExeBaseName)
    {
        nint hProc = Win32PipeInterop.OpenProcess(
            Win32PipeInterop.ProcessQueryLimitedInformation,
            bInheritHandle: false,
            dwProcessId: pid);
        if (hProc == nint.Zero)
        {
            return (0UL, null);
        }

        try
        {
            ulong creationTime = 0UL;
            if (Win32PipeInterop.GetProcessTimes(hProc, out Win32PipeInterop.FileTime ct, out _, out _, out _))
            {
                creationTime = ct.ToUInt64();
            }

            string? baseName = null;
            if (resolveExeBaseName)
            {
                char* buf = stackalloc char[512];
                uint len = 512;
                if (Win32PipeInterop.QueryFullProcessImageName(hProc, 0, buf, ref len) && len > 0)
                {
                    ReadOnlySpan<char> fullSpan = new(buf, (int)len);
                    int lastSlash = fullSpan.LastIndexOfAny('\\', '/');
                    baseName = lastSlash >= 0 ? new string(fullSpan[(lastSlash + 1)..]) : new string(fullSpan);
                }
            }

            return (creationTime, baseName);
        }
        finally
        {
            Win32PipeInterop.CloseHandle(hProc);
        }
    }

    internal static ProviderSampleSnapshot BuildFpsSampleSnapshot(
        IReadOnlyCollection<string> requestedMetricIds,
        AggregatedFpsMetrics metrics,
        string deviceVendor,
        string providerSource,
        long monotonicTimestampMs)
    {
        // Anonymized device descriptor: never emits executable path, command line, or window title.
        DeviceDescriptor anonGameDevice = new(
            DeviceId: "game:foreground",
            Kind: "game_session",
            Name: "Interactive Foreground Render Session",
            Vendor: deviceVendor,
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
                    Source: providerSource,
                    Value: Math.Round(metrics.Fps, 1),
                    Unit: "fps",
                    Quality: SampleQuality.Good,
                    Availability: MetricAvailability.Available,
                    Reason: null,
                    MonotonicTimestampMs: monotonicTimestampMs),
                SensorMetricCatalog.GameFrameTimeMs => new MetricSample(
                    MetricId: SensorMetricCatalog.GameFrameTimeMs,
                    DeviceId: "game:foreground",
                    Source: providerSource,
                    Value: Math.Round(metrics.AverageFrameTimeMs, 2),
                    Unit: "ms",
                    Quality: SampleQuality.Good,
                    Availability: MetricAvailability.Available,
                    Reason: null,
                    MonotonicTimestampMs: monotonicTimestampMs),
                SensorMetricCatalog.GameFrameTimeP99Ms => new MetricSample(
                    MetricId: SensorMetricCatalog.GameFrameTimeP99Ms,
                    DeviceId: "game:foreground",
                    Source: providerSource,
                    Value: Math.Round(metrics.P99FrameTimeMs, 2),
                    Unit: "ms",
                    Quality: SampleQuality.Good,
                    Availability: MetricAvailability.Available,
                    Reason: null,
                    MonotonicTimestampMs: monotonicTimestampMs),
                _ => new MetricSample(
                    MetricId: metricId,
                    DeviceId: "game:foreground",
                    Source: providerSource,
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

    internal static ProviderSampleSnapshot BuildUnavailableFpsSnapshot(
        IReadOnlyCollection<string> requestedMetricIds,
        string providerSource,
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
                Source: providerSource,
                Value: null,
                Unit: metricId == SensorMetricCatalog.GameFps ? "fps" : "ms",
                Quality: SampleQuality.Missing,
                Availability: availability,
                Reason: reason,
                MonotonicTimestampMs: monotonicTimestampMs));
        }

        return new ProviderSampleSnapshot(Array.Empty<DeviceDescriptor>(), samples);
    }

    [LibraryImport("advapi32.dll", EntryPoint = "StartTraceW", SetLastError = false, StringMarshalling = StringMarshalling.Utf16)]
    internal static partial uint StartTraceW(out ulong traceHandle, string instanceName, nint properties);

    [LibraryImport("advapi32.dll", EntryPoint = "EnableTraceEx2", SetLastError = false)]
    internal static partial uint EnableTraceEx2(
        ulong traceHandle,
        in Guid providerId,
        uint controlCode,
        byte level,
        ulong matchAnyKeyword,
        ulong matchAllKeyword,
        uint timeout,
        nint enableParameters);

    [LibraryImport("advapi32.dll", EntryPoint = "OpenTraceW", SetLastError = true)]
    internal static partial ulong OpenTraceRaw(nint logfile);

    [LibraryImport("advapi32.dll", EntryPoint = "ProcessTrace", SetLastError = false)]
    internal static partial uint ProcessTrace(ulong* handleArray, uint handleCount, nint startTime, nint endTime);

    [LibraryImport("advapi32.dll", EntryPoint = "CloseTrace", SetLastError = false)]
    internal static partial uint CloseTrace(ulong traceHandle);
}
