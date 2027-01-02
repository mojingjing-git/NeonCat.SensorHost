using System.Runtime.InteropServices;

namespace NeonCat.SensorHost.Providers;

// Windows SDK x64 ETW structures (evntcons.h / evntrace.h / evntprov.h / timezoneapi.h)
// Shared by NativeEtwFpsProvider and NativeEtwNetworkProvider.

[StructLayout(LayoutKind.Sequential)]
internal struct EtwEventDescriptor
{
    public ushort Id;
    public byte Version;
    public byte Channel;
    public byte Level;
    public byte Opcode;
    public ushort Task;
    public ulong Keyword;
}

[StructLayout(LayoutKind.Sequential)]
internal struct EtwEventHeader
{
    public ushort Size;
    public ushort HeaderType;
    public ushort Flags;
    public ushort EventProperty;
    public uint ThreadId;
    public uint ProcessId;
    public long TimeStamp;
    public Guid ProviderId;
    public EtwEventDescriptor EventDescriptor;
    public ulong ProcessorTime;
    public Guid ActivityId;
}

[StructLayout(LayoutKind.Sequential)]
internal struct EtwBufferContext
{
    public ushort ProcessorIndex;
    public ushort LoggerId;
}

[StructLayout(LayoutKind.Sequential)]
internal struct EtwEventRecord
{
    public EtwEventHeader EventHeader;
    public EtwBufferContext BufferContext;
    public ushort ExtendedDataCount;
    public ushort UserDataLength;
    public nint ExtendedData;
    public nint UserData;
    public nint UserContext;
}

[StructLayout(LayoutKind.Sequential)]
internal struct EtwSystemTime
{
    public ushort Year;
    public ushort Month;
    public ushort DayOfWeek;
    public ushort Day;
    public ushort Hour;
    public ushort Minute;
    public ushort Second;
    public ushort Milliseconds;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct EtwTimeZoneInformation
{
    public int Bias;
    public fixed char StandardName[32];
    public EtwSystemTime StandardDate;
    public int StandardBias;
    public fixed char DaylightName[32];
    public EtwSystemTime DaylightDate;
    public int DaylightBias;
}

[StructLayout(LayoutKind.Sequential)]
internal struct EtwTraceLogfileHeader
{
    public uint BufferSize;
    public uint Version;
    public uint ProviderVersion;
    public uint NumberOfProcessors;
    public long EndTime;
    public uint TimerResolution;
    public uint MaximumFileSize;
    public uint LogFileMode;
    public uint BuffersWritten;
    public Guid LogInstanceGuid;
    public nint LoggerName;
    public nint LogFileName;
    public EtwTimeZoneInformation TimeZone;
    public long BootTime;
    public long PerfFreq;
    public long StartTime;
    public uint ReservedFlags;
    public uint BuffersLost;
}

[StructLayout(LayoutKind.Sequential)]
internal struct EtwEventTraceHeader
{
    public ushort Size;
    public ushort FieldTypeFlags;
    public uint Version;
    public uint ThreadId;
    public uint ProcessId;
    public long TimeStamp;
    public Guid Guid;
    public ulong ProcessorTime;
}

[StructLayout(LayoutKind.Sequential)]
internal struct EtwEventTrace
{
    public EtwEventTraceHeader Header;
    public uint InstanceId;
    public uint ParentInstanceId;
    public Guid ParentGuid;
    public nint MofData;
    public uint MofLength;
    public EtwBufferContext BufferContext;
}

[StructLayout(LayoutKind.Sequential)]
internal struct EtwEventTraceLogfileW
{
    public nint LogFileName;
    public nint LoggerName;
    public long CurrentTime;
    public uint BuffersRead;
    public uint ProcessTraceMode;
    public EtwEventTrace CurrentEvent;
    public EtwTraceLogfileHeader LogfileHeader;
    public nint BufferCallback;
    public uint BufferSize;
    public uint Filled;
    public uint EventsLost;
    public nint EventRecordCallback;
    public uint IsKernelTrace;
    public nint Context;
}
