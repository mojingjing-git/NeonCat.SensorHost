using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace NeonCat.SensorHost.Providers;

public interface INativeNetEtwSessionRunner : IDisposable
{
    bool IsRunning { get; }
    bool TryStart(string sessionName, Action<NativeEtwNetworkProvider.DecodedNetTrafficEvent> onEvent, Action<long> onEventsLost, out string stateCode, out string? errorDetail);
    void Stop();
}

internal unsafe interface INativeNetTraceApi
{
    uint StartTrace(out ulong traceHandle, string instanceName, nint properties);
    uint EnableProvider(ulong traceHandle, in Guid providerId, uint controlCode, byte level, ulong matchAnyKeyword);
    ulong OpenTrace(ref EtwEventTraceLogfileW logfile, out int lastWin32Error);
    uint ProcessTrace(ulong consumerHandle);
    uint CloseTrace(ulong consumerHandle);
}

internal sealed unsafe class Win32NativeNetTraceApi : INativeNetTraceApi
{
    public static readonly Win32NativeNetTraceApi Instance = new();

    public uint StartTrace(out ulong traceHandle, string instanceName, nint properties) =>
        EtwSessionHelpers.StartTraceW(out traceHandle, instanceName, properties);

    public uint EnableProvider(ulong traceHandle, in Guid providerId, uint controlCode, byte level, ulong matchAnyKeyword) =>
        EtwSessionHelpers.EnableTraceEx2(traceHandle, in providerId, controlCode, level, matchAnyKeyword, 0, 0, nint.Zero);

    public ulong OpenTrace(ref EtwEventTraceLogfileW logfile, out int lastWin32Error)
    {
        fixed (EtwEventTraceLogfileW* pLogfile = &logfile)
        {
            ulong handle = EtwSessionHelpers.OpenTraceRaw((nint)pLogfile);
            lastWin32Error = handle == NativeEtwNetworkProvider.InvalidProcessTraceHandle ? Marshal.GetLastPInvokeError() : 0;
            return handle;
        }
    }

    public uint ProcessTrace(ulong consumerHandle)
    {
        ulong handle = consumerHandle;
        return EtwSessionHelpers.ProcessTrace(&handle, 1, nint.Zero, nint.Zero);
    }

    public uint CloseTrace(ulong consumerHandle) =>
        EtwSessionHelpers.CloseTrace(consumerHandle);
}

internal static class NativeKernelNetworkEventDecoder
{
    /// <summary>
    /// Classifies a Microsoft-Windows-Kernel-Network event descriptor into direction and data kind.
    /// Rejects control events and flags TCP Copy / Retransmit so they are never double-counted.
    /// </summary>
    public static bool TryClassifyNetworkEvent(
        in Guid providerId,
        ushort eventId,
        ushort task,
        byte opcode,
        out bool isSend,
        out bool isCountableData,
        out bool isCopyOrRetransmit)
    {
        isSend = false;
        isCountableData = false;
        isCopyOrRetransmit = false;

        if (providerId != NativeEtwNetworkProvider.MicrosoftWindowsKernelNetworkProviderGuid)
        {
            return false;
        }

        if (task == NativeEtwNetworkProvider.TcpTaskId)
        {
            switch (opcode)
            {
                case NativeEtwNetworkProvider.TcpSendOpcode:
                    isSend = true;
                    isCountableData = true;
                    return true;
                case NativeEtwNetworkProvider.TcpRecvOpcode:
                    isSend = false;
                    isCountableData = true;
                    return true;
                case NativeEtwNetworkProvider.TcpRetransmitOpcode:
                case NativeEtwNetworkProvider.TcpCopyOpcode:
                    isSend = opcode == NativeEtwNetworkProvider.TcpRetransmitOpcode;
                    isCopyOrRetransmit = true;
                    return true;
                default:
                    return false;
            }
        }

        if (task == NativeEtwNetworkProvider.UdpTaskId)
        {
            switch (opcode)
            {
                case NativeEtwNetworkProvider.UdpSendOpcode:
                    isSend = true;
                    isCountableData = true;
                    return true;
                case NativeEtwNetworkProvider.UdpRecvOpcode:
                    isSend = false;
                    isCountableData = true;
                    return true;
                default:
                    return false;
            }
        }

        // Manifest EventId fallback when Task is 0 on synthetic or downlevel records.
        if (task == 0)
        {
            switch (eventId)
            {
                case 10 or 26 or 42 or 58:
                    isSend = true;
                    isCountableData = true;
                    return true;
                case 11 or 27 or 43 or 59:
                    isSend = false;
                    isCountableData = true;
                    return true;
                case 14 or 30 or 18 or 34:
                    isCopyOrRetransmit = true;
                    return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Zero-copy decoder for Microsoft-Windows-Kernel-Network payloads (28/36 byte IPv4, 52/60 byte IPv6).
    /// Extracts ONLY direction, byte length, remote IP slice, and local IP slice (never ports or PIDs).
    /// </summary>
    public static bool TryDecodePayloadSpan(
        ReadOnlySpan<byte> payload,
        bool isSend,
        out uint sizeBytes,
        out ReadOnlySpan<byte> remoteAddressBytes,
        out ReadOnlySpan<byte> localAddressBytes)
    {
        sizeBytes = 0;
        remoteAddressBytes = default;
        localAddressBytes = default;

        int addrLen = payload.Length switch
        {
            28 or 36 => 4,
            52 or 60 => 16,
            _ => 0
        };

        if (addrLen == 0)
        {
            return false;
        }

        // Layout: [0..4)=PID, [4..8)=Size, [8..8+addrLen)=RemoteAddr, [8+addrLen..8+2*addrLen)=LocalAddr
        sizeBytes = BinaryPrimitives.ReadUInt32LittleEndian(payload[4..8]);
        remoteAddressBytes = payload.Slice(8, addrLen);
        localAddressBytes = payload.Slice(8 + addrLen, addrLen);
        _ = isSend;
        return true;
    }
}
