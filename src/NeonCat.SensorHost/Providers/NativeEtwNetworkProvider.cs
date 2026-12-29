using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using NeonCat.Contracts;
using NeonCat.Protocol;
using NeonCat.SensorHost.Security;
using NeonCat.SensorHost.Server;

namespace NeonCat.SensorHost.Providers;

/// <summary>
/// Validation error produced while compiling raw IP exclusion rules inside SensorHost.
/// </summary>
public sealed record HostIpRuleDiagnostic(int LineNumber, string Reason);

/// <summary>
/// Compiled IPv4/IPv6 remote endpoint matcher supporting single IP, CIDR prefix, and IP range rules
/// (capped at 256 active rules) with zero-allocation span matching on the ETW hot path.
/// </summary>
public sealed class HostIpExclusionRuleSet
{
    public const int MaxRules = 256;

    private readonly HashSet<uint> _exactV4;
    private readonly HashSet<UInt128> _exactV6;
    private readonly (uint Network, uint Mask)[] _cidrV4;
    private readonly (UInt128 Network, UInt128 Mask)[] _cidrV6;
    private readonly (uint Start, uint End)[] _rangeV4;
    private readonly (UInt128 Start, UInt128 End)[] _rangeV6;

    public int ActiveRuleCount { get; }
    public bool LimitExceeded { get; }
    public IReadOnlyList<HostIpRuleDiagnostic> Diagnostics { get; }

    public bool IsEmpty => ActiveRuleCount == 0;

    public static HostIpExclusionRuleSet Empty { get; } = new(
        [], [], [], [], [], [], 0, false, []);

    private HostIpExclusionRuleSet(
        HashSet<uint> exactV4,
        HashSet<UInt128> exactV6,
        (uint Network, uint Mask)[] cidrV4,
        (UInt128 Network, UInt128 Mask)[] cidrV6,
        (uint Start, uint End)[] rangeV4,
        (UInt128 Start, UInt128 End)[] rangeV6,
        int activeRuleCount,
        bool limitExceeded,
        IReadOnlyList<HostIpRuleDiagnostic> diagnostics)
    {
        _exactV4 = exactV4;
        _exactV6 = exactV6;
        _cidrV4 = cidrV4;
        _cidrV6 = cidrV6;
        _rangeV4 = rangeV4;
        _rangeV6 = rangeV6;
        ActiveRuleCount = activeRuleCount;
        LimitExceeded = limitExceeded;
        Diagnostics = diagnostics;
    }

    public static HostIpExclusionRuleSet Compile(IReadOnlyList<string>? rawLines)
    {
        if (rawLines is null || rawLines.Count == 0)
        {
            return Empty;
        }

        var exactV4 = new HashSet<uint>();
        var exactV6 = new HashSet<UInt128>();
        var cidrV4 = new List<(uint Network, uint Mask)>();
        var cidrV6 = new List<(UInt128 Network, UInt128 Mask)>();
        var rangeV4 = new List<(uint Start, uint End)>();
        var rangeV6 = new List<(UInt128 Start, UInt128 End)>();
        var dedup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var diagnostics = new List<HostIpRuleDiagnostic>();

        int accepted = 0;
        bool limitExceeded = false;

        for (int i = 0; i < rawLines.Count; i++)
        {
            string line = StripComment(rawLines[i] ?? string.Empty).Trim();
            if (line.Length == 0)
            {
                continue;
            }

            if (line.Length > 128)
            {
                diagnostics.Add(new HostIpRuleDiagnostic(i + 1, "RULE_LINE_TOO_LONG"));
                continue;
            }

            if (line.Contains('*') || line.Contains('?'))
            {
                diagnostics.Add(new HostIpRuleDiagnostic(i + 1, "WILDCARDS_NOT_SUPPORTED"));
                continue;
            }

            if (line.Contains('%'))
            {
                diagnostics.Add(new HostIpRuleDiagnostic(i + 1, "IPV6_SCOPE_ID_NOT_SUPPORTED"));
                continue;
            }

            if (line.Contains('/'))
            {
                if (!TryParseCidr(line, out bool isV6, out uint v4Net, out uint v4Mask, out UInt128 v6Net, out UInt128 v6Mask, out string? err))
                {
                    diagnostics.Add(new HostIpRuleDiagnostic(i + 1, err ?? "INVALID_CIDR"));
                    continue;
                }

                string key = isV6 ? $"c6:{v6Net:x32}/{v6Mask:x32}" : $"c4:{v4Net:x8}/{v4Mask:x8}";
                if (!dedup.Add(key))
                {
                    continue;
                }

                if (accepted >= MaxRules)
                {
                    limitExceeded = true;
                    diagnostics.Add(new HostIpRuleDiagnostic(i + 1, "MAX_RULE_LIMIT_EXCEEDED"));
                    continue;
                }

                if (isV6) cidrV6.Add((v6Net, v6Mask));
                else cidrV4.Add((v4Net, v4Mask));
                accepted++;
                continue;
            }

            if (line.Contains('-'))
            {
                if (!TryParseRange(line, out bool isV6, out uint v4Start, out uint v4End, out UInt128 v6Start, out UInt128 v6End, out string? err))
                {
                    diagnostics.Add(new HostIpRuleDiagnostic(i + 1, err ?? "INVALID_IP_RANGE"));
                    continue;
                }

                string key = isV6 ? $"r6:{v6Start:x32}-{v6End:x32}" : $"r4:{v4Start:x8}-{v4End:x8}";
                if (!dedup.Add(key))
                {
                    continue;
                }

                if (accepted >= MaxRules)
                {
                    limitExceeded = true;
                    diagnostics.Add(new HostIpRuleDiagnostic(i + 1, "MAX_RULE_LIMIT_EXCEEDED"));
                    continue;
                }

                if (isV6) rangeV6.Add((v6Start, v6End));
                else rangeV4.Add((v4Start, v4End));
                accepted++;
                continue;
            }

            if (line.Contains(' ') || line.Contains('\t'))
            {
                diagnostics.Add(new HostIpRuleDiagnostic(i + 1, "UNEXPECTED_WHITESPACE"));
                continue;
            }

            if (CountChar(line, ':') == 1)
            {
                diagnostics.Add(new HostIpRuleDiagnostic(i + 1, "PORTS_NOT_SUPPORTED"));
                continue;
            }

            if (!TryParseSingleAddress(line, out bool singleV6, out uint singleV4Val, out UInt128 singleV6Val))
            {
                diagnostics.Add(new HostIpRuleDiagnostic(i + 1, "INVALID_IP_ADDRESS"));
                continue;
            }

            string singleKey = singleV6 ? $"s6:{singleV6Val:x32}" : $"s4:{singleV4Val:x8}";
            if (!dedup.Add(singleKey))
            {
                continue;
            }

            if (accepted >= MaxRules)
            {
                limitExceeded = true;
                diagnostics.Add(new HostIpRuleDiagnostic(i + 1, "MAX_RULE_LIMIT_EXCEEDED"));
                continue;
            }

            if (singleV6) exactV6.Add(singleV6Val);
            else exactV4.Add(singleV4Val);
            accepted++;
        }

        if (accepted == 0)
        {
            return new HostIpExclusionRuleSet([], [], [], [], [], [], 0, limitExceeded, diagnostics);
        }

        return new HostIpExclusionRuleSet(
            exactV4,
            exactV6,
            cidrV4.ToArray(),
            cidrV6.ToArray(),
            rangeV4.ToArray(),
            rangeV6.ToArray(),
            accepted,
            limitExceeded,
            diagnostics);
    }

    public bool IsMatch(ReadOnlySpan<byte> networkOrderAddress)
    {
        if (ActiveRuleCount == 0)
        {
            return false;
        }

        if (networkOrderAddress.Length == 4)
        {
            return IsMatchIpv4(BinaryPrimitives.ReadUInt32BigEndian(networkOrderAddress));
        }

        if (networkOrderAddress.Length == 16)
        {
            ulong hi = BinaryPrimitives.ReadUInt64BigEndian(networkOrderAddress);
            ulong lo = BinaryPrimitives.ReadUInt64BigEndian(networkOrderAddress[8..]);
            if (hi == 0UL && (lo >> 32) == 0x0000FFFFUL)
            {
                return IsMatchIpv4((uint)(lo & 0xFFFFFFFFUL));
            }

            return IsMatchIpv6(new UInt128(hi, lo));
        }

        return false;
    }

    public bool IsMatchIpv4(uint ipv4BigEndian)
    {
        if (_exactV4.Contains(ipv4BigEndian))
        {
            return true;
        }

        for (int i = 0; i < _cidrV4.Length; i++)
        {
            var (network, mask) = _cidrV4[i];
            if ((ipv4BigEndian & mask) == network)
            {
                return true;
            }
        }

        for (int i = 0; i < _rangeV4.Length; i++)
        {
            var (start, end) = _rangeV4[i];
            if (ipv4BigEndian >= start && ipv4BigEndian <= end)
            {
                return true;
            }
        }

        if (_exactV6.Count > 0 || _cidrV6.Length > 0 || _rangeV6.Length > 0)
        {
            return IsMatchIpv6(new UInt128(0UL, 0x0000FFFF_00000000UL | ipv4BigEndian));
        }

        return false;
    }

    public bool IsMatchIpv6(UInt128 ipv6BigEndian)
    {
        if (_exactV6.Contains(ipv6BigEndian))
        {
            return true;
        }

        for (int i = 0; i < _cidrV6.Length; i++)
        {
            var (network, mask) = _cidrV6[i];
            if ((ipv6BigEndian & mask) == network)
            {
                return true;
            }
        }

        for (int i = 0; i < _rangeV6.Length; i++)
        {
            var (start, end) = _rangeV6[i];
            if (ipv6BigEndian >= start && ipv6BigEndian <= end)
            {
                return true;
            }
        }

        return false;
    }

    private static string StripComment(string line)
    {
        int hashIdx = line.IndexOf('#');
        int slashIdx = line.IndexOf("//", StringComparison.Ordinal);
        int cut = -1;
        if (hashIdx >= 0 && slashIdx >= 0) cut = Math.Min(hashIdx, slashIdx);
        else if (hashIdx >= 0) cut = hashIdx;
        else if (slashIdx >= 0) cut = slashIdx;
        return cut >= 0 ? line[..cut] : line;
    }

    private static int CountChar(string s, char ch)
    {
        int count = 0;
        for (int i = 0; i < s.Length; i++)
        {
            if (s[i] == ch) count++;
        }
        return count;
    }

    private static bool TryParseSingleAddress(string text, out bool isV6, out uint v4, out UInt128 v6)
    {
        isV6 = false;
        v4 = 0;
        v6 = UInt128.Zero;

        if (!IPAddress.TryParse(text, out IPAddress? parsed))
        {
            return false;
        }

        if (parsed.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> buf = stackalloc byte[4];
            if (!parsed.TryWriteBytes(buf, out int written) || written != 4)
            {
                return false;
            }

            v4 = BinaryPrimitives.ReadUInt32BigEndian(buf);
            return true;
        }

        if (parsed.AddressFamily == AddressFamily.InterNetworkV6)
        {
            Span<byte> buf = stackalloc byte[16];
            if (!parsed.TryWriteBytes(buf, out int written) || written != 16)
            {
                return false;
            }

            ulong hi = BinaryPrimitives.ReadUInt64BigEndian(buf);
            ulong lo = BinaryPrimitives.ReadUInt64BigEndian(buf[8..]);
            if (hi == 0UL && (lo >> 32) == 0x0000FFFFUL)
            {
                isV6 = false;
                v4 = (uint)(lo & 0xFFFFFFFFUL);
                return true;
            }

            isV6 = true;
            v6 = new UInt128(hi, lo);
            return true;
        }

        return false;
    }

    private static bool TryParseCidr(
        string text,
        out bool isV6,
        out uint v4Network,
        out uint v4Mask,
        out UInt128 v6Network,
        out UInt128 v6Mask,
        out string? error)
    {
        isV6 = false;
        v4Network = 0;
        v4Mask = 0;
        v6Network = UInt128.Zero;
        v6Mask = UInt128.Zero;
        error = null;

        int slash = text.IndexOf('/');
        if (slash <= 0 || slash != text.LastIndexOf('/'))
        {
            error = "INVALID_CIDR_SYNTAX";
            return false;
        }

        string ipPart = text[..slash].Trim();
        string prefixPart = text[(slash + 1)..].Trim();

        if (!int.TryParse(prefixPart, NumberStyles.None, CultureInfo.InvariantCulture, out int prefix))
        {
            error = "INVALID_CIDR_PREFIX";
            return false;
        }

        if (!TryParseSingleAddress(ipPart, out bool addrV6, out uint v4Val, out UInt128 v6Val))
        {
            error = "INVALID_CIDR_ADDRESS";
            return false;
        }

        // Normalize IPv4-mapped IPv6 CIDR (::ffff:a.b.c.d/p) uniformly:
        // p >= 96 collapses to IPv4 /(p - 96); broader p < 96 stays IPv6 CIDR.
        if (ipPart.Contains(':') && !addrV6)
        {
            if (prefix is < 0 or > 128)
            {
                error = "INVALID_IPV6_PREFIX_LENGTH";
                return false;
            }

            if (prefix >= 96)
            {
                prefix -= 96;
                addrV6 = false;
            }
            else
            {
                addrV6 = true;
                v6Val = new UInt128(0UL, 0x0000FFFF_00000000UL | v4Val);
            }
        }

        if (!addrV6)
        {
            if (prefix is < 0 or > 32)
            {
                error = "INVALID_IPV4_PREFIX_LENGTH";
                return false;
            }

            uint mask = prefix == 0 ? 0u : (~0u << (32 - prefix));
            v4Mask = mask;
            v4Network = v4Val & mask;
            isV6 = false;
            return true;
        }

        if (prefix is < 0 or > 128)
        {
            error = "INVALID_IPV6_PREFIX_LENGTH";
            return false;
        }

        UInt128 mask6 = prefix == 0 ? UInt128.Zero : (UInt128.MaxValue << (128 - prefix));
        v6Mask = mask6;
        v6Network = v6Val & mask6;
        isV6 = true;
        return true;
    }

    private static bool TryParseRange(
        string text,
        out bool isV6,
        out uint v4Start,
        out uint v4End,
        out UInt128 v6Start,
        out UInt128 v6End,
        out string? error)
    {
        isV6 = false;
        v4Start = 0;
        v4End = 0;
        v6Start = UInt128.Zero;
        v6End = UInt128.Zero;
        error = null;

        int dash = text.IndexOf('-');
        if (dash <= 0 || dash != text.LastIndexOf('-'))
        {
            error = "INVALID_RANGE_SYNTAX";
            return false;
        }

        string left = text[..dash].Trim();
        string right = text[(dash + 1)..].Trim();
        if (!TryParseSingleAddress(left, out bool leftV6, out uint leftV4, out UInt128 leftV6Val) ||
            !TryParseSingleAddress(right, out bool rightV6, out uint rightV4, out UInt128 rightV6Val))
        {
            error = "INVALID_RANGE_ENDPOINT";
            return false;
        }

        if (leftV6 != rightV6)
        {
            error = "RANGE_FAMILY_MISMATCH";
            return false;
        }

        if (!leftV6)
        {
            if (leftV4 > rightV4)
            {
                error = "RANGE_START_EXCEEDS_END";
                return false;
            }

            isV6 = false;
            v4Start = leftV4;
            v4End = rightV4;
            return true;
        }

        if (leftV6Val > rightV6Val)
        {
            error = "RANGE_START_EXCEEDS_END";
            return false;
        }

        isV6 = true;
        v6Start = leftV6Val;
        v6End = rightV6Val;
        return true;
    }
}

public interface IHostLocalAddressResolver
{
    bool TryResolveInterfaceIndex(ReadOnlySpan<byte> localAddressNetworkOrder, out int ifIndex, out bool isAmbiguous);
    void Refresh();
}

internal sealed class WindowsHostLocalAddressResolver : IHostLocalAddressResolver
{
    private sealed record LocalAddressMapSnapshot(
        Dictionary<uint, int[]> V4Map,
        Dictionary<UInt128, int[]> V6Map,
        long RefreshedAtMs);

    private readonly Lock _refreshSync = new();
    private readonly Func<long> _monotonicClockMs;
    private LocalAddressMapSnapshot _snapshot = new([], [], long.MinValue);
    private const long RefreshTtlMs = 15_000;

    public WindowsHostLocalAddressResolver(Func<long>? monotonicClockMs = null)
    {
        _monotonicClockMs = monotonicClockMs ?? (() => Environment.TickCount64);
        Refresh();
    }

    public void Refresh()
    {
        using (_refreshSync.EnterScope())
        {
            RefreshCoreLocked();
        }
    }

    private LocalAddressMapSnapshot EnsureFreshSnapshot(long nowMs)
    {
        LocalAddressMapSnapshot snap = Volatile.Read(ref _snapshot);
        if (snap.RefreshedAtMs != long.MinValue && (nowMs - snap.RefreshedAtMs) < RefreshTtlMs)
        {
            return snap;
        }

        using (_refreshSync.EnterScope())
        {
            snap = Volatile.Read(ref _snapshot);
            long recheckNow = _monotonicClockMs();
            if (snap.RefreshedAtMs != long.MinValue && (recheckNow - snap.RefreshedAtMs) < RefreshTtlMs)
            {
                return snap;
            }

            RefreshCoreLocked();
            return Volatile.Read(ref _snapshot);
        }
    }

    private void RefreshCoreLocked()
    {
        var v4Builder = new Dictionary<uint, List<int>>();
        var v6Builder = new Dictionary<UInt128, List<int>>();
        Span<byte> v4Buf = stackalloc byte[4];
        Span<byte> v6Buf = stackalloc byte[16];

        try
        {
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                int ifIndex = TryGetInterfaceIndex(nic);
                if (ifIndex <= 0)
                {
                    continue;
                }

                IPInterfaceProperties props;
                try
                {
                    props = nic.GetIPProperties();
                }
                catch
                {
                    continue;
                }

                foreach (UnicastIPAddressInformation uni in props.UnicastAddresses)
                {
                    IPAddress addr = uni.Address;
                    if (addr.AddressFamily == AddressFamily.InterNetwork)
                    {
                        if (addr.TryWriteBytes(v4Buf, out int n) && n == 4)
                        {
                            uint key = BinaryPrimitives.ReadUInt32BigEndian(v4Buf);
                            AddIfIndex(v4Builder, key, ifIndex);
                        }
                    }
                    else if (addr.AddressFamily == AddressFamily.InterNetworkV6)
                    {
                        if (addr.TryWriteBytes(v6Buf, out int n) && n == 16)
                        {
                            ulong hi = BinaryPrimitives.ReadUInt64BigEndian(v6Buf);
                            ulong lo = BinaryPrimitives.ReadUInt64BigEndian(v6Buf[8..]);
                            if (hi == 0UL && (lo >> 32) == 0x0000FFFFUL)
                            {
                                AddIfIndex(v4Builder, (uint)(lo & 0xFFFFFFFFUL), ifIndex);
                            }
                            else
                            {
                                AddIfIndex(v6Builder, new UInt128(hi, lo), ifIndex);
                            }
                        }
                    }
                }
            }
        }
        catch
        {
            // Keep prior map if interface enumeration experiences a transient OS race.
            return;
        }

        var v4Final = new Dictionary<uint, int[]>(v4Builder.Count);
        foreach (var kv in v4Builder)
        {
            v4Final[kv.Key] = kv.Value.ToArray();
        }

        var v6Final = new Dictionary<UInt128, int[]>(v6Builder.Count);
        foreach (var kv in v6Builder)
        {
            v6Final[kv.Key] = kv.Value.ToArray();
        }

        Volatile.Write(ref _snapshot, new LocalAddressMapSnapshot(v4Final, v6Final, _monotonicClockMs()));
    }

    public bool TryResolveInterfaceIndex(ReadOnlySpan<byte> localAddressNetworkOrder, out int ifIndex, out bool isAmbiguous)
    {
        ifIndex = -1;
        isAmbiguous = false;

        LocalAddressMapSnapshot snap = EnsureFreshSnapshot(_monotonicClockMs());
        Dictionary<uint, int[]> v4Map = snap.V4Map;
        Dictionary<UInt128, int[]> v6Map = snap.V6Map;

        if (localAddressNetworkOrder.Length == 4)
        {
            uint key = BinaryPrimitives.ReadUInt32BigEndian(localAddressNetworkOrder);
            if (v4Map.TryGetValue(key, out int[]? indices))
            {
                if (indices.Length == 1)
                {
                    ifIndex = indices[0];
                    return true;
                }

                isAmbiguous = indices.Length > 1;
            }

            return false;
        }

        if (localAddressNetworkOrder.Length == 16)
        {
            ulong hi = BinaryPrimitives.ReadUInt64BigEndian(localAddressNetworkOrder);
            ulong lo = BinaryPrimitives.ReadUInt64BigEndian(localAddressNetworkOrder[8..]);
            if (hi == 0UL && (lo >> 32) == 0x0000FFFFUL)
            {
                uint key4 = (uint)(lo & 0xFFFFFFFFUL);
                if (v4Map.TryGetValue(key4, out int[]? indices4))
                {
                    if (indices4.Length == 1)
                    {
                        ifIndex = indices4[0];
                        return true;
                    }

                    isAmbiguous = indices4.Length > 1;
                }

                return false;
            }

            UInt128 key6 = new(hi, lo);
            if (v6Map.TryGetValue(key6, out int[]? indices6))
            {
                if (indices6.Length == 1)
                {
                    ifIndex = indices6[0];
                    return true;
                }

                isAmbiguous = indices6.Length > 1;
            }
        }

        return false;
    }

    private static int TryGetInterfaceIndex(NetworkInterface nic)
    {
        try
        {
            IPInterfaceProperties props = nic.GetIPProperties();
            try
            {
                int v4 = props.GetIPv4Properties().Index;
                if (v4 > 0) return v4;
            }
            catch
            {
            }

            try
            {
                int v6 = props.GetIPv6Properties().Index;
                if (v6 > 0) return v6;
            }
            catch
            {
            }
        }
        catch
        {
        }

        return -1;
    }

    private static void AddIfIndex<TKey>(Dictionary<TKey, List<int>> map, TKey key, int ifIndex)
        where TKey : notnull
    {
        if (!map.TryGetValue(key, out List<int>? list))
        {
            list = new List<int>(1);
            map[key] = list;
        }

        if (!list.Contains(ifIndex))
        {
            list.Add(ifIndex);
        }
    }
}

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
    ulong OpenTrace(ref NativeEtwNetworkProvider.NetEtwEventTraceLogfileW logfile, out int lastWin32Error);
    uint ProcessTrace(ulong consumerHandle);
    uint CloseTrace(ulong consumerHandle);
}

/// <summary>
/// Pure Win32 advapi32.dll real-time ETW network exclusion provider subscribing to
/// Microsoft-Windows-Kernel-Network ({7dd42a49-5329-4832-8dfd-43d979153a88}) TCP/UDP send/recv events
/// using NativeAOT-compatible [UnmanagedCallersOnly] callbacks and GCHandle user context.
///
/// Privacy &amp; Overhead Guarantees:
/// - Zero NuGet dependencies (pure advapi32.dll P/Invoke).
/// - Zero overhead when disabled or when rule list is empty (ETW session is never started).
/// - Strict privacy boundary: aggregates ONLY per-interface / total excluded Rx/Tx byte deltas and counters;
///   NEVER retains or emits raw remote IPs, ports, or process names over IPC.
/// </summary>
public sealed unsafe partial class NativeEtwNetworkProvider : IDisposable
{
    public const string SessionNamePrefix = "NeonCatNativeNet_";

    public static readonly Guid MicrosoftWindowsKernelNetworkProviderGuid =
        new("7dd42a49-5329-4832-8dfd-43d979153a88");

    /// <summary>Microsoft-Windows-Kernel-Network keyword mask: KERNEL_NETWORK_KEYWORD_IPV4 (0x10) | IPV6 (0x20).</summary>
    public const ulong KernelNetworkKeywordIpv4AndIpv6 = 0x30UL;

    // Task & Opcode constants for Microsoft-Windows-Kernel-Network manifest events.
    internal const ushort TcpTaskId = 10;
    internal const ushort UdpTaskId = 11;
    internal const byte TcpSendOpcode = 10;
    internal const byte TcpRecvOpcode = 11;
    internal const byte TcpRetransmitOpcode = 14;
    internal const byte TcpCopyOpcode = 18;
    internal const byte UdpSendOpcode = 42;
    internal const byte UdpRecvOpcode = 43;

    private const uint EventTraceRealTimeMode = 0x00000100;
    private const uint ProcessTraceModeRealTime = 0x00000100;
    private const uint ProcessTraceModeEventRecord = 0x10000000;
    private const uint EventControlCodeEnableProvider = 1;
    private const byte TraceLevelVerbose = 5;
    private const uint ErrorAlreadyExists = 183;
    private const ulong InvalidProcessTraceHandle = ulong.MaxValue;
    private const int AggregateInterfaceKey = -1;

    private readonly IEtwSessionController _etwController;
    private readonly IHostLocalAddressResolver _addressResolver;
    private readonly INativeNetEtwSessionRunner? _customRunner;
    private readonly INativeNetTraceApi _traceApi;
    private readonly Func<ulong, string, (bool Ok, uint EventsLost)>? _queryEventsLost;
    private readonly Func<ulong, string, bool>? _stopSessionByHandle;
    private readonly int _stopJoinTimeoutMs;
    private readonly object _sync = new();

    private sealed record ActiveSessionSnapshot(
        bool Enabled,
        bool CaptureActive,
        NetTraceSessionContext? Session,
        NetworkExclusionGenerationState? Generation);

    private readonly bool _authorized;
    private NetTraceSessionContext? _activeSession;
    private Thread? _drainingThread;
    private NetworkExclusionGenerationState? _activeGeneration;
    private ActiveSessionSnapshot? _activeSnapshot;
    private long _nextGenerationId;
    private bool _enabled;
    private bool _captureActive;
    private bool _idleSuspended;
    private bool _systemSuspended;
    private int _activationCount;
    private string _state = "Disabled";
    private string? _detail;
    private long _eventsProcessed;
    private long _eventsLost;
    private long _unattributedEvents;
    private long _copyOrRetransmitSkipped;
    private bool _disposed;

    public string EtwSessionName { get; }
    public bool IsAuthorized => _authorized;
    public bool IsAvailable => _authorized && !_disposed;
    public int ActivationCount => Volatile.Read(ref _activationCount);
    public long EventsProcessed => Interlocked.Read(ref _eventsProcessed);
    public long EventsLost => Interlocked.Read(ref _eventsLost);
    public long UnattributedEvents => Interlocked.Read(ref _unattributedEvents);
    public long CopyOrRetransmitSkipped => Interlocked.Read(ref _copyOrRetransmitSkipped);

    private void PublishActiveSnapshotLocked() =>
        Volatile.Write(
            ref _activeSnapshot,
            (_enabled && _captureActive && _activeGeneration is not null)
                ? new ActiveSessionSnapshot(_enabled, _captureActive, _activeSession, _activeGeneration)
                : null);

    public bool IsCaptureActive
    {
        get
        {
            lock (_sync)
            {
                return _captureActive;
            }
        }
    }

    public string StatusCode
    {
        get
        {
            lock (_sync)
            {
                if (!_authorized)
                {
                    return "CAPABILITY_NOT_AUTHORIZED";
                }

                return _state switch
                {
                    "Running" => "OK_NATIVE_NETWORK_ETW",
                    "PermissionRequired" => "NATIVE_NET_ETW_PRIVILEGE_REQUIRED",
                    "Faulted" => _detail ?? "NATIVE_NET_ETW_FAULTED",
                    _ => "STANDBY_NATIVE_NETWORK_ETW"
                };
            }
        }
    }

    public NativeEtwNetworkProvider(
        bool authorized,
        IEtwSessionController? etwController = null,
        IHostLocalAddressResolver? addressResolver = null,
        INativeNetEtwSessionRunner? customRunner = null,
        Func<long>? monotonicClockMs = null,
        int? hostProcessId = null)
        : this(
            authorized,
            etwController,
            addressResolver,
            customRunner,
            monotonicClockMs,
            hostProcessId,
            traceApi: null,
            stopJoinTimeoutMs: 2000)
    {
    }

    internal NativeEtwNetworkProvider(
        bool authorized,
        IEtwSessionController? etwController,
        IHostLocalAddressResolver? addressResolver,
        INativeNetEtwSessionRunner? customRunner,
        Func<long>? monotonicClockMs,
        int? hostProcessId,
        INativeNetTraceApi? traceApi,
        int stopJoinTimeoutMs = 2000,
        Func<ulong, string, (bool Ok, uint EventsLost)>? queryEventsLost = null,
        Func<ulong, string, bool>? stopSessionByHandle = null)
    {
        _authorized = authorized;
        int pid = hostProcessId ?? Environment.ProcessId;
        EtwSessionName = $"{SessionNamePrefix}{pid}";
        _etwController = etwController ?? new WindowsEtwSessionController();
        Func<long> clock = monotonicClockMs ?? (() => Environment.TickCount64);
        _addressResolver = addressResolver ?? new WindowsHostLocalAddressResolver(clock);
        _customRunner = customRunner;
        _traceApi = traceApi ?? Win32NativeNetTraceApi.Instance;
        _queryEventsLost = queryEventsLost;
        _stopSessionByHandle = stopSessionByHandle;
        _stopJoinTimeoutMs = Math.Clamp(stopJoinTimeoutMs, 10, 10_000);
    }

    /// <summary>
    /// Applies network exclusion configuration for session 0 (single-caller direct API).
    /// </summary>
    public NetworkExclusionStatusDto Configure(NetworkExclusionConfigDto config) =>
        ConfigureForSession(sessionId: 0, config).Status;

    /// <summary>
    /// Applies network exclusion configuration with strict per-session ownership and per-generation counter isolation.
    /// Zero overhead when disabled or rule list is empty: never starts ETW.
    /// </summary>
    public (NetworkExclusionStatusDto Status, string? ErrorCode) ConfigureForSession(
        long sessionId,
        NetworkExclusionConfigDto config)
    {
        ArgumentNullException.ThrowIfNull(config);
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (config.TargetInterfaceIndex is < 0)
        {
            lock (_sync)
            {
                return (BuildStatusSnapshotLocked(generation: null, drainDeltas: false), "INVALID_TARGET_INTERFACE_INDEX");
            }
        }

        Thread? threadToJoin = null;
        bool needStartCapture = false;
        bool shouldRefreshResolver = false;
        NetworkExclusionStatusDto? earlyResult = null;
        string? earlyError = null;
        NetworkExclusionGenerationState? targetGen = null;

        lock (_sync)
        {
            if (!_authorized)
            {
                threadToJoin = DetachCaptureLocked();
                _activeGeneration = null;
                _enabled = false;
                PublishActiveSnapshotLocked();
                _state = "PermissionRequired";
                _detail = "CAPABILITY_NOT_AUTHORIZED";
                earlyResult = BuildStatusSnapshotLocked(generation: null, drainDeltas: false);
            }
            else if (!config.Enabled)
            {
                if (_activeGeneration is not null && _activeGeneration.OwnerSessionId != sessionId)
                {
                    earlyError = "RULES_NOT_ACTIVE";
                    earlyResult = BuildRejectedStatusLocked();
                }
                else
                {
                    AccumulateNativeEventsLostLocked(_activeSession, _activeGeneration);
                    _enabled = false;
                    _activeGeneration = null;
                    _idleSuspended = false;
                    threadToJoin = DetachCaptureLocked();
                    ResetAllCountersLocked();
                    _state = _systemSuspended ? "Suspended" : "Disabled";
                    _detail = _systemSuspended ? "SYSTEM_POWER_SUSPENDED" : null;
                    earlyResult = BuildStatusSnapshotLocked(generation: null, drainDeltas: false);
                }
            }
            else if (!string.IsNullOrWhiteSpace(config.ReuseRuleToken))
            {
                string requestedToken = config.ReuseRuleToken.Trim();
                int? requestedIfIndex = config.TargetInterfaceIndex;
                NetworkExclusionGenerationState? active = _activeGeneration;
                bool sessionHealthy = _captureActive &&
                    (_customRunner is not null
                        ? _customRunner.IsRunning
                        : _activeSession?.ProcessingThread is { IsAlive: true });

                if (active is null ||
                    !_enabled ||
                    !sessionHealthy ||
                    active.OwnerSessionId != sessionId ||
                    active.TargetInterfaceIndex != requestedIfIndex ||
                    !string.Equals(active.RuleToken, requestedToken, StringComparison.Ordinal))
                {
                    // Reject token mismatch/non-owner without stopping or disturbing active ETW capture.
                    earlyError = "RULES_NOT_ACTIVE";
                    earlyResult = BuildRejectedStatusLocked();
                }
                else
                {
                    earlyResult = BuildStatusSnapshotLocked(active, drainDeltas: true);
                }
            }
            else if (config.Rules is null || config.Rules.Count == 0)
            {
                if (_activeGeneration is not null && _activeGeneration.OwnerSessionId != sessionId)
                {
                    earlyError = "RULES_NOT_ACTIVE";
                    earlyResult = BuildRejectedStatusLocked();
                }
                else
                {
                    AccumulateNativeEventsLostLocked(_activeSession, _activeGeneration);
                    _enabled = false;
                    _activeGeneration = null;
                    PublishActiveSnapshotLocked();
                    _idleSuspended = false;
                    threadToJoin = DetachCaptureLocked();
                    ResetAllCountersLocked();
                    _state = _systemSuspended ? "Suspended" : "Disabled";
                    _detail = _systemSuspended ? "SYSTEM_POWER_SUSPENDED" : null;
                    earlyResult = BuildStatusSnapshotLocked(generation: null, drainDeltas: false);
                }
            }
            else
            {
                string newSignature = BuildConfigSignature(config);
                NetworkExclusionGenerationState? current = _activeGeneration;
                bool canReuseGeneration = current is not null &&
                    current.OwnerSessionId == sessionId &&
                    string.Equals(current.ConfigSignature, newSignature, StringComparison.Ordinal);

                if (!canReuseGeneration)
                {
                    if (_activeGeneration is not null && _activeGeneration.OwnerSessionId != sessionId)
                    {
                        earlyError = "RULES_NOT_ACTIVE";
                        earlyResult = BuildRejectedStatusLocked();
                    }
                    else
                    {
                        HostIpExclusionRuleSet compiled = HostIpExclusionRuleSet.Compile(config.Rules);
                        if (compiled.IsEmpty)
                        {
                            AccumulateNativeEventsLostLocked(_activeSession, _activeGeneration);
                            _enabled = false;
                            _activeGeneration = null;
                            PublishActiveSnapshotLocked();
                            _idleSuspended = false;
                            threadToJoin = DetachCaptureLocked();
                            _state = _systemSuspended ? "Suspended" : "Disabled";
                            _detail = compiled.Diagnostics.Count > 0 ? "NO_VALID_RULES" : null;
                            earlyResult = BuildStatusSnapshotLocked(generation: null, drainDeltas: false);
                        }
                        else
                        {
                            AccumulateNativeEventsLostLocked(_activeSession, _activeGeneration);
                            long genId = Interlocked.Increment(ref _nextGenerationId);
                            string token = $"netexcl-{genId}-{Guid.NewGuid():N}";
                            _activeGeneration = new NetworkExclusionGenerationState(
                                generationId: genId,
                                ownerSessionId: sessionId,
                                ruleToken: token,
                                configSignature: newSignature,
                                compiledRules: compiled,
                                targetInterfaceIndex: config.TargetInterfaceIndex);
                            if (_activeSession is not null)
                            {
                                EstablishEventsLostBaselineLocked(_activeSession, _activeGeneration);
                            }
                            _enabled = true;
                            PublishActiveSnapshotLocked();
                            shouldRefreshResolver = true;
                        }
                    }
                }

                if (earlyResult is null)
                {
                    targetGen = _activeGeneration;
                    _idleSuspended = false;
                    if (_systemSuspended)
                    {
                        _state = "Suspended";
                        _detail = "SYSTEM_POWER_SUSPENDED";
                        earlyResult = BuildStatusSnapshotLocked(targetGen, drainDeltas: false);
                    }
                    else
                    {
                        bool sessionHealthy = _captureActive &&
                            (_customRunner is not null
                                ? _customRunner.IsRunning
                                : _activeSession?.ProcessingThread is { IsAlive: true });

                        if (!sessionHealthy)
                        {
                            threadToJoin = DetachCaptureLocked() ?? _drainingThread;
                            needStartCapture = true;
                        }
                        else
                        {
                            earlyResult = BuildStatusSnapshotLocked(targetGen, drainDeltas: true);
                        }
                    }
                }
            }
        }

        if (shouldRefreshResolver)
        {
            _addressResolver.Refresh();
        }

        JoinThreadOutsideLock(threadToJoin);

        if (earlyResult is not null)
        {
            return (earlyResult, earlyError);
        }

        lock (_sync)
        {
            // Re-verify generation identity and owner after cross-lock thread join to prevent cross-session preemption races.
            if (!ReferenceEquals(_activeGeneration, targetGen) ||
                _activeGeneration is null ||
                _activeGeneration.OwnerSessionId != sessionId)
            {
                return (BuildRejectedStatusLocked(), "RULES_NOT_ACTIVE");
            }

            if (needStartCapture && !_disposed && _authorized && _enabled && !_activeGeneration.CompiledRules.IsEmpty && !_idleSuspended && !_systemSuspended && !_captureActive)
            {
                TryStartCaptureLocked();
            }

            return (BuildStatusSnapshotLocked(_activeGeneration, drainDeltas: true), null);
        }
    }

    public void OnSessionDisconnected(long sessionId)
    {
        Thread? threadToJoin = null;
        lock (_sync)
        {
            if (_activeGeneration is not null && _activeGeneration.OwnerSessionId == sessionId)
            {
                AccumulateNativeEventsLostLocked(_activeSession, _activeGeneration);
                _enabled = false;
                _activeGeneration = null;
                PublishActiveSnapshotLocked();
                _idleSuspended = false;
                threadToJoin = DetachCaptureLocked();
                _state = _systemSuspended ? "Suspended" : "Disabled";
                _detail = _systemSuspended ? "SYSTEM_POWER_SUSPENDED" : null;
            }
        }

        JoinThreadOutsideLock(threadToJoin);
    }

    public NetworkExclusionStatusDto DrainStatusSnapshot(long sessionId = 0)
    {
        lock (_sync)
        {
            NetworkExclusionGenerationState? active = _activeGeneration;
            if (active is not null && sessionId != 0 && active.OwnerSessionId != sessionId)
            {
                return BuildRejectedStatusLocked();
            }

            return BuildStatusSnapshotLocked(active, drainDeltas: true);
        }
    }

    public void SetSystemSuspended(bool suspended)
    {
        Thread? threadToJoin = null;
        bool shouldStart = false;
        lock (_sync)
        {
            if (suspended)
            {
                _systemSuspended = true;
                if (_captureActive)
                {
                    AccumulateNativeEventsLostLocked(_activeSession, _activeGeneration);
                    threadToJoin = DetachCaptureLocked();
                }
                _state = "Suspended";
                _detail = "SYSTEM_POWER_SUSPENDED";
            }
            else
            {
                _systemSuspended = false;
                if (_authorized && _enabled && _activeGeneration is { CompiledRules.IsEmpty: false } && !_idleSuspended && !_disposed && !_captureActive)
                {
                    threadToJoin = DetachCaptureLocked() ?? _drainingThread;
                    shouldStart = true;
                }
                else if (!_captureActive && _state == "Suspended")
                {
                    _state = "Disabled";
                    _detail = null;
                }
            }
        }

        JoinThreadOutsideLock(threadToJoin);

        if (shouldStart)
        {
            lock (_sync)
            {
                if (!_systemSuspended && !_idleSuspended && _authorized && _enabled && _activeGeneration is { CompiledRules.IsEmpty: false } && !_disposed && !_captureActive)
                {
                    TryStartCaptureLocked();
                }
            }
        }
    }

    public void EnterIdleSleep()
    {
        Thread? threadToJoin = null;
        lock (_sync)
        {
            if (_captureActive)
            {
                AccumulateNativeEventsLostLocked(_activeSession, _activeGeneration);
                _idleSuspended = true;
                threadToJoin = DetachCaptureLocked();
                _state = _systemSuspended ? "Suspended" : "Disabled";
                _detail = _systemSuspended ? "SYSTEM_POWER_SUSPENDED" : "IDLE_SLEEP_PAUSED";
            }
        }

        JoinThreadOutsideLock(threadToJoin);
    }

    public void WakeFromIdle()
    {
        Thread? threadToJoin = null;
        bool shouldStart = false;
        lock (_sync)
        {
            if (_idleSuspended && !_systemSuspended && _authorized && _enabled && _activeGeneration is { CompiledRules.IsEmpty: false } && !_disposed)
            {
                _idleSuspended = false;
                if (!_captureActive)
                {
                    threadToJoin = DetachCaptureLocked() ?? _drainingThread;
                    shouldStart = true;
                }
            }
        }

        JoinThreadOutsideLock(threadToJoin);

        if (shouldStart)
        {
            lock (_sync)
            {
                if (!_idleSuspended && !_systemSuspended && _authorized && _enabled && _activeGeneration is { CompiledRules.IsEmpty: false } && !_disposed && !_captureActive)
                {
                    TryStartCaptureLocked();
                }
            }
        }
    }

    public void StopCapture()
    {
        Thread? threadToJoin;
        lock (_sync)
        {
            threadToJoin = DetachCaptureLocked();
            if (_state == "Running")
            {
                _state = "Disabled";
            }
        }

        JoinThreadOutsideLock(threadToJoin);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        Thread? threadToJoin;
        lock (_sync)
        {
            threadToJoin = DetachCaptureLocked();
            _customRunner?.Dispose();
        }

        JoinThreadOutsideLock(threadToJoin);
    }

    /// <summary>
    /// Classifies a Microsoft-Windows-Kernel-Network event descriptor into direction and data kind.
    /// Rejects control events and flags TCP Copy / Retransmit so they are never double-counted.
    /// </summary>
    internal static bool TryClassifyNetworkEvent(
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

        if (providerId != MicrosoftWindowsKernelNetworkProviderGuid)
        {
            return false;
        }

        if (task == TcpTaskId)
        {
            switch (opcode)
            {
                case TcpSendOpcode:
                    isSend = true;
                    isCountableData = true;
                    return true;
                case TcpRecvOpcode:
                    isSend = false;
                    isCountableData = true;
                    return true;
                case TcpRetransmitOpcode:
                case TcpCopyOpcode:
                    isSend = opcode == TcpRetransmitOpcode;
                    isCopyOrRetransmit = true;
                    return true;
                default:
                    return false;
            }
        }

        if (task == UdpTaskId)
        {
            switch (opcode)
            {
                case UdpSendOpcode:
                    isSend = true;
                    isCountableData = true;
                    return true;
                case UdpRecvOpcode:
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
    internal static bool TryDecodePayloadSpan(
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

    internal void ProcessDecodedEventRecord(in NetEtwEventRecord record) =>
        ProcessDecodedEventRecord(sessionContext: null, in record);

    private void ProcessDecodedEventRecord(NetTraceSessionContext? sessionContext, in NetEtwEventRecord record)
    {
        if (sessionContext is not null && Volatile.Read(ref sessionContext.StopRequested) != 0)
        {
            return;
        }

        if (!TryClassifyNetworkEvent(
                in record.EventHeader.ProviderId,
                record.EventHeader.EventDescriptor.Id,
                record.EventHeader.EventDescriptor.Task,
                record.EventHeader.EventDescriptor.Opcode,
                out bool isSend,
                out bool isCountableData,
                out bool isCopyOrRetransmit))
        {
            return;
        }

        if (isCopyOrRetransmit)
        {
            Interlocked.Increment(ref _copyOrRetransmitSkipped);
            return;
        }

        if (!isCountableData || record.UserData == nint.Zero || record.UserDataLength < 28)
        {
            return;
        }

        ReadOnlySpan<byte> payload = new((void*)record.UserData, record.UserDataLength);
        if (!TryDecodePayloadSpan(payload, isSend, out uint sizeBytes, out ReadOnlySpan<byte> remoteAddr, out ReadOnlySpan<byte> localAddr))
        {
            return;
        }

        ProcessDecodedTraffic(isSend, sizeBytes, remoteAddr, localAddr, sessionContext);
    }

    internal void ProcessDecodedTraffic(
        bool isSend,
        uint sizeBytes,
        ReadOnlySpan<byte> remoteAddressNetworkOrder,
        ReadOnlySpan<byte> localAddressNetworkOrder) =>
        ProcessDecodedTraffic(isSend, sizeBytes, remoteAddressNetworkOrder, localAddressNetworkOrder, sessionContext: null);

    private void ProcessDecodedTraffic(
        bool isSend,
        uint sizeBytes,
        ReadOnlySpan<byte> remoteAddressNetworkOrder,
        ReadOnlySpan<byte> localAddressNetworkOrder,
        NetTraceSessionContext? sessionContext)
    {
        Interlocked.Increment(ref _eventsProcessed);

        if (sizeBytes == 0)
        {
            return;
        }

        ActiveSessionSnapshot? snap = Volatile.Read(ref _activeSnapshot);
        if (snap is null || !snap.Enabled || !snap.CaptureActive)
        {
            return;
        }

        if (sessionContext is not null && !ReferenceEquals(snap.Session, sessionContext))
        {
            return;
        }

        NetworkExclusionGenerationState? generation = snap.Generation;

        if (generation is null)
        {
            return;
        }

        Interlocked.Increment(ref generation.EventsProcessed);

        if (generation.CompiledRules.IsEmpty || !generation.CompiledRules.IsMatch(remoteAddressNetworkOrder))
        {
            return;
        }

        int bucketKey;
        if (generation.TargetInterfaceIndex.HasValue)
        {
            if (!_addressResolver.TryResolveInterfaceIndex(localAddressNetworkOrder, out int resolvedIf, out _))
            {
                Interlocked.Increment(ref _unattributedEvents);
                return;
            }

            if (resolvedIf != generation.TargetInterfaceIndex.Value)
            {
                return;
            }

            bucketKey = resolvedIf;
        }
        else
        {
            bucketKey = _addressResolver.TryResolveInterfaceIndex(localAddressNetworkOrder, out int resolvedIf, out _)
                ? resolvedIf
                : AggregateInterfaceKey;
        }

        // Write strictly into the captured generation's own buckets so late ETW events never pollute a newer generation.
        InterfaceDeltaBucket bucket = generation.Buckets.GetOrAdd(bucketKey, static _ => new InterfaceDeltaBucket());
        if (isSend)
        {
            Interlocked.Add(ref bucket.ExcludedTxBytes, sizeBytes);
        }
        else
        {
            Interlocked.Add(ref bucket.ExcludedRxBytes, sizeBytes);
        }
    }

    private void OnCustomRunnerEvent(DecodedNetTrafficEvent ev)
    {
        if (ev.IsCopyOrRetransmit)
        {
            Interlocked.Increment(ref _copyOrRetransmitSkipped);
            return;
        }

        ProcessDecodedTraffic(ev.IsSend, ev.SizeBytes, ev.RemoteAddressBytes, ev.LocalAddressBytes);
    }

    private void OnCustomRunnerEventsLost(long lostCount)
    {
        if (lostCount > 0)
        {
            Interlocked.Add(ref _eventsLost, lostCount);
            NetworkExclusionGenerationState? active;
            lock (_sync)
            {
                active = _activeGeneration;
            }

            if (active is not null)
            {
                Interlocked.Add(ref active.EventsLost, lostCount);
            }
        }
    }

    private bool TryStartCaptureLocked()
    {
        if (_customRunner is not null)
        {
            if (_customRunner.TryStart(EtwSessionName, OnCustomRunnerEvent, OnCustomRunnerEventsLost, out string stateCode, out string? errorDetail))
            {
                _captureActive = true;
                PublishActiveSnapshotLocked();
                _state = string.IsNullOrWhiteSpace(stateCode) ? "Running" : stateCode;
                _detail = errorDetail;
                Interlocked.Increment(ref _activationCount);
                return true;
            }

            _captureActive = false;
            PublishActiveSnapshotLocked();
            _state = string.IsNullOrWhiteSpace(stateCode) ? "Faulted" : stateCode;
            _detail = errorDetail;
            return false;
        }

        if (_drainingThread is not null)
        {
            if (_drainingThread.IsAlive)
            {
                _captureActive = false;
                PublishActiveSnapshotLocked();
                _state = "Faulted";
                _detail = "NATIVE_NET_ETW_SESSION_DRAINING";
                return false;
            }

            _drainingThread = null;
        }

        _etwController.CleanupOrphanSessions(SessionNamePrefix, ExtractPidFromSessionName());

        int propsSize = sizeof(Win32PipeInterop.EventTraceProperties);
        int nameBytes = (EtwSessionName.Length + 2) * 2;
        int totalSize = propsSize + nameBytes;
        nint propsBuf = Marshal.AllocHGlobal(totalSize);

        try
        {
            new Span<byte>((void*)propsBuf, totalSize).Clear();
            Win32PipeInterop.EventTraceProperties props = new()
            {
                Wnode = new Win32PipeInterop.WnodeHeader
                {
                    BufferSize = (uint)totalSize,
                    ClientContext = 1,
                    Flags = Win32PipeInterop.WnodeFlagTracedGuid
                },
                BufferSize = 64,
                MinimumBuffers = 8,
                MaximumBuffers = 32,
                LogFileMode = EventTraceRealTimeMode,
                FlushTimer = 1,
                LoggerNameOffset = (uint)propsSize
            };
            Marshal.StructureToPtr(props, propsBuf, fDeleteOld: false);

            uint startStatus = _traceApi.StartTrace(out ulong sessionHandle, EtwSessionName, propsBuf);
            if (startStatus == ErrorAlreadyExists)
            {
                _etwController.TryStopSession(EtwSessionName);
                new Span<byte>((void*)propsBuf, totalSize).Clear();
                Marshal.StructureToPtr(props, propsBuf, fDeleteOld: false);
                startStatus = _traceApi.StartTrace(out sessionHandle, EtwSessionName, propsBuf);
            }

            if (startStatus != Win32PipeInterop.ErrorSuccess)
            {
                _state = startStatus == Win32PipeInterop.ErrorAccessDenied ? "PermissionRequired" : "Faulted";
                _detail = startStatus == Win32PipeInterop.ErrorAccessDenied
                    ? "NATIVE_NET_ETW_PRIVILEGE_REQUIRED"
                    : $"NATIVE_NET_ETW_START_FAILED_{startStatus}";
                return false;
            }

            uint enableStatus = _traceApi.EnableProvider(
                sessionHandle,
                in MicrosoftWindowsKernelNetworkProviderGuid,
                EventControlCodeEnableProvider,
                TraceLevelVerbose,
                KernelNetworkKeywordIpv4AndIpv6);

            if (enableStatus != Win32PipeInterop.ErrorSuccess)
            {
                // Release the created ETW session immediately to prevent orphan sessions.
                _etwController.TryStopSession(EtwSessionName);
                _state = enableStatus == Win32PipeInterop.ErrorAccessDenied ? "PermissionRequired" : "Faulted";
                _detail = $"NATIVE_NET_ETW_ENABLE_FAILED_{enableStatus}";
                return false;
            }

            NetTraceSessionContext sessionCtx = new(this, EtwSessionName)
            {
                SessionHandle = sessionHandle
            };
            nint loggerNamePtr = Marshal.StringToHGlobalUni(EtwSessionName);
            GCHandle ctxHandle = GCHandle.Alloc(sessionCtx, GCHandleType.Normal);
            bool handedToThread = false;

            try
            {
                NetEtwEventTraceLogfileW logfile = default;
                logfile.LoggerName = loggerNamePtr;
                logfile.ProcessTraceMode = ProcessTraceModeRealTime | ProcessTraceModeEventRecord;
                logfile.BufferCallback = (nint)(delegate* unmanaged[Stdcall]<NetEtwEventTraceLogfileW*, uint>)&OnNativeBufferCallback;
                logfile.EventRecordCallback = (nint)(delegate* unmanaged[Stdcall]<NetEtwEventRecord*, void>)&OnNativeEventRecord;
                logfile.Context = GCHandle.ToIntPtr(ctxHandle);

                ulong consumerHandle = _traceApi.OpenTrace(ref logfile, out int openErr);
                if (consumerHandle == InvalidProcessTraceHandle)
                {
                    _etwController.TryStopSession(EtwSessionName);
                    _state = openErr == Win32PipeInterop.ErrorAccessDenied ? "PermissionRequired" : "Faulted";
                    _detail = $"NATIVE_NET_ETW_OPEN_FAILED_{openErr}";
                    return false;
                }

                sessionCtx.ConsumerHandle = consumerHandle;
                _activeSession = sessionCtx;
                EstablishEventsLostBaselineLocked(sessionCtx, _activeGeneration);
                _captureActive = true;
                PublishActiveSnapshotLocked();
                _state = "Running";
                _detail = null;

                ulong localConsumer = consumerHandle;
                nint localLoggerPtr = loggerNamePtr;
                Thread thread = new(() => RunProcessTraceLoop(sessionCtx, localConsumer, ctxHandle, localLoggerPtr))
                {
                    IsBackground = true,
                    Name = "NeonCat.NativeEtwNetwork"
                };
                sessionCtx.ProcessingThread = thread;
                thread.Start();
                handedToThread = true;
                Interlocked.Increment(ref _activationCount);
                return true;
            }
            finally
            {
                if (!handedToThread)
                {
                    if (ReferenceEquals(_activeSession, sessionCtx))
                    {
                        _activeSession = null;
                        _captureActive = false;
                        PublishActiveSnapshotLocked();
                    }
                    sessionCtx.ProcessingThread = null;
                    Volatile.Write(ref sessionCtx.StopRequested, 1);
                    CloseConsumerOnce(sessionCtx);
                    StopControllerSessionOnce(sessionCtx, isCurrentSession: true);
                    if (ctxHandle.IsAllocated)
                    {
                        ctxHandle.Free();
                    }
                    if (loggerNamePtr != nint.Zero)
                    {
                        Marshal.FreeHGlobal(loggerNamePtr);
                    }
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(propsBuf);
        }
    }

    private Thread? DetachCaptureLocked()
    {
        if (_customRunner is not null)
        {
            if (_captureActive || _customRunner.IsRunning)
            {
                _customRunner.Stop();
            }

            _captureActive = false;
            PublishActiveSnapshotLocked();
            return null;
        }

        NetTraceSessionContext? session = _activeSession;
        _activeSession = null;
        _captureActive = false;
        PublishActiveSnapshotLocked();

        if (session is null)
        {
            if (_drainingThread is { IsAlive: false })
            {
                _drainingThread = null;
            }

            return null;
        }

        Volatile.Write(ref session.StopRequested, 1);
        StopControllerSessionOnce(session, isCurrentSession: true);
        CloseConsumerOnce(session);

        Thread? thread = session.ProcessingThread;
        session.ProcessingThread = null;
        if (thread is not null && thread != Thread.CurrentThread && thread.IsAlive)
        {
            _drainingThread = thread;
            return thread;
        }

        if (_drainingThread is { IsAlive: false })
        {
            _drainingThread = null;
        }

        return null;
    }

    private void JoinThreadOutsideLock(Thread? thread) =>
        EtwSessionHelpers.JoinThreadOutsideLock(
            thread,
            _stopJoinTimeoutMs,
            _sync,
            t =>
            {
                if (ReferenceEquals(_drainingThread, t))
                {
                    _drainingThread = null;
                }
            });

    private void RunProcessTraceLoop(
        NetTraceSessionContext sessionCtx,
        ulong consumerHandle,
        GCHandle ctxHandle,
        nint loggerNamePtr)
    {
        try
        {
            _ = _traceApi.ProcessTrace(consumerHandle);
        }
        catch
        {
        }
        finally
        {
            bool wasCurrent;
            lock (_sync)
            {
                wasCurrent = ReferenceEquals(_activeSession, sessionCtx);
                if (wasCurrent)
                {
                    AccumulateNativeEventsLostLocked(sessionCtx, _activeGeneration);
                    _activeSession = null;
                    _captureActive = false;
                    PublishActiveSnapshotLocked();
                }

                if (ReferenceEquals(_drainingThread, Thread.CurrentThread))
                {
                    _drainingThread = null;
                }
            }

            StopControllerSessionOnce(sessionCtx, isCurrentSession: wasCurrent);
            CloseConsumerOnce(sessionCtx);

            if (ctxHandle.IsAllocated)
            {
                ctxHandle.Free();
            }

            if (loggerNamePtr != nint.Zero)
            {
                Marshal.FreeHGlobal(loggerNamePtr);
            }
        }
    }

    private void CloseConsumerOnce(NetTraceSessionContext session)
    {
        ulong consumer = Interlocked.Exchange(ref session.ConsumerHandle, InvalidProcessTraceHandle);
        if (consumer != InvalidProcessTraceHandle)
        {
            _ = _traceApi.CloseTrace(consumer);
        }
    }

    private void StopControllerSessionOnce(NetTraceSessionContext session, bool isCurrentSession)
    {
        if (Interlocked.Exchange(ref session.ControllerStopped, 1) != 0)
        {
            return;
        }

        if (_stopSessionByHandle is not null)
        {
            _ = _stopSessionByHandle(session.SessionHandle, session.SessionName);
        }
        else if (ReferenceEquals(_traceApi, Win32NativeNetTraceApi.Instance) && session.SessionHandle != 0)
        {
            _ = EtwSessionHelpers.StopNativeSessionByHandle(session.SessionHandle);
        }
        else if (isCurrentSession)
        {
            _ = _etwController.TryStopSession(session.SessionName);
        }
    }

    private (bool Ok, uint EventsLost) QuerySessionEventsLost(NetTraceSessionContext session)
    {
        if (Volatile.Read(ref session.StopRequested) != 0 ||
            Volatile.Read(ref session.ControllerStopped) != 0 ||
            !ReferenceEquals(_activeSession, session))
        {
            return (false, 0u);
        }

        if (_queryEventsLost is not null)
        {
            return _queryEventsLost(session.SessionHandle, session.SessionName);
        }

        if (!ReferenceEquals(_traceApi, Win32NativeNetTraceApi.Instance) || session.SessionHandle == 0)
        {
            return (false, 0u);
        }

        int propsSize = sizeof(Win32PipeInterop.EventTraceProperties);
        int nameBytes = (session.SessionName.Length + 2) * 2;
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
            uint err = Win32PipeInterop.ControlTrace(session.SessionHandle, null, buf, Win32PipeInterop.EventTraceControlQuery);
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

    private void EstablishEventsLostBaselineLocked(NetTraceSessionContext session, NetworkExclusionGenerationState? generation)
    {
        if (generation is null || !ReferenceEquals(_activeSession, session) || !ReferenceEquals(_activeGeneration, generation))
        {
            return;
        }

        (bool ok, uint currentLost) = QuerySessionEventsLost(session);
        session.HasQueriedEventsLostBaseline = ok;
        session.LastQueriedEventsLost = ok ? currentLost : 0u;
    }

    private void AccumulateNativeEventsLostLocked(NetTraceSessionContext? session, NetworkExclusionGenerationState? generation)
    {
        if (session is null || !ReferenceEquals(_activeSession, session))
        {
            return;
        }

        if (generation is not null && !ReferenceEquals(_activeGeneration, generation))
        {
            return;
        }

        (bool ok, uint currentLost) = QuerySessionEventsLost(session);
        if (!ok || !ReferenceEquals(_activeSession, session) || (generation is not null && !ReferenceEquals(_activeGeneration, generation)))
        {
            return;
        }

        if (!session.HasQueriedEventsLostBaseline)
        {
            session.HasQueriedEventsLostBaseline = true;
            session.LastQueriedEventsLost = currentLost;
            if (currentLost > 0)
            {
                Interlocked.Add(ref _eventsLost, currentLost);
                if (generation is not null)
                {
                    Interlocked.Add(ref generation.EventsLost, currentLost);
                }
            }
            return;
        }

        long delta = currentLost >= session.LastQueriedEventsLost
            ? currentLost - session.LastQueriedEventsLost
            : 0L;
        session.LastQueriedEventsLost = currentLost;

        if (delta > 0)
        {
            Interlocked.Add(ref _eventsLost, delta);
            if (generation is not null)
            {
                Interlocked.Add(ref generation.EventsLost, delta);
            }
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static void OnNativeEventRecord(NetEtwEventRecord* eventRecord)
    {
        if (eventRecord is null || eventRecord->UserContext == nint.Zero)
        {
            return;
        }

        try
        {
            GCHandle handle = GCHandle.FromIntPtr(eventRecord->UserContext);
            if (handle.IsAllocated && handle.Target is NetTraceSessionContext ctx &&
                Volatile.Read(ref ctx.StopRequested) == 0)
            {
                ctx.Owner.ProcessDecodedEventRecord(ctx, in *eventRecord);
            }
        }
        catch
        {
            // Never allow managed exceptions to cross native ETW callback boundaries.
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static uint OnNativeBufferCallback(NetEtwEventTraceLogfileW* logfile)
    {
        if (logfile is null || logfile->Context == nint.Zero)
        {
            return 0u;
        }

        try
        {
            GCHandle handle = GCHandle.FromIntPtr(logfile->Context);
            if (handle.IsAllocated && handle.Target is NetTraceSessionContext ctx)
            {
                return Volatile.Read(ref ctx.StopRequested) != 0 ? 0u : 1u;
            }
        }
        catch
        {
        }

        return 0u;
    }

    private static (long RxDelta, long TxDelta) DrainBuckets(NetworkExclusionGenerationState? generation)
    {
        if (generation is null)
        {
            return (0L, 0L);
        }

        long totalRx = 0;
        long totalTx = 0;

        foreach (KeyValuePair<int, InterfaceDeltaBucket> kv in generation.Buckets)
        {
            long rx = Interlocked.Exchange(ref kv.Value.ExcludedRxBytes, 0);
            long tx = Interlocked.Exchange(ref kv.Value.ExcludedTxBytes, 0);

            if (!generation.TargetInterfaceIndex.HasValue || kv.Key == generation.TargetInterfaceIndex.Value)
            {
                if (rx > 0) totalRx += rx;
                if (tx > 0) totalTx += tx;
            }
        }

        return (totalRx, totalTx);
    }

    private void ResetAllCountersLocked()
    {
        Interlocked.Exchange(ref _eventsProcessed, 0);
        Interlocked.Exchange(ref _eventsLost, 0);
        Interlocked.Exchange(ref _unattributedEvents, 0);
        Interlocked.Exchange(ref _copyOrRetransmitSkipped, 0);
    }

    private NetworkExclusionStatusDto BuildStatusSnapshotLocked(NetworkExclusionGenerationState? generation, bool drainDeltas)
    {
        if (generation is not null)
        {
            AccumulateNativeEventsLostLocked(_activeSession, generation);
        }

        (long rxDelta, long txDelta) = drainDeltas ? DrainBuckets(generation) : (0L, 0L);
        return new NetworkExclusionStatusDto(
            State: _state,
            Detail: _detail is null ? null : DiagnosticRedactor.Redact(_detail),
            ExcludedRxBytesDelta: rxDelta,
            ExcludedTxBytesDelta: txDelta,
            EventsProcessed: generation is not null ? Interlocked.Read(ref generation.EventsProcessed) : 0L,
            EventsLost: generation is not null ? Interlocked.Read(ref generation.EventsLost) : 0L,
            ActiveRuleCount: generation?.CompiledRules.ActiveRuleCount ?? 0,
            ActiveRuleToken: generation is not null && _enabled ? generation.RuleToken : null);
    }

    private NetworkExclusionStatusDto BuildRejectedStatusLocked() =>
        new(
            State: _state,
            Detail: "RULES_NOT_ACTIVE",
            ExcludedRxBytesDelta: 0,
            ExcludedTxBytesDelta: 0,
            EventsProcessed: 0,
            EventsLost: 0,
            ActiveRuleCount: 0,
            ActiveRuleToken: null);

    private static string BuildConfigSignature(NetworkExclusionConfigDto config)
    {
        string target = config.TargetInterfaceIndex?.ToString(CultureInfo.InvariantCulture) ?? "*";
        string rulesJoined = config.Rules is null ? string.Empty : string.Join("\n", config.Rules);
        return $"{(config.Enabled ? '1' : '0')}|{target}|{rulesJoined}";
    }

    private int ExtractPidFromSessionName() =>
        EtwSessionHelpers.ExtractPidFromSessionName(EtwSessionName, SessionNamePrefix);

    public readonly record struct DecodedNetTrafficEvent(
        bool IsSend,
        uint SizeBytes,
        byte[] RemoteAddressBytes,
        byte[] LocalAddressBytes,
        bool IsCopyOrRetransmit = false);

    private sealed class InterfaceDeltaBucket
    {
        public long ExcludedRxBytes;
        public long ExcludedTxBytes;
    }

    private sealed class NetworkExclusionGenerationState(
        long generationId,
        long ownerSessionId,
        string ruleToken,
        string configSignature,
        HostIpExclusionRuleSet compiledRules,
        int? targetInterfaceIndex)
    {
        public long GenerationId { get; } = generationId;
        public long OwnerSessionId { get; } = ownerSessionId;
        public string RuleToken { get; } = ruleToken;
        public string ConfigSignature { get; } = configSignature;
        public HostIpExclusionRuleSet CompiledRules { get; } = compiledRules;
        public int? TargetInterfaceIndex { get; } = targetInterfaceIndex;
        public ConcurrentDictionary<int, InterfaceDeltaBucket> Buckets { get; } = new();
        public long EventsProcessed;
        public long EventsLost;
    }

    private sealed class NetTraceSessionContext(NativeEtwNetworkProvider owner, string sessionName)
    {
        public NativeEtwNetworkProvider Owner { get; } = owner;
        public string SessionName { get; } = sessionName;
        public int StopRequested;
        public int ControllerStopped;
        public ulong SessionHandle;
        public ulong ConsumerHandle = InvalidProcessTraceHandle;
        public Thread? ProcessingThread;
        public bool HasQueriedEventsLostBaseline;
        public uint LastQueriedEventsLost;
    }

    private sealed unsafe class Win32NativeNetTraceApi : INativeNetTraceApi
    {
        public static readonly Win32NativeNetTraceApi Instance = new();

        public uint StartTrace(out ulong traceHandle, string instanceName, nint properties) =>
            EtwSessionHelpers.StartTraceW(out traceHandle, instanceName, properties);

        public uint EnableProvider(ulong traceHandle, in Guid providerId, uint controlCode, byte level, ulong matchAnyKeyword) =>
            EtwSessionHelpers.EnableTraceEx2(traceHandle, in providerId, controlCode, level, matchAnyKeyword, 0, 0, nint.Zero);

        public ulong OpenTrace(ref NetEtwEventTraceLogfileW logfile, out int lastWin32Error)
        {
            fixed (NetEtwEventTraceLogfileW* pLogfile = &logfile)
            {
                ulong handle = EtwSessionHelpers.OpenTraceRaw((nint)pLogfile);
                lastWin32Error = handle == InvalidProcessTraceHandle ? Marshal.GetLastPInvokeError() : 0;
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

    // Windows SDK x64 ETW structures (evntcons.h / evntrace.h / evntprov.h / timezoneapi.h)

    [StructLayout(LayoutKind.Sequential)]
    internal struct NetEtwEventDescriptor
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
    internal struct NetEtwEventHeader
    {
        public ushort Size;
        public ushort HeaderType;
        public ushort Flags;
        public ushort EventProperty;
        public uint ThreadId;
        public uint ProcessId;
        public long TimeStamp;
        public Guid ProviderId;
        public NetEtwEventDescriptor EventDescriptor;
        public ulong ProcessorTime;
        public Guid ActivityId;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NetEtwBufferContext
    {
        public ushort ProcessorIndex;
        public ushort LoggerId;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NetEtwEventRecord
    {
        public NetEtwEventHeader EventHeader;
        public NetEtwBufferContext BufferContext;
        public ushort ExtendedDataCount;
        public ushort UserDataLength;
        public nint ExtendedData;
        public nint UserData;
        public nint UserContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NetEtwSystemTime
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
    internal unsafe struct NetEtwTimeZoneInformation
    {
        public int Bias;
        public fixed char StandardName[32];
        public NetEtwSystemTime StandardDate;
        public int StandardBias;
        public fixed char DaylightName[32];
        public NetEtwSystemTime DaylightDate;
        public int DaylightBias;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NetEtwTraceLogfileHeader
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
        public NetEtwTimeZoneInformation TimeZone;
        public long BootTime;
        public long PerfFreq;
        public long StartTime;
        public uint ReservedFlags;
        public uint BuffersLost;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NetEtwEventTraceHeader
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
    internal struct NetEtwEventTrace
    {
        public NetEtwEventTraceHeader Header;
        public uint InstanceId;
        public uint ParentInstanceId;
        public Guid ParentGuid;
        public nint MofData;
        public uint MofLength;
        public NetEtwBufferContext BufferContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NetEtwEventTraceLogfileW
    {
        public nint LogFileName;
        public nint LoggerName;
        public long CurrentTime;
        public uint BuffersRead;
        public uint ProcessTraceMode;
        public NetEtwEventTrace CurrentEvent;
        public NetEtwTraceLogfileHeader LogfileHeader;
        public nint BufferCallback;
        public uint BufferSize;
        public uint Filled;
        public uint EventsLost;
        public nint EventRecordCallback;
        public uint IsKernelTrace;
        public nint Context;
    }
}
