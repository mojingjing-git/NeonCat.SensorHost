using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;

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
