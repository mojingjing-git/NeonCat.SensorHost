using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace NeonCat.SensorHost.Providers;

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
