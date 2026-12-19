using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;

namespace NeonCat.SensorHost.Providers;

/// <summary>
/// Read-only snapshot of a present physical display adapter enumerated purely from Windows PnP/cfgmgr32 cache.
/// </summary>
public sealed record SleepingGpuInfo(
    string PnpInstanceId,
    string DeviceName,
    string Vendor,
    uint VendorId,
    uint DeviceIdHex,
    int? PciBus,
    int? PciDevice,
    int? PciFunction,
    bool IsDiscrete,
    string PowerState);

/// <summary>
/// Read-only PnP power state probe for GPU devices so SensorHost can detect sleeping discrete GPUs (D3)
/// before invoking hardware polling that would otherwise wake the GPU.
/// </summary>
public interface IGpuPowerStateProbe
{
    /// <summary>
    /// Queries the live PnP device power state ("D0", "D1", "D2", "D3", or "Unknown")
    /// for a raw or normalized PnP instance ID without waking the device.
    /// </summary>
    string QueryPowerState(string? rawOrNormalizedPnpInstanceId);

    /// <summary>
    /// Fallback power state lookup by PCI identity when a GPU object does not expose a direct PnP instance ID.
    /// </summary>
    string QueryPowerStateByPciIdentity(
        uint vendorId,
        uint deviceIdHex,
        int? pciBus,
        int? pciDevice,
        int? pciFunction) => "Unknown";

    /// <summary>
    /// Enumerates all present physical display GPUs and their cached PnP power states with zero hardware I/O.
    /// </summary>
    IReadOnlyList<SleepingGpuInfo> InspectPresentGpus() => Array.Empty<SleepingGpuInfo>();
}

/// <summary>
/// Pure helper rules and Win32 cfgmgr32 DEVPKEY_Device_PowerData query implementation for GPU D-state inspection.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed unsafe partial class CfgMgr32GpuPowerStateProbe : IGpuPowerStateProbe
{
    private const uint CmLocateDevNodeNormal = 0x00000000;
    private const uint CmGetIdListFilterPresent = 0x00000100;
    private const uint CmGetIdListFilterClass = 0x00000200;
    private const uint CrSuccess = 0;
    private const uint DevPropTypeUint32 = 0x00000007;
    private const uint DevPropTypeString = 0x00000012;
    private const uint MicrosoftBasicDisplayVendorId = 0x1414;
    private const string DisplayClassGuid = "{4d36e968-e325-11ce-bfc1-08002be10318}";

    private static readonly Guid DevPkeyDeviceFmtid = new("A45C254E-DF1C-4EFD-8020-67D146A850E0");
    private static readonly DevPropKey DevPkeyDeviceDesc = new(DevPkeyDeviceFmtid, 2);
    private static readonly DevPropKey DevPkeyDeviceFriendlyName = new(DevPkeyDeviceFmtid, 14);
    private static readonly DevPropKey DevPkeyDeviceBusNumber = new(DevPkeyDeviceFmtid, 23);
    private static readonly DevPropKey DevPkeyDeviceAddress = new(DevPkeyDeviceFmtid, 30);
    private static readonly DevPropKey DevPkeyDevicePowerData = new(DevPkeyDeviceFmtid, 32);

    public string QueryPowerState(string? rawOrNormalizedPnpInstanceId)
    {
        string? normalized = GpuPowerStateProbe.NormalizePnpInstanceId(rawOrNormalizedPnpInstanceId);
        if (string.IsNullOrWhiteSpace(normalized))
        {
            return "Unknown";
        }

        if (CM_Locate_DevNodeW(out uint devInst, normalized, CmLocateDevNodeNormal) != CrSuccess)
        {
            return "Unknown";
        }

        return ReadPowerStateFromDevInst(devInst);
    }

    public string QueryPowerStateByPciIdentity(
        uint vendorId,
        uint deviceIdHex,
        int? pciBus,
        int? pciDevice,
        int? pciFunction)
    {
        if (vendorId == 0)
        {
            return "Unknown";
        }

        try
        {
            IReadOnlyList<string> displayIds = EnumeratePresentDisplayPnpIds();
            string? fallbackVendorMatch = null;
            int vendorMatchCount = 0;

            foreach (string pnpId in displayIds)
            {
                (uint ven, uint dev) = GpuPowerStateProbe.ParsePciVenDev(pnpId);
                if (ven != vendorId)
                {
                    continue;
                }

                if (deviceIdHex != 0 && dev != 0 && dev != deviceIdHex)
                {
                    continue;
                }

                if (CM_Locate_DevNodeW(out uint devInst, pnpId, CmLocateDevNodeNormal) != CrSuccess)
                {
                    continue;
                }

                if (pciBus.HasValue && pciDevice.HasValue && pciFunction.HasValue &&
                    TryReadPnpPciBdfFromDevInst(devInst, out int? bus, out int? device, out int? func) &&
                    bus == pciBus && device == pciDevice && func == pciFunction)
                {
                    return ReadPowerStateFromDevInst(devInst);
                }

                vendorMatchCount++;
                fallbackVendorMatch = ReadPowerStateFromDevInst(devInst);
            }

            if (vendorMatchCount == 1 && !string.IsNullOrWhiteSpace(fallbackVendorMatch))
            {
                return fallbackVendorMatch;
            }
        }
        catch
        {
        }

        return "Unknown";
    }

    public IReadOnlyList<SleepingGpuInfo> InspectPresentGpus()
    {
        try
        {
            IReadOnlyList<string> displayIds = EnumeratePresentDisplayPnpIds();
            if (displayIds.Count == 0)
            {
                return Array.Empty<SleepingGpuInfo>();
            }

            List<SleepingGpuInfo> gpus = new(displayIds.Count);
            foreach (string rawPnpId in displayIds)
            {
                string? normalized = GpuPowerStateProbe.NormalizePnpInstanceId(rawPnpId);
                if (string.IsNullOrWhiteSpace(normalized) ||
                    !normalized.StartsWith(@"PCI\", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                (uint ven, uint dev) = GpuPowerStateProbe.ParsePciVenDev(normalized);
                if (ven == 0 || ven == MicrosoftBasicDisplayVendorId)
                {
                    continue;
                }

                if (CM_Locate_DevNodeW(out uint devInst, normalized, CmLocateDevNodeNormal) != CrSuccess)
                {
                    continue;
                }

                string powerState = ReadPowerStateFromDevInst(devInst);
                _ = TryReadPnpPciBdfFromDevInst(devInst, out int? pciBus, out int? pciDevice, out int? pciFunction);
                string? rawName = ReadStringPropertyFromDevInst(devInst, DevPkeyDeviceFriendlyName)
                    ?? ReadStringPropertyFromDevInst(devInst, DevPkeyDeviceDesc);

                (string vendor, bool isDiscrete) = GpuPowerStateProbe.InferVendorAndDiscrete(ven, rawName);
                string deviceName = string.IsNullOrWhiteSpace(rawName)
                    ? $"{vendor} Display Adapter ({dev:X4})"
                    : rawName.Trim();

                gpus.Add(new SleepingGpuInfo(
                    PnpInstanceId: normalized,
                    DeviceName: deviceName,
                    Vendor: vendor,
                    VendorId: ven,
                    DeviceIdHex: dev,
                    PciBus: pciBus,
                    PciDevice: pciDevice,
                    PciFunction: pciFunction,
                    IsDiscrete: isDiscrete,
                    PowerState: powerState));
            }

            return gpus;
        }
        catch
        {
            return Array.Empty<SleepingGpuInfo>();
        }
    }

    public static bool TryReadPnpPciBdf(string? rawOrNormalizedPnpId, out int? pciBus, out int? pciDevice, out int? pciFunction)
    {
        pciBus = null;
        pciDevice = null;
        pciFunction = null;

        string? normalized = GpuPowerStateProbe.NormalizePnpInstanceId(rawOrNormalizedPnpId);
        if (string.IsNullOrWhiteSpace(normalized))
        {
            return false;
        }

        if (CM_Locate_DevNodeW(out uint devInst, normalized, CmLocateDevNodeNormal) != CrSuccess)
        {
            return false;
        }

        return TryReadPnpPciBdfFromDevInst(devInst, out pciBus, out pciDevice, out pciFunction);
    }

    private static bool TryReadPnpPciBdfFromDevInst(uint devInst, out int? pciBus, out int? pciDevice, out int? pciFunction)
    {
        pciBus = null;
        pciDevice = null;
        pciFunction = null;

        if (!TryReadPnpUint32Property(devInst, DevPkeyDeviceBusNumber, out uint busNumber) ||
            !TryReadPnpUint32Property(devInst, DevPkeyDeviceAddress, out uint address))
        {
            return false;
        }

        uint device = (address >> 16) & 0xFFFF;
        uint function = address & 0xFFFF;
        if (busNumber == 0 && device == 0 && function == 0)
        {
            return false;
        }

        pciBus = (int)busNumber;
        pciDevice = (int)device;
        pciFunction = (int)function;
        return true;
    }

    private static string ReadPowerStateFromDevInst(uint devInst)
    {
        DevPropKey key = DevPkeyDevicePowerData;
        uint bufSize = 128;
        byte* buf = stackalloc byte[128];
        uint rc = CM_Get_DevNode_PropertyW(devInst, ref key, out _, (nint)buf, ref bufSize, 0);
        if (rc != CrSuccess || bufSize < 8)
        {
            return "Unknown";
        }

        int len = (int)Math.Min(bufSize, 128u);
        return GpuPowerStateProbe.DecodePowerDataBuffer(new ReadOnlySpan<byte>(buf, len));
    }

    private static bool TryReadPnpUint32Property(uint devInst, DevPropKey key, out uint value)
    {
        value = 0;
        uint raw = 0;
        uint bufSize = sizeof(uint);
        uint rc = CM_Get_DevNode_PropertyW(devInst, ref key, out uint propType, (nint)(&raw), ref bufSize, 0);
        if (rc == CrSuccess && propType == DevPropTypeUint32 && bufSize >= sizeof(uint))
        {
            value = raw;
            return true;
        }

        return false;
    }

    private static string? ReadStringPropertyFromDevInst(uint devInst, DevPropKey key)
    {
        const int maxChars = 256;
        char* buf = stackalloc char[maxChars];
        uint bufSize = maxChars * sizeof(char);
        uint rc = CM_Get_DevNode_PropertyW(devInst, ref key, out uint propType, (nint)buf, ref bufSize, 0);
        if (rc != CrSuccess || propType != DevPropTypeString || bufSize < sizeof(char))
        {
            return null;
        }

        int charLen = (int)Math.Min(bufSize / sizeof(char), (uint)maxChars);
        ReadOnlySpan<char> span = new(buf, charLen);
        int nullIdx = span.IndexOf('\0');
        if (nullIdx >= 0)
        {
            span = span[..nullIdx];
        }

        span = span.Trim();
        return span.IsEmpty ? null : new string(span);
    }

    private static IReadOnlyList<string> EnumeratePresentDisplayPnpIds()
    {
        uint flags = CmGetIdListFilterClass | CmGetIdListFilterPresent;
        if (CM_Get_Device_ID_List_SizeW(out uint requiredChars, DisplayClassGuid, flags) != CrSuccess ||
            requiredChars == 0 ||
            requiredChars > 65536)
        {
            return Array.Empty<string>();
        }

        char[] buffer = new char[requiredChars];
        fixed (char* pBuffer = buffer)
        {
            if (CM_Get_Device_ID_ListW(DisplayClassGuid, pBuffer, requiredChars, flags) != CrSuccess)
            {
                return Array.Empty<string>();
            }
        }

        List<string> ids = [];
        int start = 0;
        for (int i = 0; i < buffer.Length; i++)
        {
            if (buffer[i] != '\0')
            {
                continue;
            }

            if (i > start)
            {
                ids.Add(new string(buffer, start, i - start));
            }
            else
            {
                break;
            }

            start = i + 1;
        }

        return ids;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DevPropKey(Guid fmtid, uint pid)
    {
        public Guid Fmtid = fmtid;
        public uint Pid = pid;
    }

    [LibraryImport("cfgmgr32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint CM_Locate_DevNodeW(out uint pdnDevInst, string pDeviceID, uint ulFlags);

    [LibraryImport("cfgmgr32.dll")]
    private static partial uint CM_Get_DevNode_PropertyW(
        uint dnDevInst,
        ref DevPropKey propertyKey,
        out uint propertyType,
        nint propertyBuffer,
        ref uint propertyBufferSize,
        uint ulFlags);

    [LibraryImport("cfgmgr32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint CM_Get_Device_ID_List_SizeW(out uint pulLen, string pszFilter, uint ulFlags);

    [LibraryImport("cfgmgr32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint CM_Get_Device_ID_ListW(string pszFilter, char* buffer, uint bufferLen, uint ulFlags);
}

/// <summary>
/// Pure helper methods for GPU PnP power-state parsing and D3 sleep-guard policy evaluation.
/// </summary>
public static partial class GpuPowerStateProbe
{
    public const string PowerStateD0 = "D0";
    public const string PowerStateD1 = "D1";
    public const string PowerStateD2 = "D2";
    public const string PowerStateD3 = "D3";
    public const string PowerStateUnknown = "Unknown";

    /// <summary>
    /// Decodes a Windows CM_POWER_DATA buffer (offset 0 = PD_Size, offset 4 = PD_MostRecentPowerState).
    /// </summary>
    public static string DecodePowerDataBuffer(ReadOnlySpan<byte> buffer)
    {
        if (buffer.Length < 8)
        {
            return PowerStateUnknown;
        }

        int powerState = BinaryPrimitives.ReadInt32LittleEndian(buffer.Slice(4, 4));
        return powerState switch
        {
            1 => PowerStateD0,
            2 => PowerStateD1,
            3 => PowerStateD2,
            4 => PowerStateD3,
            _ => PowerStateUnknown
        };
    }

    public static bool IsSleepingPowerState(string? powerState) =>
        string.Equals(powerState, PowerStateD3, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(powerState, PowerStateD2, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(powerState, PowerStateD1, StringComparison.OrdinalIgnoreCase);

    public static bool IsAwakePowerState(string? powerState) =>
        string.Equals(powerState, PowerStateD0, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Determines whether hardware polling must be skipped for a GPU to avoid waking a sleeping discrete GPU.
    /// </summary>
    public static bool ShouldSkipDiscreteGpuUpdate(
        bool allowWakeDiscreteGpu,
        bool isDiscrete,
        string? powerState,
        bool hasOtherIntegratedGpu = false)
    {
        if (allowWakeDiscreteGpu || !isDiscrete)
        {
            return false;
        }

        if (IsSleepingPowerState(powerState))
        {
            return true;
        }

        if (hasOtherIntegratedGpu &&
            (string.IsNullOrWhiteSpace(powerState) ||
             string.Equals(powerState, PowerStateUnknown, StringComparison.OrdinalIgnoreCase) ||
             string.Equals(powerState, "Unspecified", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return false;
    }

    public static string? NormalizePnpInstanceId(string? rawDeviceId)
    {
        if (string.IsNullOrWhiteSpace(rawDeviceId))
        {
            return null;
        }

        string s = rawDeviceId.Trim();
        if (s.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            s = s[4..];
            int guidSuffix = s.LastIndexOf("#{", StringComparison.Ordinal);
            if (guidSuffix > 0)
            {
                s = s[..guidSuffix];
            }

            s = s.Replace('#', '\\');
        }

        return string.IsNullOrWhiteSpace(s) ? null : s;
    }

    public static (uint VendorId, uint DeviceIdHex) ParsePciVenDev(string? pnpId)
    {
        uint ven = 0;
        uint dev = 0;
        if (string.IsNullOrWhiteSpace(pnpId))
        {
            return (0, 0);
        }

        Match mv = VenRegex().Match(pnpId);
        if (mv.Success)
        {
            _ = uint.TryParse(mv.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ven);
        }

        Match md = DevRegex().Match(pnpId);
        if (md.Success)
        {
            _ = uint.TryParse(md.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out dev);
        }

        return (ven, dev);
    }

    public static (string Vendor, bool IsDiscrete) InferVendorAndDiscrete(uint vendorId, string? deviceName)
    {
        string safeName = deviceName?.Trim() ?? string.Empty;
        return vendorId switch
        {
            0x10DE => ("NVIDIA", true),
            0x1002 => ("AMD",
                safeName.Length == 0 ||
                safeName.Contains("RX ", StringComparison.OrdinalIgnoreCase) ||
                safeName.Contains("PRO ", StringComparison.OrdinalIgnoreCase) ||
                safeName.Contains("Radeon VII", StringComparison.OrdinalIgnoreCase) ||
                !safeName.Contains("Graphics", StringComparison.OrdinalIgnoreCase)),
            0x8086 => ("Intel",
                safeName.Contains("Arc", StringComparison.OrdinalIgnoreCase) &&
                (!safeName.Contains("Graphics", StringComparison.OrdinalIgnoreCase) ||
                 IntelDiscreteArcRegex().IsMatch(safeName))),
            _ => ("Hardware", false)
        };
    }

    [GeneratedRegex(@"VEN_([0-9A-Fa-f]{4})", RegexOptions.IgnoreCase)]
    private static partial Regex VenRegex();

    [GeneratedRegex(@"DEV_([0-9A-Fa-f]{4})", RegexOptions.IgnoreCase)]
    private static partial Regex DevRegex();

    [GeneratedRegex(@"\bArc(?:\(TM\))?\s+(?:Pro\s+)?[AB]\d{3}", RegexOptions.IgnoreCase)]
    private static partial Regex IntelDiscreteArcRegex();
}
