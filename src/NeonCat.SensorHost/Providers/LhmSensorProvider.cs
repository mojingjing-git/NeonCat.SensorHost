using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.RegularExpressions;
using LibreHardwareMonitor.Hardware;
using LibreHardwareMonitor.Hardware.Gpu;
using NeonCat.Contracts;

namespace NeonCat.SensorHost.Providers;

public sealed record RawHardwareSensorReading(
    HardwareType HardwareType,
    string HardwareName,
    string HardwareIdentifier,
    SensorType SensorType,
    string SensorName,
    float? Value,
    uint VendorId = 0,
    uint DeviceIdHex = 0,
    int? PciBus = null,
    int? PciDevice = null,
    int? PciFunction = null,
    string? AdapterLuid = null);

public interface ILhmHardwareReader : IDisposable
{
    bool IsOpen { get; }
    void Open();
    void Close();
    IReadOnlyList<RawHardwareSensorReading> UpdateAndReadAll();
}

/// <summary>
/// Live LibreHardwareMonitorLib 0.9.6 hardware reader.
/// Opens only CPU, Motherboard/SuperIO, Liquid/Fan Controllers, and GPU sensor groups,
/// resolving PCI Vendor/Device IDs and PCI Bus/Device/Function for each GPU via cfgmgr32.
/// </summary>
public sealed unsafe partial class LibreHardwareMonitorReader : ILhmHardwareReader
{
    private const uint CmLocateDevNodeNormal = 0x00000000;
    private const uint CrSuccess = 0;
    private const uint DevPropTypeUint32 = 0x00000007;

    private static readonly Guid DevPkeyDeviceFmtid = new("A45C254E-DF1C-4EFD-8020-67D146A850E0");
    private static readonly DevPropKey DevPkeyDeviceBusNumber = new(DevPkeyDeviceFmtid, 23);
    private static readonly DevPropKey DevPkeyDeviceAddress = new(DevPkeyDeviceFmtid, 30);

    private readonly Computer _computer;
    private readonly Dictionary<string, GpuHardwareMetadata> _gpuMetadataCache = new(StringComparer.Ordinal);
    private bool _disposed;

    public bool IsOpen { get; private set; }

    public LibreHardwareMonitorReader()
    {
        _computer = new Computer
        {
            IsCpuEnabled = true,
            IsMotherboardEnabled = true,
            IsControllerEnabled = true,
            IsGpuEnabled = true,
            IsMemoryEnabled = false,
            IsNetworkEnabled = false,
            IsStorageEnabled = false,
            IsBatteryEnabled = false,
            IsPsuEnabled = false
        };
    }

    public void Open()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (IsOpen)
        {
            return;
        }

        _computer.Open();
        IsOpen = true;
    }

    public void Close()
    {
        if (!IsOpen)
        {
            return;
        }

        try
        {
            _computer.Close();
        }
        finally
        {
            _gpuMetadataCache.Clear();
            IsOpen = false;
        }
    }

    public IReadOnlyList<RawHardwareSensorReading> UpdateAndReadAll()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!IsOpen)
        {
            Open();
        }

        List<RawHardwareSensorReading> readings = [];
        foreach (IHardware hardware in _computer.Hardware)
        {
            CollectHardwareRecursive(hardware, readings);
        }

        return readings;
    }

    private void CollectHardwareRecursive(IHardware hardware, List<RawHardwareSensorReading> readings)
    {
        try
        {
            hardware.Update();
        }
        catch
        {
            return;
        }

        string hwId = hardware.Identifier?.ToString() ?? hardware.HardwareType.ToString();
        string hwName = hardware.Name ?? hardware.HardwareType.ToString();
        GpuHardwareMetadata gpuMeta = ResolveGpuMetadata(hardware, hwId);

        foreach (ISensor sensor in hardware.Sensors)
        {
            readings.Add(new RawHardwareSensorReading(
                HardwareType: hardware.HardwareType,
                HardwareName: hwName,
                HardwareIdentifier: hwId,
                SensorType: sensor.SensorType,
                SensorName: sensor.Name ?? string.Empty,
                Value: sensor.Value,
                VendorId: gpuMeta.VendorId,
                DeviceIdHex: gpuMeta.DeviceIdHex,
                PciBus: gpuMeta.PciBus,
                PciDevice: gpuMeta.PciDevice,
                PciFunction: gpuMeta.PciFunction));
        }

        foreach (IHardware sub in hardware.SubHardware)
        {
            CollectHardwareRecursive(sub, readings);
        }
    }

    private GpuHardwareMetadata ResolveGpuMetadata(IHardware hardware, string hwId)
    {
        if (!LhmSensorProvider.IsGpuHardwareType(hardware.HardwareType))
        {
            return default;
        }

        if (_gpuMetadataCache.TryGetValue(hwId, out GpuHardwareMetadata cached))
        {
            return cached;
        }

        string? rawDeviceId = hardware is GenericGpu genericGpu ? genericGpu.DeviceId : null;
        string? normalizedPnp = NormalizePnpInstanceId(rawDeviceId);
        (uint ven, uint dev) = ParsePciVenDev(normalizedPnp ?? rawDeviceId ?? string.Empty);
        if (ven == 0)
        {
            ven = LhmSensorProvider.InferVendorId(hardware.HardwareType);
        }

        int? pciBus = null;
        int? pciDevice = null;
        int? pciFunction = null;
        if (!string.IsNullOrWhiteSpace(normalizedPnp))
        {
            TryReadPnpPciBdf(normalizedPnp, out pciBus, out pciDevice, out pciFunction);
        }

        var meta = new GpuHardwareMetadata(ven, dev, pciBus, pciDevice, pciFunction);
        _gpuMetadataCache[hwId] = meta;
        return meta;
    }

    internal static string? NormalizePnpInstanceId(string? rawDeviceId)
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

    internal static (uint VendorId, uint DeviceIdHex) ParsePciVenDev(string pnpId)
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

    private static bool TryReadPnpPciBdf(string pnpInstanceId, out int? pciBus, out int? pciDevice, out int? pciFunction)
    {
        pciBus = null;
        pciDevice = null;
        pciFunction = null;

        if (CM_Locate_DevNodeW(out uint devInst, pnpInstanceId, CmLocateDevNodeNormal) != CrSuccess)
        {
            return false;
        }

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

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        Close();
    }

    private readonly record struct GpuHardwareMetadata(
        uint VendorId,
        uint DeviceIdHex,
        int? PciBus,
        int? PciDevice,
        int? PciFunction);

    [StructLayout(LayoutKind.Sequential)]
    private struct DevPropKey(Guid fmtid, uint pid)
    {
        public Guid Fmtid = fmtid;
        public uint Pid = pid;
    }

    [GeneratedRegex(@"VEN_([0-9A-Fa-f]{4})", RegexOptions.IgnoreCase)]
    private static partial Regex VenRegex();

    [GeneratedRegex(@"DEV_([0-9A-Fa-f]{4})", RegexOptions.IgnoreCase)]
    private static partial Regex DevRegex();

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
}

/// <summary>
/// Clean wrapper around LibreHardwareMonitorLib 0.9.6 mapping CPU package temperature/power,
/// motherboard temperatures, case/AIO fans, liquid cooling sensors, and GPU hotspot temperatures
/// into NeonCat.Contracts.MetricSample with explicit Unavailable semantics (never faking 0).
/// </summary>
public sealed class LhmSensorProvider : ISensorProvider
{
    private const string ProviderSource = "NeonCat.SensorHost.Lhm";

    private static readonly string[] SupportedMetrics =
    [
        SensorMetricCatalog.CpuTemperaturePackage,
        SensorMetricCatalog.CpuPowerPackage,
        SensorMetricCatalog.GpuTemperatureHotspot,
        SensorMetricCatalog.GpuTemperatureCore,
        SensorMetricCatalog.GpuTemperatureMemory,
        SensorMetricCatalog.MotherboardTemperaturePrimary,
        SensorMetricCatalog.MotherboardTemperatureVrm,
        SensorMetricCatalog.MotherboardTemperatureChipset,
        SensorMetricCatalog.FanCpuRpm,
        SensorMetricCatalog.FanCaseRpm,
        SensorMetricCatalog.FanAioPumpRpm,
        SensorMetricCatalog.LiquidTemperatureCoolant,
        SensorMetricCatalog.LiquidFlowRate
    ];

    private readonly PawnIoDetector _pawnIoDetector;
    private readonly ILhmHardwareReader _reader;
    private readonly Func<bool> _hasElevatedDriverPrivilege;
    private readonly object _sync = new();

    private bool _idleSleeping;
    private bool _disposed;
    private int _pollCount;
    private PawnIoDetectionResult _lastPawnIoStatus;

    public SensorCapabilityKind CapabilityKind => SensorCapabilityKind.AdvancedHardwareSensors;
    public IReadOnlyList<string> SupportedMetricIds => SupportedMetrics;
    public int PollCount => Volatile.Read(ref _pollCount);
    public bool IsIdleSleeping => Volatile.Read(ref _idleSleeping);

    public bool IsAvailable
    {
        get
        {
            lock (_sync)
            {
                return _lastPawnIoStatus.DriverInstalled;
            }
        }
    }

    public string StatusCode
    {
        get
        {
            lock (_sync)
            {
                return _lastPawnIoStatus.DriverInstalled
                    ? "OK"
                    : "PAWNIO_DRIVER_NOT_INSTALLED";
            }
        }
    }

    public LhmSensorProvider(
        PawnIoDetector? pawnIoDetector = null,
        ILhmHardwareReader? reader = null,
        Func<bool>? hasElevatedDriverPrivilege = null)
    {
        _pawnIoDetector = pawnIoDetector ?? new PawnIoDetector();
        _reader = reader ?? new LibreHardwareMonitorReader();
        _hasElevatedDriverPrivilege = hasElevatedDriverPrivilege ?? DefaultCheckElevatedOrSystem;
        _lastPawnIoStatus = _pawnIoDetector.Detect();
    }

    private static bool DefaultCheckElevatedOrSystem()
    {
        try
        {
            using WindowsIdentity id = WindowsIdentity.GetCurrent();
            if (id.IsSystem)
            {
                return true;
            }
            WindowsPrincipal principal = new(id);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    public PawnIoDetectionResult RefreshDriverStatus()
    {
        PawnIoDetectionResult detected = _pawnIoDetector.Detect();
        lock (_sync)
        {
            _lastPawnIoStatus = detected;
        }
        return detected;
    }

    public void EnterIdleSleep()
    {
        lock (_sync)
        {
            _idleSleeping = true;
            _reader.Close();
        }
    }

    public void WakeFromIdle()
    {
        lock (_sync)
        {
            _idleSleeping = false;
        }
    }

    public ProviderSampleSnapshot ReadSamples(IReadOnlyCollection<string> requestedMetricIds, long monotonicTimestampMs)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        lock (_sync)
        {
            _lastPawnIoStatus = _pawnIoDetector.Detect();

            if (!_lastPawnIoStatus.DriverInstalled)
            {
                List<MetricSample> unavailable = new(requestedMetricIds.Count);
                foreach (string metricId in requestedMetricIds)
                {
                    unavailable.Add(CreateUnavailableSample(
                        metricId,
                        monotonicTimestampMs,
                        "PAWNIO_DRIVER_NOT_INSTALLED"));
                }

                return new ProviderSampleSnapshot(Array.Empty<DeviceDescriptor>(), unavailable);
            }

            if (_idleSleeping)
            {
                _idleSleeping = false;
            }

            IReadOnlyList<RawHardwareSensorReading> rawReadings;
            try
            {
                Interlocked.Increment(ref _pollCount);
                rawReadings = _reader.UpdateAndReadAll();
            }
            catch (UnauthorizedAccessException)
            {
                return BuildUnavailableSnapshot(requestedMetricIds, monotonicTimestampMs, "ELEVATION_OR_DRIVER_ACCESS_REQUIRED");
            }
            catch (Exception)
            {
                return BuildUnavailableSnapshot(requestedMetricIds, monotonicTimestampMs, "LHM_HARDWARE_POLL_ERROR");
            }

            List<LhmGpuGroup> gpuGroups = GroupGpuReadings(rawReadings);
            List<DeviceDescriptor> devices = BuildDeviceDescriptors(rawReadings, gpuGroups);
            List<MetricSample> samples = new(requestedMetricIds.Count + Math.Max(0, gpuGroups.Count - 1));
            bool hasPrivilege = _hasElevatedDriverPrivilege();

            foreach (string metricId in requestedMetricIds)
            {
                ResolveMetricsInto(metricId, rawReadings, gpuGroups, monotonicTimestampMs, hasPrivilege, samples);
            }

            return new ProviderSampleSnapshot(devices, samples);
        }
    }

    private static ProviderSampleSnapshot BuildUnavailableSnapshot(
        IReadOnlyCollection<string> requestedMetricIds,
        long monotonicTimestampMs,
        string reason)
    {
        List<MetricSample> samples = new(requestedMetricIds.Count);
        foreach (string metricId in requestedMetricIds)
        {
            samples.Add(CreateUnavailableSample(metricId, monotonicTimestampMs, reason));
        }

        return new ProviderSampleSnapshot(Array.Empty<DeviceDescriptor>(), samples);
    }

    private static void ResolveMetricsInto(
        string metricId,
        IReadOnlyList<RawHardwareSensorReading> rawReadings,
        IReadOnlyList<LhmGpuGroup> gpuGroups,
        long monotonicTimestampMs,
        bool hasElevatedPrivilege,
        List<MetricSample> output)
    {
        switch (metricId)
        {
            case SensorMetricCatalog.GpuTemperatureHotspot:
                ResolvePerGpuTemperature(
                    metricId,
                    gpuGroups,
                    ["GPU Hot Spot", "Hot Spot", "Hotspot", "GPU Junction"],
                    requirePreferredMatch: true,
                    monotonicTimestampMs,
                    hasElevatedPrivilege,
                    output);
                return;

            case SensorMetricCatalog.GpuTemperatureCore:
                ResolvePerGpuTemperature(
                    metricId,
                    gpuGroups,
                    ["GPU Core", "GPU Edge", "Core"],
                    requirePreferredMatch: true,
                    monotonicTimestampMs,
                    hasElevatedPrivilege,
                    output);
                return;

            case SensorMetricCatalog.GpuTemperatureMemory:
                ResolvePerGpuTemperature(
                    metricId,
                    gpuGroups,
                    ["GPU Memory Junction", "Memory Junction", "GPU Memory"],
                    requirePreferredMatch: true,
                    monotonicTimestampMs,
                    hasElevatedPrivilege,
                    output);
                return;

            default:
                output.Add(ResolveNonGpuMetric(metricId, rawReadings, monotonicTimestampMs, hasElevatedPrivilege));
                return;
        }
    }

    private static void ResolvePerGpuTemperature(
        string metricId,
        IReadOnlyList<LhmGpuGroup> gpuGroups,
        string[] preferredNames,
        bool requirePreferredMatch,
        long monotonicTimestampMs,
        bool hasElevatedPrivilege,
        List<MetricSample> output)
    {
        if (gpuGroups.Count == 0)
        {
            output.Add(MapReading(
                metricId, "lhm-gpu:0", "C", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: true,
                reading: null));
            return;
        }

        foreach (LhmGpuGroup gpu in gpuGroups)
        {
            RawHardwareSensorReading? reading = FindBestSensor(
                gpu.Readings,
                static r => r.SensorType == SensorType.Temperature,
                preferredNames: preferredNames,
                requirePreferredMatch: requirePreferredMatch,
                requirePositiveValue: true);

            output.Add(MapReading(
                metricId,
                gpu.DeviceId,
                "C",
                monotonicTimestampMs,
                hasElevatedPrivilege,
                requirePositiveValue: true,
                reading));
        }
    }

    private static MetricSample ResolveNonGpuMetric(
        string metricId,
        IReadOnlyList<RawHardwareSensorReading> rawReadings,
        long monotonicTimestampMs,
        bool hasElevatedPrivilege)
    {
        return metricId switch
        {
            SensorMetricCatalog.CpuTemperaturePackage => MapReading(
                metricId, "cpu:0", "C", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: true,
                FindBestSensor(rawReadings,
                    r => r.HardwareType == HardwareType.Cpu && r.SensorType == SensorType.Temperature,
                    preferredNames: ["CPU Package", "Core (Tctl/Tdie)", "Tctl/Tdie", "Package", "Core Average"],
                    requirePositiveValue: true)),

            SensorMetricCatalog.CpuPowerPackage => MapReading(
                metricId, "cpu:0", "W", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: true,
                FindBestSensor(rawReadings,
                    r => r.HardwareType == HardwareType.Cpu && r.SensorType == SensorType.Power,
                    preferredNames: ["CPU Package", "Package", "Core + SoC", "CPU Total"],
                    requirePositiveValue: true)),

            SensorMetricCatalog.MotherboardTemperaturePrimary => MapReading(
                metricId, "motherboard:0", "C", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: true,
                FindBestSensor(rawReadings,
                    r => r.HardwareType is HardwareType.Motherboard or HardwareType.SuperIO or HardwareType.EmbeddedController &&
                         r.SensorType == SensorType.Temperature,
                    preferredNames: ["Motherboard", "System", "SYSTIN", "Mainboard", "Temperature #1"],
                    requirePositiveValue: true)),

            SensorMetricCatalog.MotherboardTemperatureVrm => MapReading(
                metricId, "motherboard:0", "C", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: true,
                FindBestSensor(rawReadings,
                    r => r.HardwareType is HardwareType.Motherboard or HardwareType.SuperIO or HardwareType.EmbeddedController &&
                         r.SensorType == SensorType.Temperature,
                    preferredNames: ["VRM", "VR MOS", "VRM MOS", "MOS"],
                    requirePreferredMatch: true,
                    requirePositiveValue: true)),

            SensorMetricCatalog.MotherboardTemperatureChipset => MapReading(
                metricId, "motherboard:0", "C", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: true,
                FindBestSensor(rawReadings,
                    r => r.HardwareType is HardwareType.Motherboard or HardwareType.SuperIO or HardwareType.EmbeddedController &&
                         r.SensorType == SensorType.Temperature,
                    preferredNames: ["Chipset", "PCH", "FCH"],
                    requirePreferredMatch: true,
                    requirePositiveValue: true)),

            SensorMetricCatalog.FanCpuRpm => MapReading(
                metricId, "fan:cpu", "RPM", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: false,
                FindBestSensor(rawReadings,
                    r => r.HardwareType is HardwareType.Motherboard or HardwareType.SuperIO or HardwareType.Cooler or HardwareType.EmbeddedController &&
                         r.SensorType == SensorType.Fan,
                    preferredNames: ["CPU Fan", "CPU", "Fan #1"])),

            SensorMetricCatalog.FanCaseRpm => MapReading(
                metricId, "fan:case", "RPM", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: false,
                FindBestSensor(rawReadings,
                    r => r.HardwareType is HardwareType.Motherboard or HardwareType.SuperIO or HardwareType.Cooler &&
                         r.SensorType == SensorType.Fan,
                    preferredNames: ["Chassis", "Case", "System Fan", "SYS_FAN", "Fan #2"],
                    requirePreferredMatch: true)),

            SensorMetricCatalog.FanAioPumpRpm => MapReading(
                metricId, "cooler:aio", "RPM", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: false,
                FindBestSensor(rawReadings,
                    r => r.HardwareType is HardwareType.Cooler or HardwareType.Motherboard or HardwareType.SuperIO &&
                         r.SensorType == SensorType.Fan,
                    preferredNames: ["AIO Pump", "Pump", "Water Pump", "W_PUMP"],
                    requirePreferredMatch: true)),

            SensorMetricCatalog.LiquidTemperatureCoolant => MapReading(
                metricId, "cooler:liquid", "C", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: true,
                FindBestSensor(rawReadings,
                    r => (r.HardwareType == HardwareType.Cooler ||
                          r.HardwareType is HardwareType.Motherboard or HardwareType.SuperIO) &&
                         r.SensorType == SensorType.Temperature,
                    preferredNames: ["Coolant", "Liquid", "Water", "T_Sensor"],
                    requirePreferredMatch: true,
                    requirePositiveValue: true)),

            SensorMetricCatalog.LiquidFlowRate => MapReading(
                metricId, "cooler:liquid", "L/h", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: false,
                FindBestSensor(rawReadings,
                    r => (r.HardwareType == HardwareType.Cooler ||
                          r.HardwareType is HardwareType.Motherboard or HardwareType.SuperIO) &&
                         r.SensorType == SensorType.Flow,
                    preferredNames: ["Flow", "Coolant Flow", "Water Flow"])),

            _ => CreateUnavailableSample(metricId, monotonicTimestampMs, "UNSUPPORTED_METRIC")
        };
    }

    private static RawHardwareSensorReading? FindBestSensor(
        IReadOnlyList<RawHardwareSensorReading> readings,
        Func<RawHardwareSensorReading, bool> predicate,
        string[] preferredNames,
        bool requirePreferredMatch = false,
        bool requirePositiveValue = false)
    {
        List<RawHardwareSensorReading> candidates = [];
        foreach (RawHardwareSensorReading reading in readings)
        {
            if (predicate(reading) && IsValidReadingValue(reading.Value, requirePositiveValue))
            {
                candidates.Add(reading);
            }
        }

        if (candidates.Count == 0)
        {
            return null;
        }

        foreach (string preferred in preferredNames)
        {
            RawHardwareSensorReading? exact = candidates.FirstOrDefault(
                c => string.Equals(c.SensorName, preferred, StringComparison.OrdinalIgnoreCase));
            if (exact is not null)
            {
                return exact;
            }
        }

        foreach (string preferred in preferredNames)
        {
            RawHardwareSensorReading? partial = candidates.FirstOrDefault(
                c => c.SensorName.Contains(preferred, StringComparison.OrdinalIgnoreCase));
            if (partial is not null)
            {
                return partial;
            }
        }

        return requirePreferredMatch ? null : candidates[0];
    }

    private static bool IsValidReadingValue(float? value, bool requirePositiveValue) =>
        value.HasValue &&
        !float.IsNaN(value.Value) &&
        !float.IsInfinity(value.Value) &&
        (!requirePositiveValue || value.Value > 0.0f);

    private static MetricSample MapReading(
        string metricId,
        string deviceId,
        string unit,
        long monotonicTimestampMs,
        bool hasElevatedPrivilege,
        bool requirePositiveValue,
        RawHardwareSensorReading? reading)
    {
        if (reading is null || !IsValidReadingValue(reading.Value, requirePositiveValue))
        {
            MetricAvailability availability = hasElevatedPrivilege
                ? MetricAvailability.Unavailable
                : MetricAvailability.PermissionDenied;
            string reason = hasElevatedPrivilege
                ? "SENSOR_NOT_FOUND"
                : "ELEVATION_REQUIRED_FOR_PAWNIO_SENSORS";

            return CreateUnavailableSample(metricId, monotonicTimestampMs, reason, deviceId, unit, availability);
        }

        return new MetricSample(
            MetricId: metricId,
            DeviceId: deviceId,
            Source: ProviderSource,
            Value: Math.Round((double)reading.Value!.Value, 2),
            Unit: unit,
            Quality: SampleQuality.Good,
            Availability: MetricAvailability.Available,
            Reason: null,
            MonotonicTimestampMs: monotonicTimestampMs);
    }

    private static MetricSample CreateUnavailableSample(
        string metricId,
        long monotonicTimestampMs,
        string reason,
        string? deviceId = null,
        string? unit = null,
        MetricAvailability availability = MetricAvailability.Unavailable)
    {
        return new MetricSample(
            MetricId: metricId,
            DeviceId: deviceId ?? InferDeviceId(metricId),
            Source: ProviderSource,
            Value: null,
            Unit: unit ?? InferUnit(metricId),
            Quality: SampleQuality.Missing,
            Availability: availability,
            Reason: reason,
            MonotonicTimestampMs: monotonicTimestampMs);
    }

    internal static bool IsGpuHardwareType(HardwareType hwType) =>
        hwType is HardwareType.GpuNvidia or HardwareType.GpuAmd or HardwareType.GpuIntel;

    internal static uint InferVendorId(HardwareType hwType) => hwType switch
    {
        HardwareType.GpuNvidia => 0x10DE,
        HardwareType.GpuAmd => 0x1002,
        HardwareType.GpuIntel => 0x8086,
        _ => 0
    };

    private static List<LhmGpuGroup> GroupGpuReadings(IReadOnlyList<RawHardwareSensorReading> rawReadings)
    {
        List<LhmGpuGroup> groups = [];
        Dictionary<string, LhmGpuGroup> byKey = new(StringComparer.OrdinalIgnoreCase);

        foreach (RawHardwareSensorReading r in rawReadings)
        {
            if (!IsGpuHardwareType(r.HardwareType))
            {
                continue;
            }

            string key = !string.IsNullOrWhiteSpace(r.HardwareIdentifier)
                ? r.HardwareIdentifier.Trim()
                : $"{r.HardwareType}|{r.HardwareName}|{r.PciBus}|{r.PciDevice}|{r.PciFunction}";

            if (!byKey.TryGetValue(key, out LhmGpuGroup? group))
            {
                string deviceId = $"lhm-gpu:{groups.Count}";
                group = new LhmGpuGroup(
                    DeviceId: deviceId,
                    HardwareType: r.HardwareType,
                    HardwareName: SanitizeDeviceName(r.HardwareName, "gpu"),
                    Vendor: InferVendor(r.HardwareType, r.HardwareName),
                    VendorId: r.VendorId != 0 ? r.VendorId : InferVendorId(r.HardwareType),
                    DeviceIdHex: r.DeviceIdHex,
                    AdapterLuid: string.IsNullOrWhiteSpace(r.AdapterLuid) ? null : r.AdapterLuid.Trim(),
                    PciBus: r.PciBus,
                    PciDevice: r.PciDevice,
                    PciFunction: r.PciFunction,
                    IsDiscrete: InferIsDiscreteGpu(r.HardwareType, r.HardwareName));
                byKey[key] = group;
                groups.Add(group);
            }
            else
            {
                if (group.VendorId == 0 && r.VendorId != 0)
                {
                    group.VendorId = r.VendorId;
                }
                if (group.DeviceIdHex == 0 && r.DeviceIdHex != 0)
                {
                    group.DeviceIdHex = r.DeviceIdHex;
                }
                if (group.AdapterLuid is null && !string.IsNullOrWhiteSpace(r.AdapterLuid))
                {
                    group.AdapterLuid = r.AdapterLuid.Trim();
                }
                if (!group.PciBus.HasValue && r.PciBus.HasValue && r.PciDevice.HasValue && r.PciFunction.HasValue)
                {
                    group.PciBus = r.PciBus;
                    group.PciDevice = r.PciDevice;
                    group.PciFunction = r.PciFunction;
                }
            }

            group.Readings.Add(r);
        }

        return groups;
    }

    private static List<DeviceDescriptor> BuildDeviceDescriptors(
        IReadOnlyList<RawHardwareSensorReading> rawReadings,
        IReadOnlyList<LhmGpuGroup> gpuGroups)
    {
        List<DeviceDescriptor> devices = [];
        HashSet<string> addedIds = new(StringComparer.Ordinal);

        foreach (RawHardwareSensorReading r in rawReadings)
        {
            if (IsGpuHardwareType(r.HardwareType))
            {
                continue;
            }

            (string deviceId, string kind) = r.HardwareType switch
            {
                HardwareType.Cpu => ("cpu:0", "cpu"),
                HardwareType.Motherboard or HardwareType.SuperIO or HardwareType.EmbeddedController => ("motherboard:0", "motherboard"),
                HardwareType.Cooler => ("cooler:liquid", "cooler"),
                _ => (string.Empty, string.Empty)
            };

            if (string.IsNullOrEmpty(deviceId) || !addedIds.Add(deviceId))
            {
                continue;
            }

            devices.Add(new DeviceDescriptor(
                DeviceId: deviceId,
                Kind: kind,
                Name: SanitizeDeviceName(r.HardwareName, kind),
                Vendor: InferVendor(r.HardwareType, r.HardwareName),
                VendorId: 0,
                DeviceIdHex: 0,
                AdapterLuid: null,
                PciBus: null,
                PciDevice: null,
                PciFunction: null,
                IsDiscrete: false,
                DedicatedVramMiB: null,
                PowerState: "D0"));
        }

        foreach (LhmGpuGroup gpu in gpuGroups)
        {
            if (!addedIds.Add(gpu.DeviceId))
            {
                continue;
            }

            devices.Add(new DeviceDescriptor(
                DeviceId: gpu.DeviceId,
                Kind: "gpu",
                Name: gpu.HardwareName,
                Vendor: gpu.Vendor,
                VendorId: gpu.VendorId,
                DeviceIdHex: gpu.DeviceIdHex,
                AdapterLuid: gpu.AdapterLuid,
                PciBus: gpu.PciBus,
                PciDevice: gpu.PciDevice,
                PciFunction: gpu.PciFunction,
                IsDiscrete: gpu.IsDiscrete,
                DedicatedVramMiB: null,
                PowerState: "D0"));
        }

        return devices;
    }

    private static bool InferIsDiscreteGpu(HardwareType hwType, string? name)
    {
        if (hwType == HardwareType.GpuNvidia)
        {
            return true;
        }

        string safeName = name ?? string.Empty;
        if (hwType == HardwareType.GpuIntel)
        {
            return safeName.Contains("Arc", StringComparison.OrdinalIgnoreCase) &&
                   !safeName.Contains("Graphics", StringComparison.OrdinalIgnoreCase);
        }

        if (hwType == HardwareType.GpuAmd)
        {
            return safeName.Contains("RX ", StringComparison.OrdinalIgnoreCase) ||
                   safeName.Contains("PRO ", StringComparison.OrdinalIgnoreCase) ||
                   safeName.Contains("Radeon VII", StringComparison.OrdinalIgnoreCase) ||
                   !safeName.Contains("Graphics", StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }

    private sealed class LhmGpuGroup(
        string DeviceId,
        HardwareType HardwareType,
        string HardwareName,
        string Vendor,
        uint VendorId,
        uint DeviceIdHex,
        string? AdapterLuid,
        int? PciBus,
        int? PciDevice,
        int? PciFunction,
        bool IsDiscrete)
    {
        public string DeviceId { get; } = DeviceId;
        public HardwareType HardwareType { get; } = HardwareType;
        public string HardwareName { get; } = HardwareName;
        public string Vendor { get; } = Vendor;
        public uint VendorId { get; set; } = VendorId;
        public uint DeviceIdHex { get; set; } = DeviceIdHex;
        public string? AdapterLuid { get; set; } = AdapterLuid;
        public int? PciBus { get; set; } = PciBus;
        public int? PciDevice { get; set; } = PciDevice;
        public int? PciFunction { get; set; } = PciFunction;
        public bool IsDiscrete { get; } = IsDiscrete;
        public List<RawHardwareSensorReading> Readings { get; } = [];
    }

    private static string SanitizeDeviceName(string? name, string fallback) =>
        string.IsNullOrWhiteSpace(name) ? fallback : name.Trim();

    private static string InferVendor(HardwareType hwType, string? name)
    {
        if (hwType == HardwareType.GpuNvidia)
        {
            return "NVIDIA";
        }
        if (hwType == HardwareType.GpuAmd)
        {
            return "AMD";
        }
        if (hwType == HardwareType.GpuIntel)
        {
            return "Intel";
        }
        if (!string.IsNullOrWhiteSpace(name))
        {
            if (name.Contains("AMD", StringComparison.OrdinalIgnoreCase) || name.Contains("Ryzen", StringComparison.OrdinalIgnoreCase))
            {
                return "AMD";
            }
            if (name.Contains("Intel", StringComparison.OrdinalIgnoreCase))
            {
                return "Intel";
            }
        }
        return "Hardware";
    }

    private static string InferDeviceId(string metricId) => metricId switch
    {
        var id when id.StartsWith("cpu.", StringComparison.Ordinal) => "cpu:0",
        var id when id.StartsWith("gpu.", StringComparison.Ordinal) => "lhm-gpu:0",
        var id when id.StartsWith("motherboard.", StringComparison.Ordinal) => "motherboard:0",
        var id when id.StartsWith("fan.aio", StringComparison.Ordinal) => "cooler:aio",
        var id when id.StartsWith("fan.", StringComparison.Ordinal) => "fan:0",
        var id when id.StartsWith("liquid.", StringComparison.Ordinal) => "cooler:liquid",
        _ => "host:0"
    };

    private static string InferUnit(string metricId) => metricId switch
    {
        var id when id.Contains(".temperature.", StringComparison.Ordinal) => "C",
        var id when id.Contains(".power.", StringComparison.Ordinal) => "W",
        var id when id.EndsWith(".rpm", StringComparison.Ordinal) => "RPM",
        SensorMetricCatalog.LiquidFlowRate => "L/h",
        _ => string.Empty
    };

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        lock (_sync)
        {
            _reader.Dispose();
        }
    }
}
