using System.Security.Principal;
using LibreHardwareMonitor.Hardware;
using NeonCat.Contracts;

namespace NeonCat.SensorHost.Providers;

public sealed record RawHardwareSensorReading(
    HardwareType HardwareType,
    string HardwareName,
    string HardwareIdentifier,
    SensorType SensorType,
    string SensorName,
    float? Value);

public interface ILhmHardwareReader : IDisposable
{
    bool IsOpen { get; }
    void Open();
    void Close();
    IReadOnlyList<RawHardwareSensorReading> UpdateAndReadAll();
}

/// <summary>
/// Live LibreHardwareMonitorLib 0.9.6 hardware reader.
/// Opens only CPU, Motherboard/SuperIO, Liquid/Fan Controllers, and GPU sensor groups.
/// </summary>
public sealed class LibreHardwareMonitorReader : ILhmHardwareReader
{
    private readonly Computer _computer;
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

    private static void CollectHardwareRecursive(IHardware hardware, List<RawHardwareSensorReading> readings)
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

        foreach (ISensor sensor in hardware.Sensors)
        {
            readings.Add(new RawHardwareSensorReading(
                HardwareType: hardware.HardwareType,
                HardwareName: hwName,
                HardwareIdentifier: hwId,
                SensorType: sensor.SensorType,
                SensorName: sensor.Name ?? string.Empty,
                Value: sensor.Value));
        }

        foreach (IHardware sub in hardware.SubHardware)
        {
            CollectHardwareRecursive(sub, readings);
        }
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

            List<DeviceDescriptor> devices = BuildDeviceDescriptors(rawReadings);
            List<MetricSample> samples = new(requestedMetricIds.Count);
            bool hasPrivilege = _hasElevatedDriverPrivilege();

            foreach (string metricId in requestedMetricIds)
            {
                samples.Add(ResolveMetric(metricId, rawReadings, monotonicTimestampMs, hasPrivilege));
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

    private static MetricSample ResolveMetric(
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

            SensorMetricCatalog.GpuTemperatureHotspot => MapReading(
                metricId, "gpu:0", "C", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: true,
                FindBestSensor(rawReadings,
                    r => r.HardwareType is HardwareType.GpuNvidia or HardwareType.GpuAmd or HardwareType.GpuIntel &&
                         r.SensorType == SensorType.Temperature,
                    preferredNames: ["GPU Hot Spot", "Hot Spot", "Hotspot", "GPU Core"],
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

    private static List<DeviceDescriptor> BuildDeviceDescriptors(IReadOnlyList<RawHardwareSensorReading> rawReadings)
    {
        Dictionary<string, DeviceDescriptor> map = new(StringComparer.Ordinal);
        foreach (RawHardwareSensorReading r in rawReadings)
        {
            (string deviceId, string kind) = r.HardwareType switch
            {
                HardwareType.Cpu => ("cpu:0", "cpu"),
                HardwareType.GpuNvidia or HardwareType.GpuAmd or HardwareType.GpuIntel => ("gpu:0", "gpu"),
                HardwareType.Motherboard or HardwareType.SuperIO or HardwareType.EmbeddedController => ("motherboard:0", "motherboard"),
                HardwareType.Cooler => ("cooler:liquid", "cooler"),
                _ => (string.Empty, string.Empty)
            };

            if (string.IsNullOrEmpty(deviceId) || map.ContainsKey(deviceId))
            {
                continue;
            }

            map[deviceId] = new DeviceDescriptor(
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
                IsDiscrete: r.HardwareType is HardwareType.GpuNvidia or HardwareType.GpuAmd,
                DedicatedVramMiB: null,
                PowerState: "D0");
        }

        return map.Values.ToList();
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
        var id when id.StartsWith("gpu.", StringComparison.Ordinal) => "gpu:0",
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
