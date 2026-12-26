using System.Security.Principal;
using DiskInfoToolkit.Enums.Interop;
using LibreHardwareMonitor.Hardware;
using LibreHardwareMonitor.Hardware.Gpu;
using LibreHardwareMonitor.Hardware.Storage;
using NeonCat.Contracts;
using NeonCat.Protocol;
using NeonCat.SensorHost.Server;

namespace NeonCat.SensorHost.Providers;

public sealed partial class LhmSensorProvider
{
    public static bool ShouldEnableStorage(SensorProbePolicyDto? policy)
    {
        if (policy is null ||
            !string.Equals(policy.DiskProbeMode?.Trim(), "SmartAllowed", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (policy.ActiveSubsystems is null || policy.ActiveSubsystems.Count == 0)
        {
            return true;
        }

        LhmHardwareSubsystems parsed = ParseActiveSubsystems(policy.ActiveSubsystems);
        return (parsed & LhmHardwareSubsystems.Storage) != 0;
    }

    public static bool ResolvePolicyAllowsGpu(IReadOnlyList<string>? activeSubsystems)
    {
        if (activeSubsystems is null || activeSubsystems.Count == 0)
        {
            return true;
        }

        LhmHardwareSubsystems parsed = ParseActiveSubsystems(activeSubsystems);
        return (parsed & LhmHardwareSubsystems.Gpu) != 0;
    }

    private static string NormalizeDiskProbeMode(string? raw) =>
        string.IsNullOrWhiteSpace(raw) ? "CountersOnly" : raw.Trim();

    private static LhmHardwareSubsystems ResolveEffectiveSubsystems(
        IReadOnlyCollection<string> requestedMetricIds,
        IReadOnlyList<string>? explicitSubsystems,
        bool pullUpMotherboardForVoltage,
        IReadOnlyDictionary<string, string>? preferredSensors = null)
    {
        LhmHardwareSubsystems result = explicitSubsystems is not null
            ? ParseActiveSubsystems(explicitSubsystems)
            : ResolveSubsystemsFromMetrics(requestedMetricIds);

        if (pullUpMotherboardForVoltage && (result & LhmHardwareSubsystems.Cpu) != 0)
        {
            result |= LhmHardwareSubsystems.Motherboard;
        }

        if (preferredSensors is { Count: > 0 } && explicitSubsystems is null)
        {
            foreach (KeyValuePair<string, string> kv in preferredSensors)
            {
                if (!IsExplicitPreferredSensor(kv.Value))
                {
                    continue;
                }

                string sensorId = kv.Value.Trim();
                if (sensorId.StartsWith("/lpc/", StringComparison.OrdinalIgnoreCase) ||
                    sensorId.StartsWith("/motherboard/", StringComparison.OrdinalIgnoreCase) ||
                    sensorId.StartsWith("/ec/", StringComparison.OrdinalIgnoreCase))
                {
                    result |= LhmHardwareSubsystems.Motherboard;
                }
                else if (sensorId.StartsWith("/cooler/", StringComparison.OrdinalIgnoreCase) ||
                         sensorId.StartsWith("/nzxt/", StringComparison.OrdinalIgnoreCase) ||
                         sensorId.StartsWith("/hid/", StringComparison.OrdinalIgnoreCase))
                {
                    result |= LhmHardwareSubsystems.Cooler;
                }
            }
        }

        return result;
    }

    internal static LhmHardwareSubsystems ResolveSubsystemsFromMetrics(IReadOnlyCollection<string> metricIds)
    {
        LhmHardwareSubsystems subsystems = LhmHardwareSubsystems.None;
        foreach (string id in metricIds)
        {
            if (id.StartsWith("cpu.", StringComparison.Ordinal))
            {
                subsystems |= LhmHardwareSubsystems.Cpu;
            }
            else if (id.StartsWith("gpu.", StringComparison.Ordinal))
            {
                subsystems |= LhmHardwareSubsystems.Gpu;
            }
            else if (id.StartsWith("motherboard.", StringComparison.Ordinal))
            {
                subsystems |= LhmHardwareSubsystems.Motherboard;
            }
            else if (id.StartsWith("fan.", StringComparison.Ordinal) || id.StartsWith("liquid.", StringComparison.Ordinal))
            {
                subsystems |= LhmHardwareSubsystems.Motherboard | LhmHardwareSubsystems.Cooler;
            }
            else if (id.StartsWith("disk.", StringComparison.Ordinal) || id.StartsWith("storage.", StringComparison.Ordinal))
            {
                subsystems |= LhmHardwareSubsystems.Storage;
            }
        }

        return subsystems;
    }

    internal static LhmHardwareSubsystems ParseActiveSubsystems(IReadOnlyList<string> names)
    {
        LhmHardwareSubsystems subsystems = LhmHardwareSubsystems.None;
        foreach (string raw in names)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            switch (raw.Trim().ToLowerInvariant())
            {
                case "all":
                case "*":
                    return LhmHardwareSubsystems.All;
                case "system":
                case "sys":
                    subsystems |= LhmHardwareSubsystems.Cpu | LhmHardwareSubsystems.Gpu;
                    break;
                case "cpu":
                    subsystems |= LhmHardwareSubsystems.Cpu;
                    break;
                case "gpu":
                    subsystems |= LhmHardwareSubsystems.Gpu;
                    break;
                case "motherboard":
                case "mobo":
                case "superio":
                case "ec":
                    subsystems |= LhmHardwareSubsystems.Motherboard;
                    break;
                case "cooler":
                case "controller":
                case "controllers":
                case "liquid":
                case "pump":
                    subsystems |= LhmHardwareSubsystems.Cooler;
                    break;
                case "fan":
                case "fans":
                    subsystems |= LhmHardwareSubsystems.Motherboard | LhmHardwareSubsystems.Cooler;
                    break;
                case "storage":
                case "disk":
                case "disks":
                    subsystems |= LhmHardwareSubsystems.Storage;
                    break;
            }
        }

        return subsystems;
    }

    private static bool RequestsFanOrCoolerMetrics(IReadOnlyCollection<string> metricIds)
    {
        foreach (string id in metricIds)
        {
            if (id.StartsWith("fan.", StringComparison.Ordinal) ||
                id.StartsWith("liquid.", StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static bool RequestsFanMetrics(IReadOnlyCollection<string> metricIds)
    {
        foreach (string id in metricIds)
        {
            if (id.StartsWith("fan.", StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static bool SequenceEqualsOrdinalIgnoreCase(IReadOnlyList<string>? a, IReadOnlyList<string>? b)
    {
        if (ReferenceEquals(a, b))
        {
            return true;
        }
        if (a is null || b is null || a.Count != b.Count)
        {
            return false;
        }
        for (int i = 0; i < a.Count; i++)
        {
            if (!string.Equals(a[i], b[i], StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }
        return true;
    }

    private static IReadOnlyList<SensorCatalogEntry> ConvertReadingsToCatalog(IReadOnlyList<RawHardwareSensorReading> readings)
    {
        List<SensorCatalogEntry> entries = new(readings.Count);
        foreach (RawHardwareSensorReading r in readings)
        {
            if (r.SkippedForSleep && string.Equals(r.SensorName, "__gpu_sleep_marker__", StringComparison.Ordinal))
            {
                continue;
            }

            string sensorId = !string.IsNullOrWhiteSpace(r.SensorIdentifier)
                ? r.SensorIdentifier!
                : $"{r.HardwareIdentifier}/{r.SensorType.ToString().ToLowerInvariant()}/{r.SensorName}";

            entries.Add(new SensorCatalogEntry(
                HardwareId: r.HardwareIdentifier,
                ParentHardwareId: r.ParentHardwareIdentifier,
                HardwareName: r.HardwareName,
                HardwareType: r.HardwareType.ToString(),
                SensorId: sensorId,
                SensorName: r.SensorName,
                SensorType: r.SensorType.ToString(),
                Value: r.SkippedForSleep ? null : LibreHardwareMonitorReader.SanitizeFinite(r.Value),
                MaxValue: r.SkippedForSleep ? null : LibreHardwareMonitorReader.SanitizeFinite(r.MaxValue),
                Unit: LibreHardwareMonitorReader.InferSensorTypeUnit(r.SensorType)));
        }

        return entries;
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

    private static List<LhmGpuGroup> GroupGpuReadings(
        IReadOnlyList<RawHardwareSensorReading> rawReadings,
        bool allowWakeDiscreteGpu)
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
                string powerState = string.IsNullOrWhiteSpace(r.PowerState)
                    ? GpuPowerStateProbe.PowerStateD0
                    : r.PowerState.Trim();
                bool isDiscrete = InferIsDiscreteGpu(r.HardwareType, r.HardwareName);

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
                    IsDiscrete: isDiscrete,
                    PowerState: powerState,
                    SkippedForSleep: r.SkippedForSleep);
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
                if (r.SkippedForSleep)
                {
                    group.SkippedForSleep = true;
                }
                if (!string.IsNullOrWhiteSpace(r.PowerState) &&
                    GpuPowerStateProbe.IsSleepingPowerState(r.PowerState))
                {
                    group.PowerState = r.PowerState.Trim();
                }
            }

            group.Readings.Add(r);
        }

        // Deterministic ordering before assigning lhm-gpu:{index} so multi-GPU indices never drift across rescans.
        groups.Sort(static (a, b) =>
        {
            int cmp = b.IsDiscrete.CompareTo(a.IsDiscrete);
            if (cmp != 0) return cmp;
            cmp = (a.PciBus ?? int.MaxValue).CompareTo(b.PciBus ?? int.MaxValue);
            if (cmp != 0) return cmp;
            cmp = (a.PciDevice ?? int.MaxValue).CompareTo(b.PciDevice ?? int.MaxValue);
            if (cmp != 0) return cmp;
            cmp = (a.PciFunction ?? int.MaxValue).CompareTo(b.PciFunction ?? int.MaxValue);
            if (cmp != 0) return cmp;
            cmp = string.CompareOrdinal(a.AdapterLuid ?? string.Empty, b.AdapterLuid ?? string.Empty);
            if (cmp != 0) return cmp;
            return string.Compare(a.HardwareName, b.HardwareName, StringComparison.OrdinalIgnoreCase);
        });

        for (int i = 0; i < groups.Count; i++)
        {
            groups[i].DeviceId = $"lhm-gpu:{i}";
        }

        bool hasIntegratedGpu = groups.Any(static g => !g.IsDiscrete);
        foreach (LhmGpuGroup group in groups)
        {
            if (GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(
                    allowWakeDiscreteGpu,
                    group.IsDiscrete,
                    group.PowerState,
                    hasIntegratedGpu))
            {
                group.SkippedForSleep = true;
            }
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
                HardwareType.Storage => ("storage:0", "disk"),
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
                PowerState: GpuPowerStateProbe.PowerStateD0));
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
                PowerState: gpu.PowerState));
        }

        return devices;
    }

    internal static bool InferIsDiscreteGpu(HardwareType hwType, string? name)
    {
        uint vendorId = hwType switch
        {
            HardwareType.GpuNvidia => 0x10DEu,
            HardwareType.GpuAmd => 0x1002u,
            HardwareType.GpuIntel => 0x8086u,
            _ => 0u
        };

        return GpuPowerStateProbe.InferVendorAndDiscrete(vendorId, name).IsDiscrete;
    }

    internal sealed record FanResolution(
        RawHardwareSensorReading? CpuFan,
        RawHardwareSensorReading? PumpFan,
        RawHardwareSensorReading? CaseFan,
        string? CpuFanMissingReason,
        string? PumpFanMissingReason,
        string? CaseFanMissingReason);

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
        bool IsDiscrete,
        string PowerState,
        bool SkippedForSleep)
    {
        public string DeviceId { get; set; } = DeviceId;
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
        public string PowerState { get; set; } = PowerState;
        public bool SkippedForSleep { get; set; } = SkippedForSleep;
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
        var id when id.StartsWith("disk.", StringComparison.Ordinal) => "storage:0",
        _ => "host:0"
    };

    private static string InferUnit(string metricId) => metricId switch
    {
        var id when id.Contains(".temperature", StringComparison.Ordinal) => "C",
        var id when id.Contains(".power.", StringComparison.Ordinal) => "W",
        var id when id.EndsWith(".rpm", StringComparison.Ordinal) => "RPM",
        SensorMetricCatalog.GpuFanSpeed => "RPM",
        SensorMetricCatalog.CpuClockLhm => "MHz",
        SensorMetricCatalog.CpuVoltage => "V",
        SensorMetricCatalog.LiquidFlowRate => "L/h",
        _ => string.Empty
    };
}
