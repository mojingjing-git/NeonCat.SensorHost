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
    private void ResolveMetricsInto(
        string metricId,
        IReadOnlyList<RawHardwareSensorReading> rawReadings,
        ReadingBucketIndex bucketIndex,
        IReadOnlyList<LhmGpuGroup> gpuGroups,
        FanResolution? resolvedFans,
        long monotonicTimestampMs,
        bool hasElevatedPrivilege,
        List<MetricSample> output)
    {
        switch (metricId)
        {
            case SensorMetricCatalog.GpuTemperatureHotspot:
                ResolvePerGpuTemperature(
                    metricId,
                    [SensorMetricCatalog.GpuTemperatureHotspot, "gpu.hotspot"],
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
                    [SensorMetricCatalog.GpuTemperatureCore, "gpu.temp"],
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
                    [SensorMetricCatalog.GpuTemperatureMemory, "gpu.vram.temp", "gpu.memory.temp"],
                    gpuGroups,
                    ["GPU Memory Junction", "Memory Junction", "GPU Memory"],
                    requirePreferredMatch: true,
                    monotonicTimestampMs,
                    hasElevatedPrivilege,
                    output);
                return;

            case SensorMetricCatalog.GpuFanSpeed:
                ResolvePerGpuFanSpeed(
                    metricId,
                    bucketIndex.GetBySensorType(SensorType.Fan),
                    gpuGroups,
                    monotonicTimestampMs,
                    hasElevatedPrivilege,
                    output);
                return;

            default:
                output.Add(ResolveNonGpuMetric(metricId, rawReadings, bucketIndex, resolvedFans, monotonicTimestampMs, hasElevatedPrivilege));
                return;
        }
    }

    private void ResolvePerGpuTemperature(
        string metricId,
        string[] preferredSensorKeys,
        IReadOnlyList<LhmGpuGroup> gpuGroups,
        string[] preferredNames,
        bool requirePreferredMatch,
        long monotonicTimestampMs,
        bool hasElevatedPrivilege,
        List<MetricSample> output)
    {
        if (gpuGroups.Count == 0)
        {
            output.Add(LhmSensorClassifier.MapReading(
                metricId, "lhm-gpu:0", "C", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: true,
                reading: null));
            return;
        }

        string? preferredId = GetPreferredSensorId(_probePolicy.PreferredSensors, preferredSensorKeys);

        foreach (LhmGpuGroup gpu in gpuGroups)
        {
            if (gpu.SkippedForSleep)
            {
                output.Add(LhmSensorClassifier.CreateUnavailableSample(
                    metricId,
                    monotonicTimestampMs,
                    reason: "SKIPPED_SLEEPING_DISCRETE_GPU",
                    deviceId: gpu.DeviceId,
                    unit: "C",
                    availability: MetricAvailability.SkippedSleepingDevice));
                continue;
            }

            RawHardwareSensorReading? reading = null;
            if (!string.IsNullOrWhiteSpace(preferredId))
            {
                List<RawHardwareSensorReading> gpuTemps = gpu.Readings
                    .Where(static r => r.SensorType == SensorType.Temperature && !r.SkippedForSleep)
                    .ToList();
                RawHardwareSensorReading? manual = FindByPreferredIdentifier(gpuTemps, preferredId);
                if (manual is not null && LhmSensorClassifier.IsValidReadingValue(manual.Value, requirePositiveValue: true))
                {
                    reading = manual;
                }
            }

            reading ??= LhmSensorClassifier.FindBestSensor(
                gpu.Readings,
                static r => r.SensorType == SensorType.Temperature && !r.SkippedForSleep,
                preferredNames: preferredNames,
                requirePreferredMatch: requirePreferredMatch,
                requirePositiveValue: true);

            output.Add(LhmSensorClassifier.MapReading(
                metricId,
                gpu.DeviceId,
                "C",
                monotonicTimestampMs,
                hasElevatedPrivilege,
                requirePositiveValue: true,
                reading));
        }
    }

    private void ResolvePerGpuFanSpeed(
        string metricId,
        IReadOnlyList<RawHardwareSensorReading> allReadings,
        IReadOnlyList<LhmGpuGroup> gpuGroups,
        long monotonicTimestampMs,
        bool hasElevatedPrivilege,
        List<MetricSample> output)
    {
        string? preferredId = GetPreferredSensorId(_probePolicy.PreferredSensors, SensorMetricCatalog.GpuFanSpeed, "gpu.fan");

        if (gpuGroups.Count == 0)
        {
            RawHardwareSensorReading? fallbackPreferred = null;
            if (!string.IsNullOrWhiteSpace(preferredId))
            {
                List<RawHardwareSensorReading> allFans = allReadings
                    .Where(static r => r.SensorType == SensorType.Fan && !r.SkippedForSleep)
                    .ToList();
                RawHardwareSensorReading? chosen = FindByPreferredIdentifier(allFans, preferredId);
                if (chosen is not null && LhmSensorClassifier.IsValidReadingValue(chosen.Value, requirePositiveValue: false) && chosen.Value!.Value >= 0.0f)
                {
                    fallbackPreferred = chosen;
                }
            }

            output.Add(LhmSensorClassifier.MapReading(
                metricId, "lhm-gpu:0", "RPM", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: false,
                reading: fallbackPreferred));
            return;
        }

        foreach (LhmGpuGroup gpu in gpuGroups)
        {
            if (gpu.SkippedForSleep)
            {
                output.Add(LhmSensorClassifier.CreateUnavailableSample(
                    metricId,
                    monotonicTimestampMs,
                    reason: "SKIPPED_SLEEPING_DISCRETE_GPU",
                    deviceId: gpu.DeviceId,
                    unit: "RPM",
                    availability: MetricAvailability.SkippedSleepingDevice));
                continue;
            }

            RawHardwareSensorReading? reading = null;
            if (!string.IsNullOrWhiteSpace(preferredId))
            {
                List<RawHardwareSensorReading> gpuFans = gpu.Readings
                    .Where(static r => r.SensorType == SensorType.Fan && !r.SkippedForSleep)
                    .ToList();
                RawHardwareSensorReading? manual = FindByPreferredIdentifier(gpuFans, preferredId);
                if (manual is null && gpuGroups.Count == 1)
                {
                    List<RawHardwareSensorReading> allFans = allReadings
                        .Where(static r => r.SensorType == SensorType.Fan && !r.SkippedForSleep)
                        .ToList();
                    manual = FindByPreferredIdentifier(allFans, preferredId);
                }

                if (manual is not null && LhmSensorClassifier.IsValidReadingValue(manual.Value, requirePositiveValue: false) && manual.Value!.Value >= 0.0f)
                {
                    reading = manual;
                }
            }

            reading ??= LhmSensorClassifier.FindBestSensor(
                gpu.Readings,
                static r => r.SensorType == SensorType.Fan && !r.SkippedForSleep && (!r.Value.HasValue || r.Value.Value >= 0.0f),
                preferredNames: ["GPU Fan 1", "GPU Fan", "Fan 1", "Fan"],
                requirePreferredMatch: false,
                requirePositiveValue: false);

            output.Add(LhmSensorClassifier.MapReading(
                metricId,
                gpu.DeviceId,
                "RPM",
                monotonicTimestampMs,
                hasElevatedPrivilege,
                requirePositiveValue: false,
                reading));
        }
    }

    private RawHardwareSensorReading? FindPreferredOrBestSensor(
        IReadOnlyList<RawHardwareSensorReading> readings,
        Func<RawHardwareSensorReading, bool> autoPredicate,
        Func<RawHardwareSensorReading, bool> preferredTypePredicate,
        string[] preferredSensorKeys,
        string[] preferredNames,
        bool requirePreferredMatch = false,
        bool requirePositiveValue = false)
    {
        string? preferredId = GetPreferredSensorId(_probePolicy.PreferredSensors, preferredSensorKeys);
        if (!string.IsNullOrWhiteSpace(preferredId))
        {
            List<RawHardwareSensorReading> candidates = [];
            for (int i = 0; i < readings.Count; i++)
            {
                RawHardwareSensorReading r = readings[i];
                if (!r.SkippedForSleep && preferredTypePredicate(r))
                {
                    candidates.Add(r);
                }
            }

            RawHardwareSensorReading? chosen = FindByPreferredIdentifier(candidates, preferredId);
            if (chosen is not null &&
                LhmSensorClassifier.IsValidReadingValue(chosen.Value, requirePositiveValue) &&
                chosen.Value!.Value >= 0.0f)
            {
                return chosen;
            }
        }

        return LhmSensorClassifier.FindBestSensor(
            readings,
            autoPredicate,
            preferredNames: preferredNames,
            requirePreferredMatch: requirePreferredMatch,
            requirePositiveValue: requirePositiveValue);
    }

    private sealed class ReadingBucketIndex
    {
        private readonly Dictionary<(HardwareType Hardware, SensorType Sensor), List<RawHardwareSensorReading>> _byPair = [];
        private readonly Dictionary<SensorType, List<RawHardwareSensorReading>> _bySensor = [];

        public static ReadingBucketIndex Build(IReadOnlyList<RawHardwareSensorReading> readings)
        {
            var index = new ReadingBucketIndex();
            for (int i = 0; i < readings.Count; i++)
            {
                RawHardwareSensorReading r = readings[i];
                var pairKey = (r.HardwareType, r.SensorType);
                if (!index._byPair.TryGetValue(pairKey, out List<RawHardwareSensorReading>? pairList))
                {
                    pairList = [];
                    index._byPair[pairKey] = pairList;
                }
                pairList.Add(r);

                if (!index._bySensor.TryGetValue(r.SensorType, out List<RawHardwareSensorReading>? sensorList))
                {
                    sensorList = [];
                    index._bySensor[r.SensorType] = sensorList;
                }
                sensorList.Add(r);
            }

            return index;
        }

        public IReadOnlyList<RawHardwareSensorReading> GetByPair(HardwareType hw, SensorType sensor) =>
            _byPair.TryGetValue((hw, sensor), out List<RawHardwareSensorReading>? list)
                ? list
                : Array.Empty<RawHardwareSensorReading>();

        public IReadOnlyList<RawHardwareSensorReading> GetBySensorType(SensorType sensor) =>
            _bySensor.TryGetValue(sensor, out List<RawHardwareSensorReading>? list)
                ? list
                : Array.Empty<RawHardwareSensorReading>();
    }

    private MetricSample ResolveNonGpuMetric(
        string metricId,
        IReadOnlyList<RawHardwareSensorReading> rawReadings,
        ReadingBucketIndex buckets,
        FanResolution? resolvedFans,
        long monotonicTimestampMs,
        bool hasElevatedPrivilege)
    {
        return metricId switch
        {
            SensorMetricCatalog.CpuTemperaturePackage => LhmSensorClassifier.MapReading(
                metricId, "cpu:0", "C", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: true,
                FindPreferredOrBestSensor(
                    GetPreferredSensorId(_probePolicy.PreferredSensors, SensorMetricCatalog.CpuTemperaturePackage, "cpu.temp") is not null
                        ? buckets.GetBySensorType(SensorType.Temperature)
                        : buckets.GetByPair(HardwareType.Cpu, SensorType.Temperature),
                    static r => r.HardwareType == HardwareType.Cpu && r.SensorType == SensorType.Temperature,
                    static r => r.SensorType == SensorType.Temperature,
                    [SensorMetricCatalog.CpuTemperaturePackage, "cpu.temp"],
                    preferredNames: ["CPU Package", "Core (Tctl/Tdie)", "Tctl/Tdie", "Package", "Core Average"],
                    requirePositiveValue: true)),

            SensorMetricCatalog.CpuPowerPackage => LhmSensorClassifier.MapReading(
                metricId, "cpu:0", "W", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: true,
                FindPreferredOrBestSensor(
                    GetPreferredSensorId(_probePolicy.PreferredSensors, SensorMetricCatalog.CpuPowerPackage, "cpu.power") is not null
                        ? buckets.GetBySensorType(SensorType.Power)
                        : buckets.GetByPair(HardwareType.Cpu, SensorType.Power),
                    static r => r.HardwareType == HardwareType.Cpu && r.SensorType == SensorType.Power,
                    static r => r.SensorType == SensorType.Power,
                    [SensorMetricCatalog.CpuPowerPackage, "cpu.power"],
                    preferredNames: ["CPU Package", "Package", "Core + SoC", "CPU Total"],
                    requirePositiveValue: true)),

            SensorMetricCatalog.CpuClockLhm => ResolveCpuClockLhm(
                buckets.GetBySensorType(SensorType.Clock), monotonicTimestampMs, hasElevatedPrivilege, _probePolicy.PreferredSensors),

            SensorMetricCatalog.CpuVoltage => ResolveCpuVoltage(
                buckets.GetBySensorType(SensorType.Voltage), monotonicTimestampMs, hasElevatedPrivilege),

            SensorMetricCatalog.MotherboardTemperaturePrimary => ResolveMotherboardPrimaryTemperature(
                buckets.GetBySensorType(SensorType.Temperature), _probePolicy.PreferredSensors, monotonicTimestampMs, hasElevatedPrivilege),

            SensorMetricCatalog.MotherboardTemperatureVrm => LhmSensorClassifier.MapReading(
                metricId, "motherboard:0", "C", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: true,
                FindPreferredOrBestSensor(
                    buckets.GetBySensorType(SensorType.Temperature),
                    static r => r.HardwareType is HardwareType.Motherboard or HardwareType.SuperIO or HardwareType.EmbeddedController &&
                                r.SensorType == SensorType.Temperature,
                    static r => r.HardwareType is HardwareType.Motherboard or HardwareType.SuperIO or HardwareType.EmbeddedController or HardwareType.Cooler &&
                                r.SensorType == SensorType.Temperature,
                    [SensorMetricCatalog.MotherboardTemperatureVrm, "mobo.vrm.temp"],
                    preferredNames: ["VRM", "VR MOS", "VRM MOS", "MOS"],
                    requirePreferredMatch: true,
                    requirePositiveValue: true)),

            SensorMetricCatalog.MotherboardTemperatureChipset => LhmSensorClassifier.MapReading(
                metricId, "motherboard:0", "C", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: true,
                FindPreferredOrBestSensor(
                    buckets.GetBySensorType(SensorType.Temperature),
                    static r => r.HardwareType is HardwareType.Motherboard or HardwareType.SuperIO or HardwareType.EmbeddedController &&
                                r.SensorType == SensorType.Temperature,
                    static r => r.HardwareType is HardwareType.Motherboard or HardwareType.SuperIO or HardwareType.EmbeddedController or HardwareType.Cooler &&
                                r.SensorType == SensorType.Temperature,
                    [SensorMetricCatalog.MotherboardTemperatureChipset, "mobo.chipset.temp"],
                    preferredNames: ["Chipset", "PCH", "FCH"],
                    requirePreferredMatch: true,
                    requirePositiveValue: true)),

            SensorMetricCatalog.FanCpuRpm => MapFanReading(
                metricId, "fan:cpu", monotonicTimestampMs, hasElevatedPrivilege,
                resolvedFans?.CpuFan, resolvedFans?.CpuFanMissingReason),

            SensorMetricCatalog.FanCaseRpm => MapFanReading(
                metricId, "fan:case", monotonicTimestampMs, hasElevatedPrivilege,
                resolvedFans?.CaseFan, resolvedFans?.CaseFanMissingReason),

            SensorMetricCatalog.FanAioPumpRpm => MapFanReading(
                metricId, "cooler:aio", monotonicTimestampMs, hasElevatedPrivilege,
                resolvedFans?.PumpFan, resolvedFans?.PumpFanMissingReason),

            SensorMetricCatalog.LiquidTemperatureCoolant => LhmSensorClassifier.MapReading(
                metricId, "cooler:liquid", "C", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: true,
                FindPreferredOrBestSensor(
                    buckets.GetBySensorType(SensorType.Temperature),
                    static r => (r.HardwareType == HardwareType.Cooler ||
                                 r.HardwareType is HardwareType.Motherboard or HardwareType.SuperIO) &&
                                r.SensorType == SensorType.Temperature,
                    static r => r.SensorType == SensorType.Temperature,
                    [SensorMetricCatalog.LiquidTemperatureCoolant, "liquid.temp", "coolant.temp"],
                    preferredNames: ["Coolant", "Liquid", "Water", "T_Sensor"],
                    requirePreferredMatch: true,
                    requirePositiveValue: true)),

            SensorMetricCatalog.LiquidFlowRate => ResolveLiquidFlowRate(
                buckets.GetBySensorType(SensorType.Flow), monotonicTimestampMs, hasElevatedPrivilege),

            SensorMetricCatalog.DiskTemperature => ResolveDiskTemperature(
                buckets.GetByPair(HardwareType.Storage, SensorType.Temperature), monotonicTimestampMs, hasElevatedPrivilege),

            _ => LhmSensorClassifier.CreateUnavailableSample(metricId, monotonicTimestampMs, "UNSUPPORTED_METRIC")
        };
    }

    private MetricSample ResolveLiquidFlowRate(
        IReadOnlyList<RawHardwareSensorReading> flowReadings,
        long monotonicTimestampMs,
        bool hasElevatedPrivilege)
    {
        RawHardwareSensorReading? reading = FindPreferredOrBestSensor(
            flowReadings,
            static r => (r.HardwareType == HardwareType.Cooler ||
                         r.HardwareType is HardwareType.Motherboard or HardwareType.SuperIO) &&
                        r.SensorType == SensorType.Flow &&
                        (!r.Value.HasValue || r.Value.Value >= 0.0f),
            static r => r.SensorType == SensorType.Flow && (!r.Value.HasValue || r.Value.Value >= 0.0f),
            [SensorMetricCatalog.LiquidFlowRate, "liquid.flow"],
            preferredNames: ["Flow", "Coolant Flow", "Water Flow"]);

        if (reading is { Value: < 0.0f })
        {
            reading = null;
        }

        return LhmSensorClassifier.MapReading(
            SensorMetricCatalog.LiquidFlowRate,
            "cooler:liquid",
            "L/h",
            monotonicTimestampMs,
            hasElevatedPrivilege,
            requirePositiveValue: false,
            reading);
    }

    private MetricSample ResolveDiskTemperature(
        IReadOnlyList<RawHardwareSensorReading> rawReadings,
        long monotonicTimestampMs,
        bool hasElevatedPrivilege)
    {
        if (!LhmSensorClassifier.ShouldEnableStorage(_probePolicy))
        {
            return LhmSensorClassifier.CreateUnavailableSample(
                SensorMetricCatalog.DiskTemperature,
                monotonicTimestampMs,
                "STORAGE_PROBE_DISABLED_COUNTERS_ONLY",
                "storage:0",
                "C",
                MetricAvailability.Unavailable);
        }

        RawHardwareSensorReading? reading = FindPreferredOrBestSensor(
            rawReadings,
            static r => r.HardwareType == HardwareType.Storage && r.SensorType == SensorType.Temperature,
            static r => r.HardwareType == HardwareType.Storage && r.SensorType == SensorType.Temperature,
            [SensorMetricCatalog.DiskTemperature, "disk.temp"],
            preferredNames: ["Temperature", "Composite Temperature", "Drive Temperature", "Airflow Temperature"],
            requirePreferredMatch: false,
            requirePositiveValue: true);

        return LhmSensorClassifier.MapReading(
            SensorMetricCatalog.DiskTemperature,
            "storage:0",
            "C",
            monotonicTimestampMs,
            hasElevatedPrivilege,
            requirePositiveValue: true,
            reading);
    }

    /// <summary>
    /// Computes average active CPU core clock from LHM readings, filtering sleeping cores (&lt;= 400 MHz)
    /// and applying AMD Zen 5 bus-clock ratio correction when Bus Speed reads in (1, 20) MHz.
    /// </summary>
    internal static MetricSample ResolveCpuClockLhm(
        IReadOnlyList<RawHardwareSensorReading> rawReadings,
        long monotonicTimestampMs,
        bool hasElevatedPrivilege,
        IReadOnlyDictionary<string, string>? preferredSensors = null)
    {
        float? busSpeedMhz = null;
        List<RawHardwareSensorReading> allCpuClocks = [];
        List<RawHardwareSensorReading> primaryCoreClocks = [];
        List<RawHardwareSensorReading> fallbackCoreClocks = [];

        foreach (RawHardwareSensorReading r in rawReadings)
        {
            if (r.HardwareType != HardwareType.Cpu || r.SensorType != SensorType.Clock)
            {
                continue;
            }

            allCpuClocks.Add(r);

            if (r.SensorName.Contains("Bus", StringComparison.OrdinalIgnoreCase))
            {
                if (r.Value.HasValue && float.IsFinite(r.Value.Value) && r.Value.Value > 0f)
                {
                    busSpeedMhz ??= r.Value.Value;
                }
                continue;
            }

            if (r.SensorName.Contains("Effective", StringComparison.OrdinalIgnoreCase))
            {
                fallbackCoreClocks.Add(r);
            }
            else
            {
                primaryCoreClocks.Add(r);
            }
        }

        // AMD Zen 5 bus-clock scale correction when LHM reports bus speed in (1, 20) MHz instead of 100 MHz.
        double correctionFactor = 1.0;
        if (busSpeedMhz.HasValue && busSpeedMhz.Value > 1.0f && busSpeedMhz.Value < 20.0f)
        {
            double factor = 100.0 / busSpeedMhz.Value;
            if (factor > 2.0 && factor <= 10.0)
            {
                correctionFactor = factor;
            }
        }

        string? preferredClockId = GetPreferredSensorId(preferredSensors, SensorMetricCatalog.CpuClockLhm, "cpu.clock");
        if (!string.IsNullOrWhiteSpace(preferredClockId))
        {
            RawHardwareSensorReading? preferredClock = FindByPreferredIdentifier(allCpuClocks, preferredClockId);
            if (preferredClock is not null &&
                preferredClock.Value.HasValue &&
                float.IsFinite(preferredClock.Value.Value) &&
                preferredClock.Value.Value > 0f)
            {
                double val = preferredClock.SensorName.Contains("Bus", StringComparison.OrdinalIgnoreCase)
                    ? preferredClock.Value.Value
                    : preferredClock.Value.Value * correctionFactor;
                return new MetricSample(
                    MetricId: SensorMetricCatalog.CpuClockLhm,
                    DeviceId: "cpu:0",
                    Source: ProviderSource,
                    Value: Math.Round(val, 1),
                    Unit: "MHz",
                    Quality: SampleQuality.Good,
                    Availability: MetricAvailability.Available,
                    Reason: null,
                    MonotonicTimestampMs: monotonicTimestampMs);
            }
        }

        List<RawHardwareSensorReading> clocks = primaryCoreClocks.Count > 0 ? primaryCoreClocks : fallbackCoreClocks;
        if (clocks.Count == 0)
        {
            MetricAvailability avail = hasElevatedPrivilege ? MetricAvailability.Unavailable : MetricAvailability.PermissionDenied;
            string reason = hasElevatedPrivilege ? "SENSOR_NOT_FOUND" : "ELEVATION_REQUIRED_FOR_PAWNIO_SENSORS";
            return LhmSensorClassifier.CreateUnavailableSample(SensorMetricCatalog.CpuClockLhm, monotonicTimestampMs, reason, "cpu:0", "MHz", avail);
        }

        double sum = 0.0;
        int activeCount = 0;
        bool sawAnyPositive = false;

        foreach (RawHardwareSensorReading c in clocks)
        {
            if (!c.Value.HasValue || !float.IsFinite(c.Value.Value) || c.Value.Value <= 0f)
            {
                continue;
            }

            sawAnyPositive = true;
            double correctedMhz = c.Value.Value * correctionFactor;
            if (correctedMhz > MinActiveCpuCoreClockMhz)
            {
                sum += correctedMhz;
                activeCount++;
            }
        }

        if (activeCount == 0)
        {
            if (!sawAnyPositive && !hasElevatedPrivilege)
            {
                return LhmSensorClassifier.CreateUnavailableSample(
                    SensorMetricCatalog.CpuClockLhm,
                    monotonicTimestampMs,
                    "ELEVATION_REQUIRED_FOR_PAWNIO_SENSORS",
                    "cpu:0",
                    "MHz",
                    MetricAvailability.PermissionDenied);
            }

            return LhmSensorClassifier.CreateUnavailableSample(
                SensorMetricCatalog.CpuClockLhm,
                monotonicTimestampMs,
                "NO_ACTIVE_CPU_CORE_CLOCK",
                "cpu:0",
                "MHz",
                MetricAvailability.Unavailable);
        }

        return new MetricSample(
            MetricId: SensorMetricCatalog.CpuClockLhm,
            DeviceId: "cpu:0",
            Source: ProviderSource,
            Value: Math.Round(sum / activeCount, 1),
            Unit: "MHz",
            Quality: SampleQuality.Good,
            Availability: MetricAvailability.Available,
            Reason: null,
            MonotonicTimestampMs: monotonicTimestampMs);
    }

    private MetricSample ResolveCpuVoltage(
        IReadOnlyList<RawHardwareSensorReading> rawReadings,
        long monotonicTimestampMs,
        bool hasElevatedPrivilege)
    {
        List<CpuVoltageCandidate> candidates = [];
        foreach (RawHardwareSensorReading r in rawReadings)
        {
            if (r.SensorType != SensorType.Voltage)
            {
                continue;
            }

            CpuVoltageHardwareLevel level = r.HardwareType switch
            {
                HardwareType.Cpu => CpuVoltageHardwareLevel.Cpu,
                HardwareType.SuperIO => CpuVoltageHardwareLevel.SuperIO,
                HardwareType.Motherboard => CpuVoltageHardwareLevel.Motherboard,
                _ => CpuVoltageHardwareLevel.Other
            };

            string sensorId = !string.IsNullOrWhiteSpace(r.SensorIdentifier)
                ? r.SensorIdentifier!
                : $"{r.HardwareIdentifier}/voltage/{r.SensorName}";

            double? val = r.Value.HasValue && float.IsFinite(r.Value.Value)
                ? r.Value.Value
                : null;

            candidates.Add(new CpuVoltageCandidate(
                SensorName: r.SensorName,
                SensorIdentifier: sensorId,
                HardwareIdentifier: r.HardwareIdentifier,
                HardwareName: r.HardwareName,
                HardwareLevel: level,
                Value: val,
                ObservedTimestampMs: r.ObservedTimestampMs ?? monotonicTimestampMs));
        }

        string? preferredId = GetPreferredSensorId(_probePolicy.PreferredSensors, SensorMetricCatalog.CpuVoltage);
        bool needsMoboSlowScan = CpuVoltageResolver.NeedsMotherboardSlowScan(candidates, preferredId);

        long latestObservedTs = long.MinValue;
        for (int i = 0; i < candidates.Count; i++)
        {
            if (candidates[i].ObservedTimestampMs is long obsTs && obsTs > latestObservedTs)
            {
                latestObservedTs = obsTs;
            }
        }

        if (candidates.Count != _lastVoltageCandidateCount ||
            (latestObservedTs != long.MinValue && latestObservedTs != _lastVoltageObservedTimestampMs))
        {
            _lastVoltageCandidateCount = candidates.Count;
            _lastVoltageObservedTimestampMs = latestObservedTs;
            Interlocked.Increment(ref _voltageGeneration);
        }

        long generation = Volatile.Read(ref _voltageGeneration);
        CpuVoltageResolution resolution = _voltageResolver.Resolve(new CpuVoltageQuery(
            Candidates: candidates,
            Generation: generation,
            PreferredSensorIdentifier: preferredId,
            NowTimestampMs: monotonicTimestampMs,
            MaxAgeMs: null,
            AllowReferenceOnly: true));

        _cpuVoltageNeedsMotherboardSlowScan = needsMoboSlowScan || resolution.NeedsMotherboardSlowScan;

        if (!resolution.IsAvailable || !resolution.Value.HasValue)
        {
            if (candidates.Count == 0 && !hasElevatedPrivilege)
            {
                return LhmSensorClassifier.CreateUnavailableSample(
                    SensorMetricCatalog.CpuVoltage,
                    monotonicTimestampMs,
                    "ELEVATION_REQUIRED_FOR_PAWNIO_SENSORS",
                    "cpu:0",
                    "V",
                    MetricAvailability.PermissionDenied);
            }

            return LhmSensorClassifier.CreateUnavailableSample(
                SensorMetricCatalog.CpuVoltage,
                monotonicTimestampMs,
                resolution.MissingReason ?? "SENSOR_NOT_FOUND",
                "cpu:0",
                "V",
                MetricAvailability.Unavailable);
        }

        string? reason = resolution.SourceKind switch
        {
            CpuVoltageSourceKind.RequestedVid => CpuVoltageResolver.ReferenceCpuVidReason,
            CpuVoltageSourceKind.Ambiguous => CpuVoltageResolver.ReferenceAmbiguousReason,
            _ => null
        };

        long effectiveObsTs = resolution.ObservedTimestampMs ?? monotonicTimestampMs;
        if (!resolution.ObservedTimestampMs.HasValue && !string.IsNullOrEmpty(resolution.SensorIdentifier))
        {
            for (int i = 0; i < candidates.Count; i++)
            {
                if (string.Equals(candidates[i].SensorIdentifier, resolution.SensorIdentifier, StringComparison.OrdinalIgnoreCase) &&
                    candidates[i].ObservedTimestampMs is long candObsTs)
                {
                    effectiveObsTs = candObsTs;
                    break;
                }
            }
        }

        SampleQuality quality = (monotonicTimestampMs - effectiveObsTs) > 6_000
            ? SampleQuality.Stale
            : SampleQuality.Good;

        return new MetricSample(
            MetricId: SensorMetricCatalog.CpuVoltage,
            DeviceId: "cpu:0",
            Source: ProviderSource,
            Value: Math.Round(resolution.Value.Value, 3),
            Unit: "V",
            Quality: quality,
            Availability: MetricAvailability.Available,
            Reason: reason,
            MonotonicTimestampMs: effectiveObsTs);
    }

    internal static MetricSample ResolveMotherboardPrimaryTemperature(
        IReadOnlyList<RawHardwareSensorReading> rawReadings,
        IReadOnlyDictionary<string, string>? preferredSensors,
        long monotonicTimestampMs,
        bool hasElevatedPrivilege)
    {
        List<RawHardwareSensorReading> moboTemps = [];
        foreach (RawHardwareSensorReading r in rawReadings)
        {
            if (r.HardwareType is HardwareType.Motherboard or HardwareType.SuperIO or HardwareType.EmbeddedController &&
                r.SensorType == SensorType.Temperature)
            {
                moboTemps.Add(r);
            }
        }

        string? preferredId = GetPreferredSensorId(
            preferredSensors,
            "mobo.temp",
            SensorMetricCatalog.MotherboardTemperaturePrimary);

        if (!string.IsNullOrWhiteSpace(preferredId))
        {
            RawHardwareSensorReading? manual = FindByPreferredIdentifier(moboTemps, preferredId);
            if (manual is null)
            {
                return LhmSensorClassifier.CreateUnavailableSample(
                    SensorMetricCatalog.MotherboardTemperaturePrimary,
                    monotonicTimestampMs,
                    "PREFERRED_SENSOR_NOT_FOUND",
                    "motherboard:0",
                    "C",
                    MetricAvailability.Unavailable);
            }

            if (!manual.Value.HasValue || !float.IsFinite(manual.Value.Value) ||
                manual.Value.Value <= 0f || manual.Value.Value > ManualMotherboardHardMaxC)
            {
                return LhmSensorClassifier.CreateUnavailableSample(
                    SensorMetricCatalog.MotherboardTemperaturePrimary,
                    monotonicTimestampMs,
                    "SENSOR_VALUE_OUT_OF_RANGE",
                    "motherboard:0",
                    "C",
                    MetricAvailability.Unavailable);
            }

            return LhmSensorClassifier.MapReading(
                SensorMetricCatalog.MotherboardTemperaturePrimary,
                "motherboard:0",
                "C",
                monotonicTimestampMs,
                hasElevatedPrivilege,
                requirePositiveValue: true,
                manual);
        }

        // Automatic mode enforces hard ceiling <= 95 C to reject floating/unconnected probes (100+ C).
        List<RawHardwareSensorReading> autoCandidates = [];
        foreach (RawHardwareSensorReading r in moboTemps)
        {
            if (r.Value.HasValue && float.IsFinite(r.Value.Value) &&
                r.Value.Value > 0f && r.Value.Value <= AutoMotherboardHardMaxC)
            {
                autoCandidates.Add(r);
            }
        }

        if (autoCandidates.Count == 0)
        {
            return LhmSensorClassifier.MapReading(
                SensorMetricCatalog.MotherboardTemperaturePrimary,
                "motherboard:0",
                "C",
                monotonicTimestampMs,
                hasElevatedPrivilege,
                requirePositiveValue: true,
                reading: null);
        }

        // 1. Named standard motherboard probes (System / Motherboard / SYSTIN / Mainboard), preferring 15-68 C first.
        string[] primaryNames = ["Motherboard", "System", "SYSTIN", "Mainboard"];
        RawHardwareSensorReading? named =
            FindPreferredNameInRange(autoCandidates, primaryNames, AutoMotherboardSafeMinC, AutoMotherboardSafeMaxC) ??
            FindPreferredNameInRange(autoCandidates, primaryNames, 0f, AutoMotherboardHardMaxC);

        // 2. Named chipset/PCH fallback if no System/Motherboard sensor exists.
        named ??= FindPreferredNameInRange(autoCandidates, ["Chipset", "PCH"], 0f, AutoMotherboardHardMaxC);

        if (named is not null)
        {
            return LhmSensorClassifier.MapReading(
                SensorMetricCatalog.MotherboardTemperaturePrimary,
                "motherboard:0",
                "C",
                monotonicTimestampMs,
                hasElevatedPrivilege,
                requirePositiveValue: true,
                named);
        }

        // 3. Numeric fallback: prefer maximum within 15-68 C, otherwise fall back to maximum within (0, 95] C.
        RawHardwareSensorReading? bestSafe = null;
        float maxSafe = float.NegativeInfinity;
        RawHardwareSensorReading? bestWide = null;
        float maxWide = float.NegativeInfinity;

        foreach (RawHardwareSensorReading r in autoCandidates)
        {
            float v = r.Value!.Value;
            if (v >= AutoMotherboardSafeMinC && v <= AutoMotherboardSafeMaxC && v > maxSafe)
            {
                maxSafe = v;
                bestSafe = r;
            }

            if (v > 0f && v <= AutoMotherboardHardMaxC && v > maxWide)
            {
                maxWide = v;
                bestWide = r;
            }
        }

        return LhmSensorClassifier.MapReading(
            SensorMetricCatalog.MotherboardTemperaturePrimary,
            "motherboard:0",
            "C",
            monotonicTimestampMs,
            hasElevatedPrivilege,
            requirePositiveValue: true,
            bestSafe ?? bestWide);
    }

    internal static FanResolution ResolveFans(
        IReadOnlyList<RawHardwareSensorReading> rawReadings,
        IReadOnlyDictionary<string, string>? preferredSensors)
    {
        string? stickyCpu = null;
        string? stickyPump = null;
        string? stickyCase = null;
        return ResolveFans(rawReadings, preferredSensors, ref stickyCpu, ref stickyPump, ref stickyCase);
    }

    internal static FanResolution ResolveFans(
        IReadOnlyList<RawHardwareSensorReading> rawReadings,
        IReadOnlyDictionary<string, string>? preferredSensors,
        ref string? lastStickyCpuFanId,
        ref string? lastStickyPumpFanId,
        ref string? lastStickyCaseFanId)
    {
        List<RawHardwareSensorReading> allAllowedFans = [];
        List<RawHardwareSensorReading> activeFans = [];

        foreach (RawHardwareSensorReading r in rawReadings)
        {
            if (r.SensorType != SensorType.Fan || IsExcludedFanHardware(r.HardwareType))
            {
                continue;
            }

            if (!r.Value.HasValue || !float.IsFinite(r.Value.Value) || r.Value.Value < 0f)
            {
                continue;
            }

            allAllowedFans.Add(r);
            if (r.Value.Value > MinActiveFanRpm)
            {
                activeFans.Add(r);
            }
        }

        RawHardwareSensorReading? cpuFan = null;
        RawHardwareSensorReading? pumpFan = null;
        RawHardwareSensorReading? caseFan = null;
        string? cpuMissingReason = null;
        string? pumpMissingReason = null;
        string? caseMissingReason = null;

        bool IsTaken(RawHardwareSensorReading r) =>
            ReferenceEquals(r, cpuFan) || ReferenceEquals(r, pumpFan) || ReferenceEquals(r, caseFan);

        // 1. Manual preferred sensor overrides (highest priority).
        string? prefCpu = GetPreferredSensorId(preferredSensors, SensorMetricCatalog.FanCpuRpm, "fan.cpu", "cpu.fan");
        if (!string.IsNullOrWhiteSpace(prefCpu))
        {
            cpuFan = FindByPreferredIdentifier(allAllowedFans, prefCpu);
            if (cpuFan is null)
            {
                cpuMissingReason = "PREFERRED_SENSOR_NOT_FOUND";
            }
        }

        string? prefPump = GetPreferredSensorId(preferredSensors, SensorMetricCatalog.FanAioPumpRpm, "fan.pump.rpm", "fan.pump");
        if (!string.IsNullOrWhiteSpace(prefPump))
        {
            pumpFan = FindByPreferredIdentifier(allAllowedFans, prefPump);
            if (pumpFan is null)
            {
                pumpMissingReason = "PREFERRED_SENSOR_NOT_FOUND";
            }
        }

        string? prefCase = GetPreferredSensorId(preferredSensors, SensorMetricCatalog.FanCaseRpm, "fan.case");
        if (!string.IsNullOrWhiteSpace(prefCase))
        {
            caseFan = FindByPreferredIdentifier(allAllowedFans, prefCase);
            if (caseFan is null)
            {
                caseMissingReason = "PREFERRED_SENSOR_NOT_FOUND";
            }
        }

        // 2. Automatic CPU fan selection (active > 200 RPM preferred; sticky 0-RPM fallback for previously active fan).
        if (cpuFan is null && cpuMissingReason is null)
        {
            if (activeFans.Count > 0)
            {
                cpuFan =
                    activeFans.FirstOrDefault(r => !IsTaken(r) && IsCoolerHardware(r) && !IsPumpNamed(r.SensorName)) ??
                    activeFans.FirstOrDefault(r => !IsTaken(r) && r.SensorName.Contains("CPU", StringComparison.OrdinalIgnoreCase) && !IsPumpNamed(r.SensorName)) ??
                    activeFans.FirstOrDefault(r => !IsTaken(r) && !IsPumpNamed(r.SensorName) && !IsCaseNamed(r.SensorName)) ??
                    activeFans.FirstOrDefault(r => !IsTaken(r) && !IsPumpNamed(r.SensorName));
            }
            if (cpuFan is null && !string.IsNullOrWhiteSpace(lastStickyCpuFanId))
            {
                string stickyId = lastStickyCpuFanId;
                cpuFan = allAllowedFans.FirstOrDefault(r => !IsTaken(r) && string.Equals(r.SensorIdentifier, stickyId, StringComparison.OrdinalIgnoreCase));
            }
            if (cpuFan is not null && cpuFan.Value!.Value > MinActiveFanRpm && !string.IsNullOrWhiteSpace(cpuFan.SensorIdentifier))
            {
                lastStickyCpuFanId = cpuFan.SensorIdentifier;
            }
        }

        // 3. Automatic AIO / liquid pump selection (cooler hardware > named pump > >3000 RPM heuristic; sticky 0-RPM fallback).
        if (pumpFan is null && pumpMissingReason is null)
        {
            if (activeFans.Count > 0)
            {
                pumpFan =
                    activeFans.FirstOrDefault(r => !IsTaken(r) && IsCoolerHardware(r) &&
                        (IsPumpNamed(r.SensorName) || r.SensorName.Contains("Speed", StringComparison.OrdinalIgnoreCase))) ??
                    activeFans.FirstOrDefault(r => !IsTaken(r) && IsCoolerHardware(r)) ??
                    activeFans.FirstOrDefault(r => !IsTaken(r) && IsPumpNamed(r.SensorName));

                if (pumpFan is null)
                {
                    pumpFan = activeFans
                        .Where(r => !IsTaken(r) && r.Value!.Value > HighSpeedPumpHeuristicRpm)
                        .OrderByDescending(static r => r.Value!.Value)
                        .FirstOrDefault();
                }
            }
            if (pumpFan is null && !string.IsNullOrWhiteSpace(lastStickyPumpFanId))
            {
                string stickyId = lastStickyPumpFanId;
                pumpFan = allAllowedFans.FirstOrDefault(r => !IsTaken(r) && string.Equals(r.SensorIdentifier, stickyId, StringComparison.OrdinalIgnoreCase));
            }
            if (pumpFan is not null && pumpFan.Value!.Value > MinActiveFanRpm && !string.IsNullOrWhiteSpace(pumpFan.SensorIdentifier))
            {
                lastStickyPumpFanId = pumpFan.SensorIdentifier;
            }
        }

        // 4. Automatic case fan selection (Rear > Chassis > Sys > Case > lowest-RPM remaining fan; sticky 0-RPM fallback).
        if (caseFan is null && caseMissingReason is null)
        {
            if (activeFans.Count > 0)
            {
                List<RawHardwareSensorReading> leftovers = activeFans.Where(r => !IsTaken(r)).ToList();
                if (leftovers.Count > 0)
                {
                    caseFan =
                        leftovers.FirstOrDefault(static r => r.SensorName.Contains("Rear", StringComparison.OrdinalIgnoreCase)) ??
                        leftovers.FirstOrDefault(static r => r.SensorName.Contains("Chassis", StringComparison.OrdinalIgnoreCase)) ??
                        leftovers.FirstOrDefault(static r => r.SensorName.Contains("Sys", StringComparison.OrdinalIgnoreCase)) ??
                        leftovers.FirstOrDefault(static r => r.SensorName.Contains("Case", StringComparison.OrdinalIgnoreCase)) ??
                        leftovers.OrderBy(static r => r.Value!.Value).First();
                }
            }
            if (caseFan is null && !string.IsNullOrWhiteSpace(lastStickyCaseFanId))
            {
                string stickyId = lastStickyCaseFanId;
                caseFan = allAllowedFans.FirstOrDefault(r => !IsTaken(r) && string.Equals(r.SensorIdentifier, stickyId, StringComparison.OrdinalIgnoreCase));
            }
            if (caseFan is not null && caseFan.Value!.Value > MinActiveFanRpm && !string.IsNullOrWhiteSpace(caseFan.SensorIdentifier))
            {
                lastStickyCaseFanId = caseFan.SensorIdentifier;
            }
        }

        return new FanResolution(cpuFan, pumpFan, caseFan, cpuMissingReason, pumpMissingReason, caseMissingReason);
    }

    private static MetricSample MapFanReading(
        string metricId,
        string deviceId,
        long monotonicTimestampMs,
        bool hasElevatedPrivilege,
        RawHardwareSensorReading? reading,
        string? explicitMissingReason)
    {
        if (reading is null)
        {
            if (!string.IsNullOrWhiteSpace(explicitMissingReason))
            {
                return LhmSensorClassifier.CreateUnavailableSample(
                    metricId,
                    monotonicTimestampMs,
                    explicitMissingReason,
                    deviceId,
                    "RPM",
                    MetricAvailability.Unavailable);
            }

            MetricAvailability avail = hasElevatedPrivilege
                ? MetricAvailability.Unavailable
                : MetricAvailability.PermissionDenied;
            string reason = hasElevatedPrivilege
                ? "SENSOR_NOT_FOUND"
                : "ELEVATION_REQUIRED_FOR_PAWNIO_SENSORS";
            return LhmSensorClassifier.CreateUnavailableSample(metricId, monotonicTimestampMs, reason, deviceId, "RPM", avail);
        }

        return new MetricSample(
            MetricId: metricId,
            DeviceId: deviceId,
            Source: ProviderSource,
            Value: Math.Round((double)reading.Value!.Value, 2),
            Unit: "RPM",
            Quality: SampleQuality.Good,
            Availability: MetricAvailability.Available,
            Reason: null,
            MonotonicTimestampMs: monotonicTimestampMs);
    }

    internal static bool IsExcludedFanHardware(HardwareType hwType) => hwType is
        HardwareType.GpuNvidia or
        HardwareType.GpuAmd or
        HardwareType.GpuIntel or
        HardwareType.Cpu or
        HardwareType.Storage or
        HardwareType.Memory or
        HardwareType.Network;

    internal static bool IsCoolerHardware(RawHardwareSensorReading reading)
    {
        if (reading.HardwareType == HardwareType.Cooler)
        {
            return true;
        }

        string name = reading.HardwareName ?? string.Empty;
        return name.Contains("Kraken", StringComparison.OrdinalIgnoreCase) ||
               name.Contains("Corsair", StringComparison.OrdinalIgnoreCase) ||
               name.Contains("Liquid", StringComparison.OrdinalIgnoreCase) ||
               name.Contains("AIO", StringComparison.OrdinalIgnoreCase) ||
               name.Contains("Cooler", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsPumpNamed(string sensorName) =>
        sensorName.Contains("Pump", StringComparison.OrdinalIgnoreCase) ||
        sensorName.Contains("Water", StringComparison.OrdinalIgnoreCase) ||
        sensorName.Contains("AIO", StringComparison.OrdinalIgnoreCase);

    private static bool IsCaseNamed(string sensorName) =>
        sensorName.Contains("Rear", StringComparison.OrdinalIgnoreCase) ||
        sensorName.Contains("Chassis", StringComparison.OrdinalIgnoreCase) ||
        sensorName.Contains("Sys", StringComparison.OrdinalIgnoreCase) ||
        sensorName.Contains("Case", StringComparison.OrdinalIgnoreCase);

    private static RawHardwareSensorReading? FindPreferredNameInRange(
        IReadOnlyList<RawHardwareSensorReading> candidates,
        string[] preferredNames,
        float minC,
        float maxC)
    {
        foreach (string preferred in preferredNames)
        {
            RawHardwareSensorReading? exact = candidates.FirstOrDefault(r =>
                r.Value.HasValue && r.Value.Value >= minC && r.Value.Value <= maxC &&
                string.Equals(r.SensorName, preferred, StringComparison.OrdinalIgnoreCase));
            if (exact is not null)
            {
                return exact;
            }
        }

        foreach (string preferred in preferredNames)
        {
            RawHardwareSensorReading? partial = candidates.FirstOrDefault(r =>
                r.Value.HasValue && r.Value.Value >= minC && r.Value.Value <= maxC &&
                r.SensorName.Contains(preferred, StringComparison.OrdinalIgnoreCase));
            if (partial is not null)
            {
                return partial;
            }
        }

        return null;
    }

    private static RawHardwareSensorReading? FindByPreferredIdentifier(
        IReadOnlyList<RawHardwareSensorReading> candidates,
        string preferredIdentifier)
    {
        string wanted = preferredIdentifier.Trim();
        foreach (RawHardwareSensorReading r in candidates)
        {
            if (!string.IsNullOrWhiteSpace(r.SensorIdentifier) &&
                string.Equals(r.SensorIdentifier, wanted, StringComparison.OrdinalIgnoreCase))
            {
                return r;
            }
        }

        foreach (RawHardwareSensorReading r in candidates)
        {
            string composite = $"[{r.HardwareName}] {r.SensorName}";
            if (string.Equals(composite, wanted, StringComparison.OrdinalIgnoreCase))
            {
                return r;
            }
        }

        foreach (RawHardwareSensorReading r in candidates)
        {
            if (string.Equals(r.SensorName, wanted, StringComparison.OrdinalIgnoreCase))
            {
                return r;
            }
        }

        return null;
    }

    private static string? GetPreferredSensorId(
        IReadOnlyDictionary<string, string>? preferredSensors,
        params string[] keys)
    {
        if (preferredSensors is null || preferredSensors.Count == 0)
        {
            return null;
        }

        foreach (string key in keys)
        {
            if (TryGetIgnoreCase(preferredSensors, key, out string? raw) && IsExplicitPreferredSensor(raw))
            {
                return raw!.Trim();
            }
        }

        return null;
    }

    private static bool TryGetIgnoreCase(IReadOnlyDictionary<string, string> dict, string key, out string? value)
    {
        if (dict.TryGetValue(key, out value))
        {
            return true;
        }

        foreach (KeyValuePair<string, string> kv in dict)
        {
            if (string.Equals(kv.Key, key, StringComparison.OrdinalIgnoreCase))
            {
                value = kv.Value;
                return true;
            }
        }

        value = null;
        return false;
    }

    internal static bool IsExplicitPreferredSensor(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        string trimmed = raw.Trim();
        return !string.Equals(trimmed, "Auto", StringComparison.OrdinalIgnoreCase) &&
               !string.Equals(trimmed, "自动", StringComparison.OrdinalIgnoreCase);
    }

}
