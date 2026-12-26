using NeonCat.Contracts;
using NeonCat.Protocol;

namespace NeonCat.SensorHost.Providers;

public sealed record ProviderSampleSnapshot(
    IReadOnlyList<DeviceDescriptor> Devices,
    IReadOnlyList<MetricSample> Samples);

public interface ISensorProvider : IDisposable
{
    SensorCapabilityKind CapabilityKind { get; }
    IReadOnlyList<string> SupportedMetricIds { get; }
    bool IsAvailable { get; }
    string StatusCode { get; }

    ProviderSampleSnapshot ReadSamples(IReadOnlyCollection<string> requestedMetricIds, long monotonicTimestampMs);
    void EnterIdleSleep();
    void WakeFromIdle();
}

/// <summary>
/// Canonical read-only metric registry mapping each metric ID to its required capability kind and unit.
/// </summary>
public static class SensorMetricCatalog
{
    public const string CpuUtilizationTotal = SensorMetricConstants.CpuUtilizationTotal;
    public const string CpuTemperaturePackage = SensorMetricConstants.CpuTemperaturePackage;
    public const string CpuPowerPackage = SensorMetricConstants.CpuPowerPackage;
    public const string CpuClockLhm = SensorMetricConstants.CpuClockLhm;
    public const string CpuVoltage = SensorMetricConstants.CpuVoltage;
    public const string GpuTemperatureHotspot = SensorMetricConstants.GpuTemperatureHotspot;
    public const string GpuTemperatureCore = SensorMetricConstants.GpuTemperatureCore;
    public const string GpuTemperatureMemory = SensorMetricConstants.GpuTemperatureMemory;
    public const string GpuFanSpeed = SensorMetricConstants.GpuFanSpeed;
    public const string MotherboardTemperaturePrimary = SensorMetricConstants.MotherboardTemperaturePrimary;
    public const string MotherboardTemperatureVrm = SensorMetricConstants.MotherboardTemperatureVrm;
    public const string MotherboardTemperatureChipset = SensorMetricConstants.MotherboardTemperatureChipset;
    public const string FanCpuRpm = SensorMetricConstants.FanCpuRpm;
    public const string FanCaseRpm = SensorMetricConstants.FanCaseRpm;
    public const string FanAioPumpRpm = SensorMetricConstants.FanAioPumpRpm;
    public const string LiquidTemperatureCoolant = SensorMetricConstants.LiquidTemperatureCoolant;
    public const string LiquidFlowRate = SensorMetricConstants.LiquidFlowRate;
    public const string DiskTemperature = SensorMetricConstants.DiskTemperature;
    public const string GameFps = SensorMetricConstants.GameFps;
    public const string GameFrameTimeMs = SensorMetricConstants.GameFrameTimeMs;
    public const string GameFrameTimeP99Ms = SensorMetricConstants.GameFrameTimeP99Ms;

    public static readonly IReadOnlyDictionary<string, SensorCapabilityKind> MetricCapabilityMap =
        new Dictionary<string, SensorCapabilityKind>(StringComparer.Ordinal)
        {
            [CpuUtilizationTotal] = SensorCapabilityKind.BaselineUserMode,

            [CpuTemperaturePackage] = SensorCapabilityKind.AdvancedHardwareSensors,
            [CpuPowerPackage] = SensorCapabilityKind.AdvancedHardwareSensors,
            [CpuClockLhm] = SensorCapabilityKind.AdvancedHardwareSensors,
            [CpuVoltage] = SensorCapabilityKind.AdvancedHardwareSensors,
            [GpuTemperatureHotspot] = SensorCapabilityKind.AdvancedHardwareSensors,
            [GpuTemperatureCore] = SensorCapabilityKind.AdvancedHardwareSensors,
            [GpuTemperatureMemory] = SensorCapabilityKind.AdvancedHardwareSensors,
            [GpuFanSpeed] = SensorCapabilityKind.AdvancedHardwareSensors,
            [MotherboardTemperaturePrimary] = SensorCapabilityKind.AdvancedHardwareSensors,
            [MotherboardTemperatureVrm] = SensorCapabilityKind.AdvancedHardwareSensors,
            [MotherboardTemperatureChipset] = SensorCapabilityKind.AdvancedHardwareSensors,
            [FanCpuRpm] = SensorCapabilityKind.AdvancedHardwareSensors,
            [FanCaseRpm] = SensorCapabilityKind.AdvancedHardwareSensors,
            [FanAioPumpRpm] = SensorCapabilityKind.AdvancedHardwareSensors,
            [LiquidTemperatureCoolant] = SensorCapabilityKind.AdvancedHardwareSensors,
            [LiquidFlowRate] = SensorCapabilityKind.AdvancedHardwareSensors,
            [DiskTemperature] = SensorCapabilityKind.AdvancedHardwareSensors,

            [GameFps] = SensorCapabilityKind.GameFpsEtw,
            [GameFrameTimeMs] = SensorCapabilityKind.GameFpsEtw,
            [GameFrameTimeP99Ms] = SensorCapabilityKind.GameFpsEtw
        };

    public static IReadOnlyList<string> GetMetricsForCapability(SensorCapabilityKind kind) =>
        MetricCapabilityMap
            .Where(kv => kv.Value == kind)
            .Select(kv => kv.Key)
            .OrderBy(k => k, StringComparer.Ordinal)
            .ToArray();
}
