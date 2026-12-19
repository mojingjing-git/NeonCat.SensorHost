using NeonCat.Contracts;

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
    public const string CpuUtilizationTotal = "cpu.utilization.total";
    public const string CpuTemperaturePackage = "cpu.temperature.package";
    public const string CpuPowerPackage = "cpu.power.package";
    public const string CpuClockLhm = "cpu.clock.lhm";
    public const string CpuVoltage = "cpu.voltage";
    public const string GpuTemperatureHotspot = "gpu.temperature.hotspot";
    public const string GpuTemperatureCore = "gpu.temperature.core";
    public const string GpuTemperatureMemory = "gpu.temperature.memory";
    public const string GpuFanSpeed = "gpu.fan.speed";
    public const string MotherboardTemperaturePrimary = "motherboard.temperature.primary";
    public const string MotherboardTemperatureVrm = "motherboard.temperature.vrm";
    public const string MotherboardTemperatureChipset = "motherboard.temperature.chipset";
    public const string FanCpuRpm = "fan.cpu.rpm";
    public const string FanCaseRpm = "fan.case.rpm";
    public const string FanAioPumpRpm = "fan.aio.pump.rpm";
    public const string LiquidTemperatureCoolant = "liquid.temperature.coolant";
    public const string LiquidFlowRate = "liquid.flow.rate";
    public const string DiskTemperature = "disk.temperature";
    public const string GameFps = "game.fps";
    public const string GameFrameTimeMs = "game.frametime.ms";
    public const string GameFrameTimeP99Ms = "game.frametime.p99.ms";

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
