using System.Security.Principal;
using DiskInfoToolkit.Enums.Interop;
using LibreHardwareMonitor.Hardware;
using LibreHardwareMonitor.Hardware.Gpu;
using LibreHardwareMonitor.Hardware.Storage;
using NeonCat.Contracts;
using NeonCat.Protocol;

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
    string? AdapterLuid = null,
    string? SensorIdentifier = null,
    string? ParentHardwareIdentifier = null,
    float? MaxValue = null,
    string PowerState = GpuPowerStateProbe.PowerStateD0,
    bool SkippedForSleep = false,
    long? ObservedTimestampMs = null);

public enum ControllerProbeMode
{
    Auto = 0,
    Off = 1,
    On = 2
}

[Flags]
public enum LhmHardwareSubsystems
{
    None = 0,
    Cpu = 1 << 0,
    Gpu = 1 << 1,
    Motherboard = 1 << 2,
    Cooler = 1 << 3,
    Storage = 1 << 4,
    All = Cpu | Gpu | Motherboard | Cooler | Storage
}

/// <summary>
/// Pre-construction gate policy deciding Computer.IsControllerEnabled before LHM opens HID/USB controller groups.
/// </summary>
public static class ControllerProbePolicy
{
    public static ControllerProbeMode ParseMode(string? mode)
    {
        if (string.IsNullOrWhiteSpace(mode))
        {
            return ControllerProbeMode.Auto;
        }

        string trimmed = mode.Trim();
        if (string.Equals(trimmed, "Off", StringComparison.OrdinalIgnoreCase))
        {
            return ControllerProbeMode.Off;
        }

        if (string.Equals(trimmed, "On", StringComparison.OrdinalIgnoreCase))
        {
            return ControllerProbeMode.On;
        }

        return ControllerProbeMode.Auto;
    }

    public static bool ShouldEnableControllers(ControllerProbeMode mode, bool fanOrCoolerMetricsNeeded) => mode switch
    {
        ControllerProbeMode.Off => false,
        ControllerProbeMode.On => true,
        _ => fanOrCoolerMetricsNeeded
    };
}

/// <summary>
/// Runtime polling exclusion filter for USB/HID controller devices (such as DAPLink / CMSIS-DAP debug probes).
/// Matching devices skip hardware.Update() while pre-construction isolation is governed by ControllerProbePolicy.
/// </summary>
public sealed class ControllerDeviceExclusion
{
    public static readonly string[] DefaultPatterns = ["daplink", "cmsis-dap", "0d28"];

    private readonly string[] _patterns;

    public IReadOnlyList<string> Patterns => _patterns;

    public ControllerDeviceExclusion(IEnumerable<string>? patterns = null)
    {
        if (patterns is null)
        {
            _patterns = [.. DefaultPatterns];
            return;
        }

        List<string> clean = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        foreach (string raw in patterns)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            string trimmed = raw.Trim();
            if (seen.Add(trimmed))
            {
                clean.Add(trimmed);
            }
        }

        _patterns = clean.ToArray();
    }

    public bool IsExcluded(string? hardwareIdentifier, string? hardwareName)
    {
        if (_patterns.Length == 0)
        {
            return false;
        }

        if (string.IsNullOrEmpty(hardwareIdentifier) && string.IsNullOrEmpty(hardwareName))
        {
            return false;
        }

        foreach (string pattern in _patterns)
        {
            if (!string.IsNullOrEmpty(hardwareIdentifier) &&
                hardwareIdentifier.Contains(pattern, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (!string.IsNullOrEmpty(hardwareName) &&
                hardwareName.Contains(pattern, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}

/// <summary>
/// Traverses an opened LHM hardware tree and zeroes ValuesTimeWindow on every sensor to prevent 24h history memory growth.
/// </summary>
public sealed class DisableHistoryVisitor : IVisitor
{
    public int DisabledSensorCount { get; private set; }

    public void VisitComputer(IComputer computer)
    {
        computer?.Traverse(this);
    }

    public void VisitHardware(IHardware hardware)
    {
        if (hardware is null)
        {
            return;
        }

        foreach (ISensor sensor in hardware.Sensors)
        {
            VisitSensor(sensor);
        }

        foreach (IHardware sub in hardware.SubHardware)
        {
            sub?.Accept(this);
        }
    }

    public void VisitSensor(ISensor sensor)
    {
        if (sensor is null)
        {
            return;
        }

        try
        {
            if (sensor.ValuesTimeWindow != TimeSpan.Zero)
            {
                sensor.ValuesTimeWindow = TimeSpan.Zero;
            }

            DisabledSensorCount++;
        }
        catch
        {
        }
    }

    public void VisitParameter(IParameter parameter)
    {
    }
}

/// <summary>
/// Lazy-activation warmup helper for Intel integrated GPUs whose Load sensors only appear after an initial Update().
/// </summary>
public static class GpuWarmup
{
    public static bool NeedsWarmUp(IHardware hardware)
    {
        if (hardware is null || hardware.HardwareType != HardwareType.GpuIntel)
        {
            return false;
        }

        if (LhmSensorProvider.InferIsDiscreteGpu(hardware.HardwareType, hardware.Name))
        {
            return false;
        }

        return NeedsWarmUp(hardware.Sensors);
    }

    public static bool NeedsWarmUp(IReadOnlyList<ISensor>? sensors)
    {
        if (sensors is null)
        {
            return true;
        }

        for (int i = 0; i < sensors.Count; i++)
        {
            if (sensors[i].SensorType == SensorType.Load)
            {
                return false;
            }
        }

        return true;
    }

    public static int WarmUpIntelIntegratedGpus(IReadOnlyList<IHardware> hardwareList, DisableHistoryVisitor? historyVisitor = null)
    {
        int warmed = 0;
        if (hardwareList is null)
        {
            return 0;
        }

        foreach (IHardware hw in hardwareList)
        {
            if (!NeedsWarmUp(hw))
            {
                continue;
            }

            try
            {
                hw.Update();
                warmed++;
                if (historyVisitor is not null)
                {
                    hw.Accept(historyVisitor);
                }
            }
            catch
            {
            }
        }

        return warmed;
    }
}

public sealed record LhmPollContext(
    LhmHardwareSubsystems ActiveSubsystems,
    bool AllowWakeDiscreteGpu,
    bool EnableControllers,
    ControllerDeviceExclusion ControllerExclusion,
    bool PolicyAllowsGpu = true,
    bool EnableStorage = false,
    bool ExcludeUsbStorage = true);

public interface ILhmHardwareReader : IDisposable
{
    bool IsOpen { get; }
    void Open();
    void Close();
    IReadOnlyList<RawHardwareSensorReading> UpdateAndReadAll();
}

public interface IAdvancedLhmHardwareReader : ILhmHardwareReader
{
    bool IsControllerEnabled { get; }
    bool IsGpuEnabled => true;
    bool IsStorageEnabled => false;
    int RebuildCount { get; }
    int HistoryDisabledSensorCount { get; }
    int GpuWarmupCount { get; }
    int ConsecutiveUpdateFailureCount { get; }

    IReadOnlyList<RawHardwareSensorReading> UpdateAndReadFiltered(LhmPollContext context, long monotonicTimestampMs);
    IReadOnlyList<SensorCatalogEntry> ReadCatalogEntries(LhmPollContext context, long monotonicTimestampMs);
    void Rebuild(bool controllerEnabled, long monotonicTimestampMs);
    void Rebuild(
        bool controllerEnabled,
        bool policyAllowsGpu,
        bool allowWakeDiscreteGpu,
        bool storageEnabled,
        long monotonicTimestampMs) => Rebuild(controllerEnabled, monotonicTimestampMs);
    bool NeedsSessionRebuild(
        bool controllerEnabled,
        bool policyAllowsGpu,
        bool allowWakeDiscreteGpu,
        bool storageEnabled) => IsControllerEnabled != controllerEnabled;
}

/// <summary>
/// Thin lifecycle seam around LibreHardwareMonitor.Hardware.Computer so pre-construction controller gating,
/// history disabling, slow-scan throttling, GPU sleep guards, warmup, and rebuilds can be tested deterministically.
/// </summary>
public interface ILhmComputerSession : IDisposable
{
    bool IsCpuEnabled { get; set; }
    bool IsMotherboardEnabled { get; set; }
    bool IsControllerEnabled { get; set; }
    bool IsGpuEnabled { get; set; }
    bool IsStorageEnabled { get => false; set { } }
    IReadOnlyList<IHardware> Hardware { get; }

    void Open();
    void Close();
    void Accept(IVisitor visitor);
}

internal sealed class LiveLhmComputerSession : ILhmComputerSession
{
    private readonly Computer _computer = new()
    {
        IsCpuEnabled = true,
        IsMotherboardEnabled = true,
        IsControllerEnabled = false,
        IsGpuEnabled = false,
        IsMemoryEnabled = false,
        IsNetworkEnabled = false,
        IsStorageEnabled = false,
        IsBatteryEnabled = false,
        IsPsuEnabled = false
    };

    public bool IsCpuEnabled
    {
        get => _computer.IsCpuEnabled;
        set => _computer.IsCpuEnabled = value;
    }

    public bool IsMotherboardEnabled
    {
        get => _computer.IsMotherboardEnabled;
        set => _computer.IsMotherboardEnabled = value;
    }

    public bool IsControllerEnabled
    {
        get => _computer.IsControllerEnabled;
        set => _computer.IsControllerEnabled = value;
    }

    public bool IsGpuEnabled
    {
        get => _computer.IsGpuEnabled;
        set => _computer.IsGpuEnabled = value;
    }

    public bool IsStorageEnabled
    {
        get => _computer.IsStorageEnabled;
        set => _computer.IsStorageEnabled = value;
    }

    public IReadOnlyList<IHardware> Hardware =>
        _computer.Hardware as IReadOnlyList<IHardware> ?? _computer.Hardware.ToArray();

    public void Open() => _computer.Open();
    public void Close() => _computer.Close();
    public void Accept(IVisitor visitor) => _computer.Accept(visitor);
    public void Dispose() => _computer.Close();
}

/// <summary>
/// Live LibreHardwareMonitorLib 0.9.6 hardware reader with:
/// - Zeroed sensor ValuesTimeWindow (prevents 24h history retention memory leak)
/// - Pre-construction Computer.IsControllerEnabled gating and runtime controller exclusion
/// - cfgmgr32 DEVPKEY_Device_PowerData D3 sleep guard for discrete GPUs
/// - Intel integrated GPU lazy-activation warmup
/// - Mandatory >= 3000ms slow-scan throttling for Motherboard/SuperIO/EC/Cooler nodes
/// - Subsystem pruning and bounded self-healing rebuild after repeated update exceptions
/// </summary>
public sealed class LibreHardwareMonitorReader : IAdvancedLhmHardwareReader
{
    public const long DefaultSlowScanIntervalMs = 3000;
    public const int DefaultConsecutiveFailureRebuildThreshold = 3;
    public const long DefaultMinAutoRebuildIntervalMs = 5000;

    private readonly Func<ILhmComputerSession> _sessionFactory;
    private readonly IGpuPowerStateProbe _gpuPowerStateProbe;
    private readonly long _slowScanIntervalMs;
    private readonly int _consecutiveFailureRebuildThreshold;
    private readonly long _minAutoRebuildIntervalMs;

    private readonly Dictionary<string, GpuHardwareMetadata> _gpuMetadataCache = new(StringComparer.Ordinal);
    private readonly Dictionary<string, long> _slowScanLastUpdateMs = new(StringComparer.Ordinal);

    private ILhmComputerSession? _session;
    private bool _desiredControllerEnabled;
    private bool _desiredPolicyAllowsGpu = true;
    private bool _desiredAllowWakeDiscreteGpu;
    private bool _desiredStorageEnabled;
    private bool _sessionGpuEnabled;
    private bool _sessionStorageEnabled;
    private int _rebuildCount;
    private int _historyDisabledSensorCount;
    private int _gpuWarmupCount;
    private int _consecutiveUpdateFailureCount;
    private long _lastAutoRebuildMs = long.MinValue;
    private bool _disposed;

    public bool IsOpen { get; private set; }
    public bool IsControllerEnabled { get; private set; }
    public bool IsGpuEnabled => _sessionGpuEnabled;
    public bool IsStorageEnabled => _sessionStorageEnabled;
    public int RebuildCount => Volatile.Read(ref _rebuildCount);
    public int HistoryDisabledSensorCount => Volatile.Read(ref _historyDisabledSensorCount);
    public int GpuWarmupCount => Volatile.Read(ref _gpuWarmupCount);
    public int ConsecutiveUpdateFailureCount => Volatile.Read(ref _consecutiveUpdateFailureCount);

    public LibreHardwareMonitorReader(
        Func<ILhmComputerSession>? sessionFactory = null,
        IGpuPowerStateProbe? gpuPowerStateProbe = null,
        bool initialControllerEnabled = false,
        long slowScanIntervalMs = DefaultSlowScanIntervalMs,
        int consecutiveFailureRebuildThreshold = DefaultConsecutiveFailureRebuildThreshold,
        long minAutoRebuildIntervalMs = DefaultMinAutoRebuildIntervalMs)
    {
        _sessionFactory = sessionFactory ?? (static () => new LiveLhmComputerSession());
        _gpuPowerStateProbe = gpuPowerStateProbe ?? new CfgMgr32GpuPowerStateProbe();
        _desiredControllerEnabled = initialControllerEnabled;
        _slowScanIntervalMs = Math.Max(DefaultSlowScanIntervalMs, slowScanIntervalMs);
        _consecutiveFailureRebuildThreshold = Math.Max(1, consecutiveFailureRebuildThreshold);
        _minAutoRebuildIntervalMs = Math.Max(0, minAutoRebuildIntervalMs);
    }

    public void Open()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (IsOpen)
        {
            return;
        }

        bool gpuEnabled = EvaluateDesiredGpuEnabled(_desiredPolicyAllowsGpu, _desiredAllowWakeDiscreteGpu, out _);
        OpenInternal(_desiredControllerEnabled, gpuEnabled, _desiredStorageEnabled);
    }

    public void Close()
    {
        if (!IsOpen && _session is null)
        {
            return;
        }

        try
        {
            _session?.Close();
            _session?.Dispose();
        }
        finally
        {
            _session = null;
            _gpuMetadataCache.Clear();
            _slowScanLastUpdateMs.Clear();
            _sessionGpuEnabled = false;
            _sessionStorageEnabled = false;
            IsOpen = false;
        }
    }

    public void Rebuild(bool controllerEnabled, long monotonicTimestampMs) =>
        Rebuild(
            controllerEnabled,
            _desiredPolicyAllowsGpu,
            _desiredAllowWakeDiscreteGpu,
            _desiredStorageEnabled,
            monotonicTimestampMs);

    public void Rebuild(
        bool controllerEnabled,
        bool policyAllowsGpu,
        bool allowWakeDiscreteGpu,
        bool storageEnabled,
        long monotonicTimestampMs)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _desiredControllerEnabled = controllerEnabled;
        _desiredPolicyAllowsGpu = policyAllowsGpu;
        _desiredAllowWakeDiscreteGpu = allowWakeDiscreteGpu;
        _desiredStorageEnabled = storageEnabled;

        bool gpuEnabled = EvaluateDesiredGpuEnabled(policyAllowsGpu, allowWakeDiscreteGpu, out _);
        Close();
        OpenInternal(controllerEnabled, gpuEnabled, storageEnabled);
        Interlocked.Increment(ref _rebuildCount);
        _consecutiveUpdateFailureCount = 0;
    }

    public bool NeedsSessionRebuild(
        bool controllerEnabled,
        bool policyAllowsGpu,
        bool allowWakeDiscreteGpu,
        bool storageEnabled) =>
        NeedsSessionRebuild(controllerEnabled, policyAllowsGpu, allowWakeDiscreteGpu, storageEnabled, out _, out _);

    private bool NeedsSessionRebuild(
        bool controllerEnabled,
        bool policyAllowsGpu,
        bool allowWakeDiscreteGpu,
        bool storageEnabled,
        out bool desiredGpuEnabled,
        out IReadOnlyList<SleepingGpuInfo> presentGpus)
    {
        desiredGpuEnabled = EvaluateDesiredGpuEnabled(policyAllowsGpu, allowWakeDiscreteGpu, out presentGpus);
        return IsControllerEnabled != controllerEnabled ||
               _sessionGpuEnabled != desiredGpuEnabled ||
               _sessionStorageEnabled != storageEnabled;
    }

    public IReadOnlyList<RawHardwareSensorReading> UpdateAndReadAll()
    {
        LhmPollContext fullContext = new(
            ActiveSubsystems: LhmHardwareSubsystems.Cpu | LhmHardwareSubsystems.Gpu | LhmHardwareSubsystems.Motherboard | LhmHardwareSubsystems.Cooler,
            AllowWakeDiscreteGpu: false,
            EnableControllers: _desiredControllerEnabled,
            ControllerExclusion: new ControllerDeviceExclusion(),
            PolicyAllowsGpu: true,
            EnableStorage: _desiredStorageEnabled,
            ExcludeUsbStorage: true);
        return UpdateAndReadFiltered(fullContext, Environment.TickCount64);
    }

    public IReadOnlyList<RawHardwareSensorReading> UpdateAndReadFiltered(LhmPollContext context, long monotonicTimestampMs)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(context);

        _desiredControllerEnabled = context.EnableControllers;
        _desiredPolicyAllowsGpu = context.PolicyAllowsGpu;
        _desiredAllowWakeDiscreteGpu = context.AllowWakeDiscreteGpu;
        _desiredStorageEnabled = context.EnableStorage;

        IReadOnlyList<SleepingGpuInfo> presentGpus;
        if (!IsOpen)
        {
            bool desiredGpu = EvaluateDesiredGpuEnabled(context.PolicyAllowsGpu, context.AllowWakeDiscreteGpu, out presentGpus);
            OpenInternal(context.EnableControllers, desiredGpu, context.EnableStorage);
        }
        else if (NeedsSessionRebuild(
                     context.EnableControllers,
                     context.PolicyAllowsGpu,
                     context.AllowWakeDiscreteGpu,
                     context.EnableStorage,
                     out bool desiredGpu,
                     out presentGpus))
        {
            Close();
            OpenInternal(context.EnableControllers, desiredGpu, context.EnableStorage);
            Interlocked.Increment(ref _rebuildCount);
            _consecutiveUpdateFailureCount = 0;
        }

        if (_session is null)
        {
            return Array.Empty<RawHardwareSensorReading>();
        }

        IReadOnlyList<IHardware> rootHardware = _session.Hardware;
        bool hasIntegratedGpu = DetectHasIntegratedGpu(rootHardware) || presentGpus.Any(static g => !g.IsDiscrete);

        List<RawHardwareSensorReading> readings = [];
        List<GpuHardwareMetadata> coveredGpus = [];
        int attemptedUpdates = 0;
        int failedUpdates = 0;

        foreach (IHardware hardware in rootHardware)
        {
            if (hardware is null)
            {
                continue;
            }

            LhmHardwareSubsystems subsystem = ClassifySubsystem(hardware.HardwareType);
            if ((context.ActiveSubsystems & subsystem) == 0)
            {
                continue;
            }

            string hwId = hardware.Identifier?.ToString() ?? hardware.HardwareType.ToString();
            string hwName = hardware.Name ?? hardware.HardwareType.ToString();

            if (IsControllerExclusionTarget(hardware.HardwareType) &&
                context.ControllerExclusion.IsExcluded(hwId, hwName))
            {
                continue;
            }

            if (hardware.HardwareType == HardwareType.Storage &&
                context.ExcludeUsbStorage &&
                IsUsbOrRemovableStorageHardware(hardware, hwId, hwName))
            {
                continue;
            }

            if (LhmSensorProvider.IsGpuHardwareType(hardware.HardwareType))
            {
                CollectGpuHardware(
                    hardware,
                    hwId,
                    hwName,
                    context,
                    hasIntegratedGpu,
                    monotonicTimestampMs,
                    readings,
                    coveredGpus,
                    ref attemptedUpdates,
                    ref failedUpdates);
                continue;
            }

            if (IsSlowScanHardware(hardware.HardwareType))
            {
                bool shouldSlowUpdate = !_slowScanLastUpdateMs.TryGetValue(hwId, out long lastSlowMs) ||
                                        monotonicTimestampMs - lastSlowMs >= _slowScanIntervalMs;

                long observedTs = shouldSlowUpdate ? monotonicTimestampMs : lastSlowMs;
                if (shouldSlowUpdate)
                {
                    int beforeFail = failedUpdates;
                    int beforeAttempt = attemptedUpdates;
                    CollectHardwareRecursive(
                        hardware,
                        parentHwId: null,
                        performUpdate: true,
                        context.ControllerExclusion,
                        observedTs,
                        readings,
                        ref attemptedUpdates,
                        ref failedUpdates);

                    int succeededInSubtree = (attemptedUpdates - beforeAttempt) - (failedUpdates - beforeFail);
                    if (failedUpdates == beforeFail || succeededInSubtree > 0)
                    {
                        _slowScanLastUpdateMs[hwId] = monotonicTimestampMs;
                    }
                }
                else
                {
                    CollectHardwareRecursive(
                        hardware,
                        parentHwId: null,
                        performUpdate: false,
                        context.ControllerExclusion,
                        observedTs,
                        readings,
                        ref attemptedUpdates,
                        ref failedUpdates);
                }

                continue;
            }

            CollectHardwareRecursive(
                hardware,
                parentHwId: null,
                performUpdate: true,
                context.ControllerExclusion,
                monotonicTimestampMs,
                readings,
                ref attemptedUpdates,
                ref failedUpdates);
        }

        if ((context.ActiveSubsystems & LhmHardwareSubsystems.Gpu) != 0 && !context.AllowWakeDiscreteGpu)
        {
            AppendSynthesizedSleepingGpus(presentGpus, coveredGpus, monotonicTimestampMs, readings);
        }

        if (failedUpdates > 0)
        {
            _consecutiveUpdateFailureCount++;
            bool cooldownElapsed = _lastAutoRebuildMs == long.MinValue ||
                                   monotonicTimestampMs - _lastAutoRebuildMs >= _minAutoRebuildIntervalMs;
            if (_consecutiveUpdateFailureCount >= _consecutiveFailureRebuildThreshold && cooldownElapsed)
            {
                _lastAutoRebuildMs = monotonicTimestampMs;
                try
                {
                    Rebuild(
                        context.EnableControllers,
                        context.PolicyAllowsGpu,
                        context.AllowWakeDiscreteGpu,
                        context.EnableStorage,
                        monotonicTimestampMs);
                }
                catch
                {
                    _consecutiveUpdateFailureCount = 0;
                }
            }
        }
        else if (attemptedUpdates > 0)
        {
            _consecutiveUpdateFailureCount = 0;
        }

        return readings;
    }

    public IReadOnlyList<SensorCatalogEntry> ReadCatalogEntries(LhmPollContext context, long monotonicTimestampMs)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(context);

        _desiredControllerEnabled = context.EnableControllers;
        _desiredPolicyAllowsGpu = context.PolicyAllowsGpu;
        _desiredAllowWakeDiscreteGpu = context.AllowWakeDiscreteGpu;
        _desiredStorageEnabled = context.EnableStorage;

        IReadOnlyList<SleepingGpuInfo> presentGpus;
        if (!IsOpen)
        {
            bool desiredGpu = EvaluateDesiredGpuEnabled(context.PolicyAllowsGpu, context.AllowWakeDiscreteGpu, out presentGpus);
            OpenInternal(context.EnableControllers, desiredGpu, context.EnableStorage);
        }
        else if (NeedsSessionRebuild(
                     context.EnableControllers,
                     context.PolicyAllowsGpu,
                     context.AllowWakeDiscreteGpu,
                     context.EnableStorage,
                     out bool desiredGpu,
                     out presentGpus))
        {
            Close();
            OpenInternal(context.EnableControllers, desiredGpu, context.EnableStorage);
            Interlocked.Increment(ref _rebuildCount);
            _consecutiveUpdateFailureCount = 0;
        }

        if (_session is null)
        {
            return Array.Empty<SensorCatalogEntry>();
        }

        IReadOnlyList<IHardware> rootHardware = _session.Hardware;
        bool hasIntegratedGpu = DetectHasIntegratedGpu(rootHardware) || presentGpus.Any(static g => !g.IsDiscrete);
        List<SensorCatalogEntry> entries = [];

        foreach (IHardware hardware in rootHardware)
        {
            if (hardware is null)
            {
                continue;
            }

            if (hardware.HardwareType == HardwareType.Storage && !context.EnableStorage)
            {
                continue;
            }

            string hwId = hardware.Identifier?.ToString() ?? hardware.HardwareType.ToString();
            string hwName = hardware.Name ?? hardware.HardwareType.ToString();

            if (IsControllerExclusionTarget(hardware.HardwareType) &&
                context.ControllerExclusion.IsExcluded(hwId, hwName))
            {
                continue;
            }

            if (hardware.HardwareType == HardwareType.Storage &&
                context.ExcludeUsbStorage &&
                IsUsbOrRemovableStorageHardware(hardware, hwId, hwName))
            {
                continue;
            }

            bool redactValuesForSleepingGpu = false;
            if (LhmSensorProvider.IsGpuHardwareType(hardware.HardwareType))
            {
                GpuHardwareMetadata meta = ResolveGpuMetadata(hardware, hwId);
                string powerState = QueryGpuPowerState(meta);
                bool isDiscrete = LhmSensorProvider.InferIsDiscreteGpu(hardware.HardwareType, hwName);
                redactValuesForSleepingGpu = GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(
                    context.AllowWakeDiscreteGpu,
                    isDiscrete,
                    powerState,
                    hasIntegratedGpu);
            }

            CollectCatalogRecursive(
                hardware,
                parentHwId: null,
                context.ControllerExclusion,
                redactValuesForSleepingGpu,
                entries);
        }

        return entries;
    }

    private bool EvaluateDesiredGpuEnabled(
        bool policyAllowsGpu,
        bool allowWakeDiscreteGpu,
        out IReadOnlyList<SleepingGpuInfo> presentGpus)
    {
        if (!policyAllowsGpu)
        {
            presentGpus = Array.Empty<SleepingGpuInfo>();
            return false;
        }

        presentGpus = InspectPresentGpusSafe();
        if (allowWakeDiscreteGpu)
        {
            return true;
        }

        for (int i = 0; i < presentGpus.Count; i++)
        {
            SleepingGpuInfo gpu = presentGpus[i];
            if (gpu.IsDiscrete && !GpuPowerStateProbe.IsAwakePowerState(gpu.PowerState))
            {
                return false;
            }
        }

        return true;
    }

    private IReadOnlyList<SleepingGpuInfo> InspectPresentGpusSafe()
    {
        try
        {
            return _gpuPowerStateProbe.InspectPresentGpus() ?? Array.Empty<SleepingGpuInfo>();
        }
        catch
        {
            return Array.Empty<SleepingGpuInfo>();
        }
    }

    private void OpenInternal(bool controllerEnabled, bool gpuEnabled, bool storageEnabled)
    {
        ILhmComputerSession session = _sessionFactory();
        try
        {
            session.IsCpuEnabled = true;
            session.IsMotherboardEnabled = true;
            // Pre-construction gates: MUST be configured BEFORE Open() touches NVAPI/ADL, HID/USB controllers, or disk SMART handles.
            session.IsGpuEnabled = gpuEnabled;
            session.IsControllerEnabled = controllerEnabled;
            session.IsStorageEnabled = storageEnabled;

            session.Open();

            DisableHistoryVisitor historyVisitor = new();
            session.Accept(historyVisitor);
            int warmed = GpuWarmup.WarmUpIntelIntegratedGpus(session.Hardware, historyVisitor);

            _session = session;
            _desiredControllerEnabled = controllerEnabled;
            _desiredStorageEnabled = storageEnabled;
            _sessionGpuEnabled = gpuEnabled;
            _sessionStorageEnabled = storageEnabled;
            IsControllerEnabled = controllerEnabled;
            IsOpen = true;
            _gpuMetadataCache.Clear();
            _slowScanLastUpdateMs.Clear();
            Interlocked.Add(ref _historyDisabledSensorCount, historyVisitor.DisabledSensorCount);
            Interlocked.Add(ref _gpuWarmupCount, warmed);
        }
        catch
        {
            try { session.Close(); } catch { }
            try { session.Dispose(); } catch { }
            throw;
        }
    }

    private static void AppendSynthesizedSleepingGpus(
        IReadOnlyList<SleepingGpuInfo> presentGpus,
        IReadOnlyList<GpuHardwareMetadata> coveredGpus,
        long monotonicTimestampMs,
        List<RawHardwareSensorReading> readings)
    {
        int synthIndex = 0;
        for (int i = 0; i < presentGpus.Count; i++)
        {
            SleepingGpuInfo gpu = presentGpus[i];
            if (!gpu.IsDiscrete || GpuPowerStateProbe.IsAwakePowerState(gpu.PowerState))
            {
                continue;
            }

            if (IsGpuAlreadyCovered(gpu, coveredGpus))
            {
                continue;
            }

            HardwareType hwType = InferGpuHardwareType(gpu.VendorId, gpu.Vendor);
            string hwId = BuildSyntheticSleepingGpuHardwareId(gpu, hwType, synthIndex++);
            string hwName = string.IsNullOrWhiteSpace(gpu.DeviceName)
                ? $"{gpu.Vendor} Discrete GPU"
                : gpu.DeviceName;
            string powerState = string.IsNullOrWhiteSpace(gpu.PowerState)
                ? GpuPowerStateProbe.PowerStateD3
                : gpu.PowerState;

            readings.Add(new RawHardwareSensorReading(
                HardwareType: hwType,
                HardwareName: hwName,
                HardwareIdentifier: hwId,
                SensorType: SensorType.Temperature,
                SensorName: "__gpu_sleep_marker__",
                Value: null,
                VendorId: gpu.VendorId,
                DeviceIdHex: gpu.DeviceIdHex,
                PciBus: gpu.PciBus,
                PciDevice: gpu.PciDevice,
                PciFunction: gpu.PciFunction,
                SensorIdentifier: $"{hwId}/sleep",
                ParentHardwareIdentifier: null,
                MaxValue: null,
                PowerState: powerState,
                SkippedForSleep: true,
                ObservedTimestampMs: monotonicTimestampMs));
        }
    }

    private static bool IsGpuAlreadyCovered(SleepingGpuInfo candidate, IReadOnlyList<GpuHardwareMetadata> covered)
    {
        for (int i = 0; i < covered.Count; i++)
        {
            GpuHardwareMetadata existing = covered[i];
            if (!string.IsNullOrWhiteSpace(candidate.PnpInstanceId) &&
                !string.IsNullOrWhiteSpace(existing.NormalizedPnpId) &&
                string.Equals(candidate.PnpInstanceId, existing.NormalizedPnpId, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (candidate.PciBus.HasValue && candidate.PciDevice.HasValue && candidate.PciFunction.HasValue &&
                existing.PciBus == candidate.PciBus &&
                existing.PciDevice == candidate.PciDevice &&
                existing.PciFunction == candidate.PciFunction)
            {
                return true;
            }

            if (candidate.VendorId != 0 && candidate.DeviceIdHex != 0 &&
                existing.VendorId == candidate.VendorId &&
                existing.DeviceIdHex == candidate.DeviceIdHex &&
                !candidate.PciBus.HasValue && !existing.PciBus.HasValue)
            {
                return true;
            }
        }

        return false;
    }

    private static HardwareType InferGpuHardwareType(uint vendorId, string? vendor) => vendorId switch
    {
        0x10DE => HardwareType.GpuNvidia,
        0x1002 => HardwareType.GpuAmd,
        0x8086 => HardwareType.GpuIntel,
        _ when string.Equals(vendor, "AMD", StringComparison.OrdinalIgnoreCase) => HardwareType.GpuAmd,
        _ when string.Equals(vendor, "Intel", StringComparison.OrdinalIgnoreCase) => HardwareType.GpuIntel,
        _ => HardwareType.GpuNvidia
    };

    private static string BuildSyntheticSleepingGpuHardwareId(SleepingGpuInfo gpu, HardwareType hwType, int index)
    {
        string prefix = hwType switch
        {
            HardwareType.GpuAmd => "/gpu-amd-sleeping",
            HardwareType.GpuIntel => "/gpu-intel-sleeping",
            _ => "/gpu-nvidia-sleeping"
        };

        if (gpu.PciBus.HasValue && gpu.PciDevice.HasValue && gpu.PciFunction.HasValue)
        {
            return $"{prefix}/pci-{gpu.PciBus.Value:x2}-{gpu.PciDevice.Value:x2}-{gpu.PciFunction.Value:x}";
        }

        if (!string.IsNullOrWhiteSpace(gpu.PnpInstanceId))
        {
            return $"{prefix}/{gpu.PnpInstanceId}";
        }

        return $"{prefix}/{index}";
    }

    private void CollectGpuHardware(
        IHardware hardware,
        string hwId,
        string hwName,
        LhmPollContext context,
        bool hasIntegratedGpu,
        long monotonicTimestampMs,
        List<RawHardwareSensorReading> readings,
        List<GpuHardwareMetadata> coveredGpus,
        ref int attemptedUpdates,
        ref int failedUpdates)
    {
        GpuHardwareMetadata gpuMeta = ResolveGpuMetadata(hardware, hwId);
        coveredGpus.Add(gpuMeta);
        bool isDiscrete = LhmSensorProvider.InferIsDiscreteGpu(hardware.HardwareType, hwName);
        string powerState = QueryGpuPowerState(gpuMeta);

        if (GpuPowerStateProbe.ShouldSkipDiscreteGpuUpdate(
                context.AllowWakeDiscreteGpu,
                isDiscrete,
                powerState,
                hasIntegratedGpu))
        {
            // Never call hardware.Update() on a sleeping discrete GPU; emit explicit sleeping descriptor marker.
            readings.Add(new RawHardwareSensorReading(
                HardwareType: hardware.HardwareType,
                HardwareName: hwName,
                HardwareIdentifier: hwId,
                SensorType: SensorType.Temperature,
                SensorName: "__gpu_sleep_marker__",
                Value: null,
                VendorId: gpuMeta.VendorId,
                DeviceIdHex: gpuMeta.DeviceIdHex,
                PciBus: gpuMeta.PciBus,
                PciDevice: gpuMeta.PciDevice,
                PciFunction: gpuMeta.PciFunction,
                SensorIdentifier: $"{hwId}/sleep",
                ParentHardwareIdentifier: null,
                MaxValue: null,
                PowerState: powerState,
                SkippedForSleep: true,
                ObservedTimestampMs: monotonicTimestampMs));
            return;
        }

        attemptedUpdates++;
        try
        {
            hardware.Update();
        }
        catch
        {
            failedUpdates++;
            return;
        }

        if (context.AllowWakeDiscreteGpu && GpuPowerStateProbe.IsSleepingPowerState(powerState))
        {
            string refreshedState = QueryGpuPowerState(gpuMeta);
            if (!string.Equals(refreshedState, GpuPowerStateProbe.PowerStateUnknown, StringComparison.OrdinalIgnoreCase))
            {
                powerState = refreshedState;
            }
            else
            {
                powerState = GpuPowerStateProbe.PowerStateD0;
            }
        }
        else if (string.Equals(powerState, GpuPowerStateProbe.PowerStateUnknown, StringComparison.OrdinalIgnoreCase))
        {
            powerState = GpuPowerStateProbe.PowerStateD0;
        }

        foreach (ISensor sensor in hardware.Sensors)
        {
            EnsureSensorHistoryDisabled(sensor);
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
                PciFunction: gpuMeta.PciFunction,
                SensorIdentifier: sensor.Identifier?.ToString(),
                ParentHardwareIdentifier: null,
                MaxValue: sensor.Max,
                PowerState: powerState,
                SkippedForSleep: false,
                ObservedTimestampMs: monotonicTimestampMs));
        }

        foreach (IHardware sub in hardware.SubHardware)
        {
            CollectHardwareRecursive(
                sub,
                parentHwId: hwId,
                performUpdate: true,
                context.ControllerExclusion,
                monotonicTimestampMs,
                readings,
                ref attemptedUpdates,
                ref failedUpdates);
        }
    }

    private void CollectHardwareRecursive(
        IHardware hardware,
        string? parentHwId,
        bool performUpdate,
        ControllerDeviceExclusion exclusion,
        long observedTimestampMs,
        List<RawHardwareSensorReading> readings,
        ref int attemptedUpdates,
        ref int failedUpdates)
    {
        if (hardware is null)
        {
            return;
        }

        string hwId = hardware.Identifier?.ToString() ?? hardware.HardwareType.ToString();
        string hwName = hardware.Name ?? hardware.HardwareType.ToString();

        if (IsControllerExclusionTarget(hardware.HardwareType) && exclusion.IsExcluded(hwId, hwName))
        {
            return;
        }

        if (performUpdate)
        {
            attemptedUpdates++;
            try
            {
                hardware.Update();
            }
            catch
            {
                failedUpdates++;
                return;
            }
        }

        foreach (ISensor sensor in hardware.Sensors)
        {
            EnsureSensorHistoryDisabled(sensor);
            readings.Add(new RawHardwareSensorReading(
                HardwareType: hardware.HardwareType,
                HardwareName: hwName,
                HardwareIdentifier: hwId,
                SensorType: sensor.SensorType,
                SensorName: sensor.Name ?? string.Empty,
                Value: sensor.Value,
                SensorIdentifier: sensor.Identifier?.ToString(),
                ParentHardwareIdentifier: parentHwId,
                MaxValue: sensor.Max,
                PowerState: GpuPowerStateProbe.PowerStateD0,
                SkippedForSleep: false,
                ObservedTimestampMs: observedTimestampMs));
        }

        foreach (IHardware sub in hardware.SubHardware)
        {
            CollectHardwareRecursive(
                sub,
                parentHwId: hwId,
                performUpdate,
                exclusion,
                observedTimestampMs,
                readings,
                ref attemptedUpdates,
                ref failedUpdates);
        }
    }

    private static void CollectCatalogRecursive(
        IHardware hardware,
        string? parentHwId,
        ControllerDeviceExclusion exclusion,
        bool redactValuesForSleepingGpu,
        List<SensorCatalogEntry> entries)
    {
        if (hardware is null)
        {
            return;
        }

        string hwId = hardware.Identifier?.ToString() ?? hardware.HardwareType.ToString();
        string hwName = hardware.Name ?? hardware.HardwareType.ToString();

        if (IsControllerExclusionTarget(hardware.HardwareType) && exclusion.IsExcluded(hwId, hwName))
        {
            return;
        }

        foreach (ISensor sensor in hardware.Sensors)
        {
            string sensorName = sensor.Name ?? string.Empty;
            string sensorId = sensor.Identifier?.ToString()
                ?? $"{hwId}/{sensor.SensorType.ToString().ToLowerInvariant()}/{sensorName}";

            entries.Add(new SensorCatalogEntry(
                HardwareId: hwId,
                ParentHardwareId: parentHwId,
                HardwareName: hwName,
                HardwareType: hardware.HardwareType.ToString(),
                SensorId: sensorId,
                SensorName: sensorName,
                SensorType: sensor.SensorType.ToString(),
                Value: redactValuesForSleepingGpu ? null : SanitizeFinite(sensor.Value),
                MaxValue: redactValuesForSleepingGpu ? null : SanitizeFinite(sensor.Max),
                Unit: InferSensorTypeUnit(sensor.SensorType)));
        }

        foreach (IHardware sub in hardware.SubHardware)
        {
            CollectCatalogRecursive(
                sub,
                parentHwId: hwId,
                exclusion,
                redactValuesForSleepingGpu,
                entries);
        }
    }

    private static void EnsureSensorHistoryDisabled(ISensor sensor)
    {
        try
        {
            if (sensor.ValuesTimeWindow != TimeSpan.Zero)
            {
                sensor.ValuesTimeWindow = TimeSpan.Zero;
            }
        }
        catch
        {
        }
    }

    private static bool DetectHasIntegratedGpu(IReadOnlyList<IHardware> rootHardware)
    {
        foreach (IHardware hw in rootHardware)
        {
            if (hw is not null &&
                LhmSensorProvider.IsGpuHardwareType(hw.HardwareType) &&
                !LhmSensorProvider.InferIsDiscreteGpu(hw.HardwareType, hw.Name))
            {
                return true;
            }
        }

        return false;
    }

    private string QueryGpuPowerState(GpuHardwareMetadata gpuMeta)
    {
        if (!string.IsNullOrWhiteSpace(gpuMeta.NormalizedPnpId))
        {
            string direct = _gpuPowerStateProbe.QueryPowerState(gpuMeta.NormalizedPnpId);
            if (!string.Equals(direct, GpuPowerStateProbe.PowerStateUnknown, StringComparison.OrdinalIgnoreCase))
            {
                return direct;
            }
        }

        if (gpuMeta.VendorId != 0)
        {
            return _gpuPowerStateProbe.QueryPowerStateByPciIdentity(
                gpuMeta.VendorId,
                gpuMeta.DeviceIdHex,
                gpuMeta.PciBus,
                gpuMeta.PciDevice,
                gpuMeta.PciFunction);
        }

        return GpuPowerStateProbe.PowerStateUnknown;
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

        string? rawDeviceId = ResolveGpuRawDeviceId(hardware);
        string? normalizedPnp = GpuPowerStateProbe.NormalizePnpInstanceId(rawDeviceId);
        (uint ven, uint dev) = GpuPowerStateProbe.ParsePciVenDev(normalizedPnp ?? rawDeviceId ?? string.Empty);
        if (ven == 0)
        {
            ven = LhmSensorProvider.InferVendorId(hardware.HardwareType);
        }

        int? pciBus = null;
        int? pciDevice = null;
        int? pciFunction = null;
        if (!string.IsNullOrWhiteSpace(normalizedPnp))
        {
            CfgMgr32GpuPowerStateProbe.TryReadPnpPciBdf(normalizedPnp, out pciBus, out pciDevice, out pciFunction);
        }

        var meta = new GpuHardwareMetadata(normalizedPnp, ven, dev, pciBus, pciDevice, pciFunction);
        _gpuMetadataCache[hwId] = meta;
        return meta;
    }

    private static string? ResolveGpuRawDeviceId(IHardware hardware)
    {
        if (hardware is GenericGpu genericGpu && !string.IsNullOrWhiteSpace(genericGpu.DeviceId))
        {
            return genericGpu.DeviceId;
        }

        if (hardware.Properties is not null &&
            hardware.Properties.TryGetValue("DeviceId", out string? propDeviceId) &&
            !string.IsNullOrWhiteSpace(propDeviceId))
        {
            return propDeviceId;
        }

        return null;
    }

    public static LhmHardwareSubsystems ClassifySubsystem(HardwareType hwType) => hwType switch
    {
        HardwareType.Cpu => LhmHardwareSubsystems.Cpu,
        HardwareType.GpuNvidia or HardwareType.GpuAmd or HardwareType.GpuIntel => LhmHardwareSubsystems.Gpu,
        HardwareType.Motherboard or HardwareType.SuperIO or HardwareType.EmbeddedController => LhmHardwareSubsystems.Motherboard,
        HardwareType.Cooler or HardwareType.PowerMonitor or HardwareType.Psu => LhmHardwareSubsystems.Cooler,
        HardwareType.Storage => LhmHardwareSubsystems.Storage,
        _ => LhmHardwareSubsystems.None
    };

    public static bool IsSlowScanHardware(HardwareType hwType) => hwType is
        HardwareType.Motherboard or
        HardwareType.SuperIO or
        HardwareType.EmbeddedController or
        HardwareType.Cooler or
        HardwareType.PowerMonitor or
        HardwareType.Psu or
        HardwareType.Storage;

    public static bool IsUsbOrRemovableStorageHardware(IHardware hardware, string? hwId = null, string? hwName = null)
    {
        if (hardware is null || hardware.HardwareType != HardwareType.Storage)
        {
            return false;
        }

        if (hardware is StorageDevice storageDevice && storageDevice.Storage is not null)
        {
            if (storageDevice.Storage.IsRemoveableMedia ||
                storageDevice.Storage.BusType is StorageBusType.BusTypeUsb
                    or StorageBusType.BusTypeSd
                    or StorageBusType.BusTypeMmc
                    or StorageBusType.BusType1394)
            {
                return true;
            }

            string? storageDevId = storageDevice.Storage.DeviceID;
            if (!string.IsNullOrWhiteSpace(storageDevId) &&
                (storageDevId.Contains(@"USBSTOR\", StringComparison.OrdinalIgnoreCase) ||
                 storageDevId.Contains(@"USB\", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }

        if (hardware.Properties is not null)
        {
            if (hardware.Properties.TryGetValue("IsRemovable", out string? removableProp) &&
                string.Equals(removableProp?.Trim(), "true", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (hardware.Properties.TryGetValue("BusType", out string? busTypeProp) &&
                !string.IsNullOrWhiteSpace(busTypeProp))
            {
                string bt = busTypeProp.Trim();
                if (string.Equals(bt, "USB", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(bt, "BusTypeUsb", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(bt, "SD", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(bt, "MMC", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(bt, "7", StringComparison.Ordinal))
                {
                    return true;
                }
            }

            if (hardware.Properties.TryGetValue("DeviceId", out string? propDeviceId) &&
                !string.IsNullOrWhiteSpace(propDeviceId) &&
                (propDeviceId.Contains("USBSTOR", StringComparison.OrdinalIgnoreCase) ||
                 propDeviceId.Contains(@"USB\", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }

        string effectiveId = hwId ?? hardware.Identifier?.ToString() ?? string.Empty;
        if (effectiveId.Contains("/usb/", StringComparison.OrdinalIgnoreCase) ||
            effectiveId.Contains("usbstor", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string effectiveName = hwName ?? hardware.Name ?? string.Empty;
        return effectiveName.Contains("USB", StringComparison.OrdinalIgnoreCase) ||
               effectiveName.Contains("Removable", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsControllerExclusionTarget(HardwareType hwType) => hwType is
        HardwareType.Cooler or
        HardwareType.EmbeddedController or
        HardwareType.PowerMonitor or
        HardwareType.Psu or
        HardwareType.SuperIO or
        HardwareType.Motherboard;

    internal static string? NormalizePnpInstanceId(string? rawDeviceId) =>
        GpuPowerStateProbe.NormalizePnpInstanceId(rawDeviceId);

    internal static (uint VendorId, uint DeviceIdHex) ParsePciVenDev(string pnpId) =>
        GpuPowerStateProbe.ParsePciVenDev(pnpId);

    internal static double? SanitizeFinite(float? value) =>
        value.HasValue && float.IsFinite(value.Value) ? Math.Round((double)value.Value, 3) : null;

    internal static string InferSensorTypeUnit(SensorType sensorType) => sensorType switch
    {
        SensorType.Voltage => "V",
        SensorType.Current => "A",
        SensorType.Power => "W",
        SensorType.Clock => "MHz",
        SensorType.Temperature => "C",
        SensorType.Load => "%",
        SensorType.Frequency => "Hz",
        SensorType.Fan => "RPM",
        SensorType.Flow => "L/h",
        SensorType.Control => "%",
        SensorType.Level => "%",
        SensorType.Data => "GB",
        SensorType.SmallData => "MB",
        SensorType.Throughput => "B/s",
        SensorType.TimeSpan => "s",
        SensorType.Timing => "ns",
        SensorType.Energy => "mWh",
        SensorType.Noise => "dBA",
        SensorType.Conductivity => "uS/cm",
        SensorType.Humidity => "%",
        _ => string.Empty
    };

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
        string? NormalizedPnpId,
        uint VendorId,
        uint DeviceIdHex,
        int? PciBus,
        int? PciDevice,
        int? PciFunction);
}

/// <summary>
/// Clean wrapper around LibreHardwareMonitorLib 0.9.6 mapping CPU package temperature/power/clock/voltage,
/// motherboard temperatures, case/AIO fans, liquid cooling sensors, and GPU temperatures into
/// NeonCat.Contracts.MetricSample with explicit Unavailable/SkippedSleepingDevice semantics.
/// </summary>
public sealed class LhmSensorProvider : ISensorProvider
{
    private const string ProviderSource = "NeonCat.SensorHost.Lhm";
    public const float AutoMotherboardSafeMinC = 15.0f;
    public const float AutoMotherboardSafeMaxC = 68.0f;
    public const float AutoMotherboardHardMaxC = 95.0f;
    public const float ManualMotherboardHardMaxC = 150.0f;
    public const float MinActiveFanRpm = 200.0f;
    public const float HighSpeedPumpHeuristicRpm = 3000.0f;
    public const double MinActiveCpuCoreClockMhz = 400.0;
    public const int ConsecutiveReadFailureRebuildThreshold = 3;

    private static readonly string[] SupportedMetrics =
    [
        SensorMetricCatalog.CpuTemperaturePackage,
        SensorMetricCatalog.CpuPowerPackage,
        SensorMetricCatalog.CpuClockLhm,
        SensorMetricCatalog.CpuVoltage,
        SensorMetricCatalog.GpuTemperatureHotspot,
        SensorMetricCatalog.GpuTemperatureCore,
        SensorMetricCatalog.GpuTemperatureMemory,
        SensorMetricCatalog.GpuFanSpeed,
        SensorMetricCatalog.MotherboardTemperaturePrimary,
        SensorMetricCatalog.MotherboardTemperatureVrm,
        SensorMetricCatalog.MotherboardTemperatureChipset,
        SensorMetricCatalog.FanCpuRpm,
        SensorMetricCatalog.FanCaseRpm,
        SensorMetricCatalog.FanAioPumpRpm,
        SensorMetricCatalog.LiquidTemperatureCoolant,
        SensorMetricCatalog.LiquidFlowRate,
        SensorMetricCatalog.DiskTemperature
    ];

    private readonly PawnIoDetector _pawnIoDetector;
    private readonly ILhmHardwareReader _reader;
    private readonly Func<bool> _hasElevatedDriverPrivilege;
    private readonly CpuVoltageResolver _voltageResolver = new();
    private readonly object _sync = new();

    private SensorProbePolicyDto _probePolicy = new();
    private ControllerProbeMode _controllerProbeMode = ControllerProbeMode.Auto;
    private ControllerDeviceExclusion _controllerExclusion = new();
    private bool _controllerRequestedInAuto;
    private bool _cpuVoltageNeedsMotherboardSlowScan = true;

    private bool _idleSleeping;
    private bool _powerSuspended;
    private bool _wasOpenBeforeSuspend;
    private bool _disposed;
    private int _pollCount;
    private int _consecutiveReadFailures;
    private int _providerRebuildCount;
    private long _voltageGeneration;
    private long _catalogVersion = 1;
    private long _lastMaxSampleAgeMs;
    private IReadOnlyList<SensorCatalogEntry> _cachedCatalog = Array.Empty<SensorCatalogEntry>();
    private long _cachedCatalogVersion = -1;
    private PawnIoDetectionResult _lastPawnIoStatus;

    public SensorCapabilityKind CapabilityKind => SensorCapabilityKind.AdvancedHardwareSensors;
    public IReadOnlyList<string> SupportedMetricIds => SupportedMetrics;
    public int PollCount => Volatile.Read(ref _pollCount);
    public bool IsIdleSleeping => Volatile.Read(ref _idleSleeping);
    public bool IsPowerSuspended => Volatile.Read(ref _powerSuspended);
    public long CatalogVersion => Volatile.Read(ref _catalogVersion);
    public long LastMaxSampleAgeMs => Volatile.Read(ref _lastMaxSampleAgeMs);
    public bool CpuVoltageNeedsMotherboardSlowScan => Volatile.Read(ref _cpuVoltageNeedsMotherboardSlowScan);

    public bool IsControllerEnabled =>
        _reader is IAdvancedLhmHardwareReader advanced && advanced.IsControllerEnabled;

    public bool IsGpuEnabled =>
        _reader is not IAdvancedLhmHardwareReader advanced || advanced.IsGpuEnabled;

    public bool IsStorageEnabled =>
        _reader is IAdvancedLhmHardwareReader advanced && advanced.IsStorageEnabled;

    public int RebuildCount =>
        _reader is IAdvancedLhmHardwareReader advanced ? advanced.RebuildCount : Volatile.Read(ref _providerRebuildCount);

    public PawnIoDetectionResult LatestPawnIoStatus
    {
        get
        {
            lock (_sync)
            {
                return _lastPawnIoStatus;
            }
        }
    }

    public SensorProbePolicyDto CurrentProbePolicy
    {
        get
        {
            lock (_sync)
            {
                return _probePolicy;
            }
        }
    }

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
                return _lastPawnIoStatus.StatusCode;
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

    public void ApplyProbePolicy(SensorProbePolicyDto? policy)
    {
        if (policy is null)
        {
            return;
        }

        lock (_sync)
        {
            ControllerProbeMode nextMode = ControllerProbePolicy.ParseMode(policy.ControllerProbeMode);
            bool modeChanged = nextMode != _controllerProbeMode;
            bool activeSubsystemsChanged = !SequenceEqualsOrdinalIgnoreCase(_probePolicy.ActiveSubsystems, policy.ActiveSubsystems);
            bool allowWakeChanged = _probePolicy.AllowWakeDiscreteGpu != policy.AllowWakeDiscreteGpu;
            bool diskModeChanged = !string.Equals(
                NormalizeDiskProbeMode(_probePolicy.DiskProbeMode),
                NormalizeDiskProbeMode(policy.DiskProbeMode),
                StringComparison.OrdinalIgnoreCase);
            bool excludeUsbChanged = _probePolicy.ExcludeUsbStorage != policy.ExcludeUsbStorage;
            bool preferredVoltageChanged = !string.Equals(
                GetPreferredSensorId(_probePolicy.PreferredSensors, SensorMetricCatalog.CpuVoltage),
                GetPreferredSensorId(policy.PreferredSensors, SensorMetricCatalog.CpuVoltage),
                StringComparison.OrdinalIgnoreCase);

            _probePolicy = policy;
            _controllerProbeMode = nextMode;
            _controllerExclusion = new ControllerDeviceExclusion(policy.ControllerExclusions);

            if (policy.ActiveSubsystems is not null)
            {
                LhmHardwareSubsystems explicitSubsystems = ParseActiveSubsystems(policy.ActiveSubsystems);
                _controllerRequestedInAuto = (explicitSubsystems & LhmHardwareSubsystems.Cooler) != 0;
            }

            if (preferredVoltageChanged)
            {
                _voltageResolver.Reset();
                _cpuVoltageNeedsMotherboardSlowScan = true;
            }

            if (_reader is IAdvancedLhmHardwareReader advanced &&
                advanced.IsOpen &&
                (modeChanged || activeSubsystemsChanged || allowWakeChanged || diskModeChanged))
            {
                bool targetControllers = ControllerProbePolicy.ShouldEnableControllers(_controllerProbeMode, _controllerRequestedInAuto);
                bool targetPolicyAllowsGpu = ResolvePolicyAllowsGpu(_probePolicy.ActiveSubsystems);
                bool targetStorage = ShouldEnableStorage(_probePolicy);
                if (advanced.NeedsSessionRebuild(
                        targetControllers,
                        targetPolicyAllowsGpu,
                        _probePolicy.AllowWakeDiscreteGpu,
                        targetStorage))
                {
                    advanced.Rebuild(
                        targetControllers,
                        targetPolicyAllowsGpu,
                        _probePolicy.AllowWakeDiscreteGpu,
                        targetStorage,
                        Environment.TickCount64);
                    _voltageResolver.Reset();
                    InvalidateCatalogAndBumpVersionLocked();
                }
                else if (excludeUsbChanged)
                {
                    InvalidateCatalogLocked();
                }
            }
            else if (modeChanged || activeSubsystemsChanged || allowWakeChanged || diskModeChanged || excludeUsbChanged)
            {
                InvalidateCatalogLocked();
            }
        }
    }

    public long RequestRescan(long monotonicTimestampMs)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        lock (_sync)
        {
            _voltageResolver.Reset();
            _consecutiveReadFailures = 0;

            if (!_powerSuspended && !_idleSleeping)
            {
                bool enableControllers = ControllerProbePolicy.ShouldEnableControllers(_controllerProbeMode, _controllerRequestedInAuto);
                bool policyAllowsGpu = ResolvePolicyAllowsGpu(_probePolicy.ActiveSubsystems);
                bool enableStorage = ShouldEnableStorage(_probePolicy);
                if (_reader is IAdvancedLhmHardwareReader advanced)
                {
                    advanced.Rebuild(
                        enableControllers,
                        policyAllowsGpu,
                        _probePolicy.AllowWakeDiscreteGpu,
                        enableStorage,
                        monotonicTimestampMs);
                }
                else
                {
                    _reader.Close();
                    _reader.Open();
                    Interlocked.Increment(ref _providerRebuildCount);
                }
            }
            else
            {
                _reader.Close();
            }

            InvalidateCatalogAndBumpVersionLocked();
            return _catalogVersion;
        }
    }

    public (long CatalogVersion, IReadOnlyList<SensorCatalogEntry> Entries) GetCatalogSnapshot(long monotonicTimestampMs)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        lock (_sync)
        {
            _lastPawnIoStatus = _pawnIoDetector.Detect();
            if (!_lastPawnIoStatus.DriverInstalled || _powerSuspended)
            {
                return (_catalogVersion, Array.Empty<SensorCatalogEntry>());
            }

            if (_cachedCatalogVersion == _catalogVersion && _cachedCatalog.Count > 0)
            {
                return (_catalogVersion, _cachedCatalog);
            }

            IReadOnlyList<SensorCatalogEntry> entries;
            if (_reader is IAdvancedLhmHardwareReader advanced)
            {
                bool enableControllers = ControllerProbePolicy.ShouldEnableControllers(_controllerProbeMode, _controllerRequestedInAuto);
                bool policyAllowsGpu = ResolvePolicyAllowsGpu(_probePolicy.ActiveSubsystems);
                bool enableStorage = ShouldEnableStorage(_probePolicy);
                LhmPollContext ctx = new(
                    ActiveSubsystems: LhmHardwareSubsystems.All,
                    AllowWakeDiscreteGpu: _probePolicy.AllowWakeDiscreteGpu,
                    EnableControllers: enableControllers,
                    ControllerExclusion: _controllerExclusion,
                    PolicyAllowsGpu: policyAllowsGpu,
                    EnableStorage: enableStorage,
                    ExcludeUsbStorage: _probePolicy.ExcludeUsbStorage);
                entries = advanced.ReadCatalogEntries(ctx, monotonicTimestampMs);
            }
            else
            {
                IReadOnlyList<RawHardwareSensorReading> readings = _reader.UpdateAndReadAll();
                entries = ConvertReadingsToCatalog(readings);
            }

            _cachedCatalog = entries;
            _cachedCatalogVersion = _catalogVersion;
            return (_catalogVersion, _cachedCatalog);
        }
    }

    public void OnSystemPowerSuspend()
    {
        lock (_sync)
        {
            _wasOpenBeforeSuspend = _reader.IsOpen;
            _powerSuspended = true;
            _reader.Close();
            _voltageResolver.Reset();
        }
    }

    public void OnSystemPowerResumeRebuild(long monotonicTimestampMs)
    {
        if (_disposed)
        {
            return;
        }

        lock (_sync)
        {
            bool shouldRebuildNow = _wasOpenBeforeSuspend && !_idleSleeping;
            _powerSuspended = false;
            _wasOpenBeforeSuspend = false;
            _consecutiveReadFailures = 0;
            _voltageResolver.Reset();

            if (shouldRebuildNow)
            {
                bool enableControllers = ControllerProbePolicy.ShouldEnableControllers(_controllerProbeMode, _controllerRequestedInAuto);
                bool policyAllowsGpu = ResolvePolicyAllowsGpu(_probePolicy.ActiveSubsystems);
                bool enableStorage = ShouldEnableStorage(_probePolicy);
                try
                {
                    if (_reader is IAdvancedLhmHardwareReader advanced)
                    {
                        advanced.Rebuild(
                            enableControllers,
                            policyAllowsGpu,
                            _probePolicy.AllowWakeDiscreteGpu,
                            enableStorage,
                            monotonicTimestampMs);
                    }
                    else
                    {
                        _reader.Close();
                        _reader.Open();
                        Interlocked.Increment(ref _providerRebuildCount);
                    }
                }
                catch
                {
                    _reader.Close();
                }
            }

            InvalidateCatalogAndBumpVersionLocked();
        }
    }

    public void EnterIdleSleep()
    {
        lock (_sync)
        {
            _idleSleeping = true;
            _controllerRequestedInAuto = false;
            _reader.Close();
            _voltageResolver.Reset();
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
                        PawnIoDetector.StatusCodeNotInstalled));
                }

                return new ProviderSampleSnapshot(Array.Empty<DeviceDescriptor>(), unavailable);
            }

            if (_powerSuspended)
            {
                return BuildUnavailableSnapshot(requestedMetricIds, monotonicTimestampMs, "SYSTEM_POWER_SUSPENDED");
            }

            if (_idleSleeping)
            {
                _idleSleeping = false;
            }

            bool metricNeedsFanOrCooler = RequestsFanOrCoolerMetrics(requestedMetricIds);
            if (_probePolicy.ActiveSubsystems is null && metricNeedsFanOrCooler)
            {
                _controllerRequestedInAuto = true;
            }

            bool voltageRequested = requestedMetricIds.Contains(SensorMetricCatalog.CpuVoltage, StringComparer.Ordinal);
            string? preferredVoltageId = GetPreferredSensorId(_probePolicy.PreferredSensors, SensorMetricCatalog.CpuVoltage);
            if (voltageRequested && !string.IsNullOrWhiteSpace(preferredVoltageId) &&
                CpuVoltageResolver.NeedsMotherboardSlowScan(null, preferredVoltageId))
            {
                _cpuVoltageNeedsMotherboardSlowScan = true;
            }

            LhmHardwareSubsystems activeSubsystems = ResolveEffectiveSubsystems(
                requestedMetricIds,
                _probePolicy.ActiveSubsystems,
                voltageRequested && _cpuVoltageNeedsMotherboardSlowScan,
                _probePolicy.PreferredSensors);

            bool policyAllowsGpu = ResolvePolicyAllowsGpu(_probePolicy.ActiveSubsystems);
            bool enableStorage = ShouldEnableStorage(_probePolicy);
            if (enableStorage)
            {
                activeSubsystems |= LhmHardwareSubsystems.Storage;
            }
            else
            {
                activeSubsystems &= ~LhmHardwareSubsystems.Storage;
            }

            bool enableControllers = ControllerProbePolicy.ShouldEnableControllers(
                _controllerProbeMode,
                _controllerRequestedInAuto || metricNeedsFanOrCooler);

            IReadOnlyList<RawHardwareSensorReading> rawReadings;
            try
            {
                Interlocked.Increment(ref _pollCount);
                if (_reader is IAdvancedLhmHardwareReader advanced)
                {
                    int rebuildsBefore = advanced.RebuildCount;
                    LhmPollContext ctx = new(
                        ActiveSubsystems: activeSubsystems,
                        AllowWakeDiscreteGpu: _probePolicy.AllowWakeDiscreteGpu,
                        EnableControllers: enableControllers,
                        ControllerExclusion: _controllerExclusion,
                        PolicyAllowsGpu: policyAllowsGpu,
                        EnableStorage: enableStorage,
                        ExcludeUsbStorage: _probePolicy.ExcludeUsbStorage);

                    rawReadings = advanced.UpdateAndReadFiltered(ctx, monotonicTimestampMs);
                    if (advanced.RebuildCount != rebuildsBefore)
                    {
                        _voltageResolver.Reset();
                        InvalidateCatalogAndBumpVersionLocked();
                    }
                    else
                    {
                        InvalidateCatalogLocked();
                    }
                }
                else
                {
                    rawReadings = _reader.UpdateAndReadAll();
                    _cachedCatalog = ConvertReadingsToCatalog(rawReadings);
                    _cachedCatalogVersion = _catalogVersion;
                }

                _consecutiveReadFailures = 0;
            }
            catch (UnauthorizedAccessException)
            {
                return BuildUnavailableSnapshot(requestedMetricIds, monotonicTimestampMs, "ELEVATION_OR_DRIVER_ACCESS_REQUIRED");
            }
            catch (Exception)
            {
                _consecutiveReadFailures++;
                if (_consecutiveReadFailures >= ConsecutiveReadFailureRebuildThreshold)
                {
                    _consecutiveReadFailures = 0;
                    try
                    {
                        if (_reader is IAdvancedLhmHardwareReader advanced)
                        {
                            advanced.Rebuild(
                                enableControllers,
                                policyAllowsGpu,
                                _probePolicy.AllowWakeDiscreteGpu,
                                enableStorage,
                                monotonicTimestampMs);
                        }
                        else
                        {
                            _reader.Close();
                            Interlocked.Increment(ref _providerRebuildCount);
                        }
                        _voltageResolver.Reset();
                        InvalidateCatalogAndBumpVersionLocked();
                    }
                    catch
                    {
                    }
                }

                return BuildUnavailableSnapshot(requestedMetricIds, monotonicTimestampMs, "LHM_HARDWARE_POLL_ERROR");
            }

            UpdateSampleAgeStats(rawReadings, monotonicTimestampMs);

            List<LhmGpuGroup> gpuGroups = GroupGpuReadings(rawReadings, _probePolicy.AllowWakeDiscreteGpu);
            List<DeviceDescriptor> devices = BuildDeviceDescriptors(rawReadings, gpuGroups);
            List<MetricSample> samples = new(requestedMetricIds.Count + Math.Max(0, gpuGroups.Count - 1));
            bool hasPrivilege = _hasElevatedDriverPrivilege();

            FanResolution? resolvedFans = null;
            if (RequestsFanMetrics(requestedMetricIds))
            {
                resolvedFans = ResolveFans(rawReadings, _probePolicy.PreferredSensors);
            }

            foreach (string metricId in requestedMetricIds)
            {
                ResolveMetricsInto(
                    metricId,
                    rawReadings,
                    gpuGroups,
                    resolvedFans,
                    monotonicTimestampMs,
                    hasPrivilege,
                    samples);
            }

            return new ProviderSampleSnapshot(devices, samples);
        }
    }

    private void UpdateSampleAgeStats(IReadOnlyList<RawHardwareSensorReading> rawReadings, long nowMs)
    {
        long maxAge = 0;
        for (int i = 0; i < rawReadings.Count; i++)
        {
            long? obs = rawReadings[i].ObservedTimestampMs;
            if (obs.HasValue)
            {
                long age = Math.Max(0, nowMs - obs.Value);
                if (age > maxAge)
                {
                    maxAge = age;
                }
            }
        }

        Volatile.Write(ref _lastMaxSampleAgeMs, maxAge);
    }

    private void InvalidateCatalogLocked()
    {
        _cachedCatalogVersion = -1;
    }

    private void InvalidateCatalogAndBumpVersionLocked()
    {
        Interlocked.Increment(ref _catalogVersion);
        _cachedCatalogVersion = -1;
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

    private void ResolveMetricsInto(
        string metricId,
        IReadOnlyList<RawHardwareSensorReading> rawReadings,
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
                    rawReadings,
                    gpuGroups,
                    monotonicTimestampMs,
                    hasElevatedPrivilege,
                    output);
                return;

            default:
                output.Add(ResolveNonGpuMetric(metricId, rawReadings, resolvedFans, monotonicTimestampMs, hasElevatedPrivilege));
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
            output.Add(MapReading(
                metricId, "lhm-gpu:0", "C", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: true,
                reading: null));
            return;
        }

        string? preferredId = GetPreferredSensorId(_probePolicy.PreferredSensors, preferredSensorKeys);

        foreach (LhmGpuGroup gpu in gpuGroups)
        {
            if (gpu.SkippedForSleep)
            {
                output.Add(CreateUnavailableSample(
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
                if (manual is not null && IsValidReadingValue(manual.Value, requirePositiveValue: true))
                {
                    reading = manual;
                }
            }

            reading ??= FindBestSensor(
                gpu.Readings,
                static r => r.SensorType == SensorType.Temperature && !r.SkippedForSleep,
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
                if (chosen is not null && IsValidReadingValue(chosen.Value, requirePositiveValue: false) && chosen.Value!.Value >= 0.0f)
                {
                    fallbackPreferred = chosen;
                }
            }

            output.Add(MapReading(
                metricId, "lhm-gpu:0", "RPM", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: false,
                reading: fallbackPreferred));
            return;
        }

        foreach (LhmGpuGroup gpu in gpuGroups)
        {
            if (gpu.SkippedForSleep)
            {
                output.Add(CreateUnavailableSample(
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

                if (manual is not null && IsValidReadingValue(manual.Value, requirePositiveValue: false) && manual.Value!.Value >= 0.0f)
                {
                    reading = manual;
                }
            }

            reading ??= FindBestSensor(
                gpu.Readings,
                static r => r.SensorType == SensorType.Fan && !r.SkippedForSleep && (!r.Value.HasValue || r.Value.Value >= 0.0f),
                preferredNames: ["GPU Fan 1", "GPU Fan", "Fan 1", "Fan"],
                requirePreferredMatch: false,
                requirePositiveValue: false);

            output.Add(MapReading(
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
                IsValidReadingValue(chosen.Value, requirePositiveValue) &&
                chosen.Value!.Value >= 0.0f)
            {
                return chosen;
            }
        }

        return FindBestSensor(
            readings,
            autoPredicate,
            preferredNames: preferredNames,
            requirePreferredMatch: requirePreferredMatch,
            requirePositiveValue: requirePositiveValue);
    }

    private MetricSample ResolveNonGpuMetric(
        string metricId,
        IReadOnlyList<RawHardwareSensorReading> rawReadings,
        FanResolution? resolvedFans,
        long monotonicTimestampMs,
        bool hasElevatedPrivilege)
    {
        return metricId switch
        {
            SensorMetricCatalog.CpuTemperaturePackage => MapReading(
                metricId, "cpu:0", "C", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: true,
                FindPreferredOrBestSensor(
                    rawReadings,
                    static r => r.HardwareType == HardwareType.Cpu && r.SensorType == SensorType.Temperature,
                    static r => r.SensorType == SensorType.Temperature,
                    [SensorMetricCatalog.CpuTemperaturePackage, "cpu.temp"],
                    preferredNames: ["CPU Package", "Core (Tctl/Tdie)", "Tctl/Tdie", "Package", "Core Average"],
                    requirePositiveValue: true)),

            SensorMetricCatalog.CpuPowerPackage => MapReading(
                metricId, "cpu:0", "W", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: true,
                FindPreferredOrBestSensor(
                    rawReadings,
                    static r => r.HardwareType == HardwareType.Cpu && r.SensorType == SensorType.Power,
                    static r => r.SensorType == SensorType.Power,
                    [SensorMetricCatalog.CpuPowerPackage, "cpu.power"],
                    preferredNames: ["CPU Package", "Package", "Core + SoC", "CPU Total"],
                    requirePositiveValue: true)),

            SensorMetricCatalog.CpuClockLhm => ResolveCpuClockLhm(
                rawReadings, monotonicTimestampMs, hasElevatedPrivilege, _probePolicy.PreferredSensors),

            SensorMetricCatalog.CpuVoltage => ResolveCpuVoltage(rawReadings, monotonicTimestampMs, hasElevatedPrivilege),

            SensorMetricCatalog.MotherboardTemperaturePrimary => ResolveMotherboardPrimaryTemperature(
                rawReadings, _probePolicy.PreferredSensors, monotonicTimestampMs, hasElevatedPrivilege),

            SensorMetricCatalog.MotherboardTemperatureVrm => MapReading(
                metricId, "motherboard:0", "C", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: true,
                FindPreferredOrBestSensor(
                    rawReadings,
                    static r => r.HardwareType is HardwareType.Motherboard or HardwareType.SuperIO or HardwareType.EmbeddedController &&
                                r.SensorType == SensorType.Temperature,
                    static r => r.HardwareType is HardwareType.Motherboard or HardwareType.SuperIO or HardwareType.EmbeddedController or HardwareType.Cooler &&
                                r.SensorType == SensorType.Temperature,
                    [SensorMetricCatalog.MotherboardTemperatureVrm, "mobo.vrm.temp"],
                    preferredNames: ["VRM", "VR MOS", "VRM MOS", "MOS"],
                    requirePreferredMatch: true,
                    requirePositiveValue: true)),

            SensorMetricCatalog.MotherboardTemperatureChipset => MapReading(
                metricId, "motherboard:0", "C", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: true,
                FindPreferredOrBestSensor(
                    rawReadings,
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

            SensorMetricCatalog.LiquidTemperatureCoolant => MapReading(
                metricId, "cooler:liquid", "C", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: true,
                FindPreferredOrBestSensor(
                    rawReadings,
                    static r => (r.HardwareType == HardwareType.Cooler ||
                                 r.HardwareType is HardwareType.Motherboard or HardwareType.SuperIO) &&
                                r.SensorType == SensorType.Temperature,
                    static r => r.SensorType == SensorType.Temperature,
                    [SensorMetricCatalog.LiquidTemperatureCoolant, "liquid.temp", "coolant.temp"],
                    preferredNames: ["Coolant", "Liquid", "Water", "T_Sensor"],
                    requirePreferredMatch: true,
                    requirePositiveValue: true)),

            SensorMetricCatalog.LiquidFlowRate => MapReading(
                metricId, "cooler:liquid", "L/h", monotonicTimestampMs, hasElevatedPrivilege, requirePositiveValue: false,
                FindPreferredOrBestSensor(
                    rawReadings,
                    static r => (r.HardwareType == HardwareType.Cooler ||
                                 r.HardwareType is HardwareType.Motherboard or HardwareType.SuperIO) &&
                                r.SensorType == SensorType.Flow,
                    static r => r.SensorType == SensorType.Flow,
                    [SensorMetricCatalog.LiquidFlowRate, "liquid.flow"],
                    preferredNames: ["Flow", "Coolant Flow", "Water Flow"])),

            SensorMetricCatalog.DiskTemperature => ResolveDiskTemperature(rawReadings, monotonicTimestampMs, hasElevatedPrivilege),

            _ => CreateUnavailableSample(metricId, monotonicTimestampMs, "UNSUPPORTED_METRIC")
        };
    }

    private MetricSample ResolveDiskTemperature(
        IReadOnlyList<RawHardwareSensorReading> rawReadings,
        long monotonicTimestampMs,
        bool hasElevatedPrivilege)
    {
        if (!ShouldEnableStorage(_probePolicy))
        {
            return CreateUnavailableSample(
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

        return MapReading(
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
            return CreateUnavailableSample(SensorMetricCatalog.CpuClockLhm, monotonicTimestampMs, reason, "cpu:0", "MHz", avail);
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
                return CreateUnavailableSample(
                    SensorMetricCatalog.CpuClockLhm,
                    monotonicTimestampMs,
                    "ELEVATION_REQUIRED_FOR_PAWNIO_SENSORS",
                    "cpu:0",
                    "MHz",
                    MetricAvailability.PermissionDenied);
            }

            return CreateUnavailableSample(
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

        long generation = Interlocked.Increment(ref _voltageGeneration);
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
                return CreateUnavailableSample(
                    SensorMetricCatalog.CpuVoltage,
                    monotonicTimestampMs,
                    "ELEVATION_REQUIRED_FOR_PAWNIO_SENSORS",
                    "cpu:0",
                    "V",
                    MetricAvailability.PermissionDenied);
            }

            return CreateUnavailableSample(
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

        return new MetricSample(
            MetricId: SensorMetricCatalog.CpuVoltage,
            DeviceId: "cpu:0",
            Source: ProviderSource,
            Value: Math.Round(resolution.Value.Value, 3),
            Unit: "V",
            Quality: SampleQuality.Good,
            Availability: MetricAvailability.Available,
            Reason: reason,
            MonotonicTimestampMs: monotonicTimestampMs);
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
                return CreateUnavailableSample(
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
                return CreateUnavailableSample(
                    SensorMetricCatalog.MotherboardTemperaturePrimary,
                    monotonicTimestampMs,
                    "SENSOR_VALUE_OUT_OF_RANGE",
                    "motherboard:0",
                    "C",
                    MetricAvailability.Unavailable);
            }

            return MapReading(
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
            return MapReading(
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
            return MapReading(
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

        return MapReading(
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

        // 2. Automatic CPU fan selection (active > 200 RPM only; never steal explicitly pump-named sensors).
        if (cpuFan is null && cpuMissingReason is null && activeFans.Count > 0)
        {
            cpuFan =
                activeFans.FirstOrDefault(r => !IsTaken(r) && IsCoolerHardware(r) && !IsPumpNamed(r.SensorName)) ??
                activeFans.FirstOrDefault(r => !IsTaken(r) && r.SensorName.Contains("CPU", StringComparison.OrdinalIgnoreCase) && !IsPumpNamed(r.SensorName)) ??
                activeFans.FirstOrDefault(r => !IsTaken(r) && !IsPumpNamed(r.SensorName) && !IsCaseNamed(r.SensorName)) ??
                activeFans.FirstOrDefault(r => !IsTaken(r) && !IsPumpNamed(r.SensorName));
        }

        // 3. Automatic AIO / liquid pump selection (cooler hardware > named pump > >3000 RPM heuristic).
        if (pumpFan is null && pumpMissingReason is null && activeFans.Count > 0)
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

        // 4. Automatic case fan selection (Rear > Chassis > Sys > Case > lowest-RPM remaining fan).
        if (caseFan is null && caseMissingReason is null && activeFans.Count > 0)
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
                return CreateUnavailableSample(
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
            return CreateUnavailableSample(metricId, monotonicTimestampMs, reason, deviceId, "RPM", avail);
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

    private static bool IsExplicitPreferredSensor(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        string trimmed = raw.Trim();
        return !string.Equals(trimmed, "Auto", StringComparison.OrdinalIgnoreCase) &&
               !string.Equals(trimmed, "自动", StringComparison.OrdinalIgnoreCase);
    }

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
