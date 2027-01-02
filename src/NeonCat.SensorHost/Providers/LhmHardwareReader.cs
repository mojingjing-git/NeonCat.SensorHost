using System.Security.Principal;
using DiskInfoToolkit.Enums.Interop;
using LibreHardwareMonitor.Hardware;
using LibreHardwareMonitor.Hardware.Gpu;
using LibreHardwareMonitor.Hardware.Storage;
using NeonCat.Contracts;
using NeonCat.Protocol;
using NeonCat.SensorHost.Server;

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

        if (LhmSensorClassifier.InferIsDiscreteGpu(hardware.HardwareType, hardware.Name))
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
    private readonly Dictionary<Identifier, string> _identifierStringCache = [];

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
    internal Action<string, Exception>? OnRawPollException { get; set; }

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
            _identifierStringCache.Clear();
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

            if (LhmSensorClassifier.IsGpuHardwareType(hardware.HardwareType))
            {
                CollectGpuHardware(
                    hardware,
                    hwId,
                    hwName,
                    context,
                    hasIntegratedGpu,
                    presentGpus,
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
                    Rebuild(context.EnableControllers, context.PolicyAllowsGpu, context.AllowWakeDiscreteGpu, context.EnableStorage, monotonicTimestampMs);
                }
                catch (Exception ex)
                {
                    OnRawPollException?.Invoke("rebuild", ex);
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
            if (LhmSensorClassifier.IsGpuHardwareType(hardware.HardwareType))
            {
                GpuHardwareMetadata meta = ResolveGpuMetadata(hardware, hwId);
                string powerState = QueryGpuPowerState(meta, presentGpus);
                bool isDiscrete = LhmSensorClassifier.InferIsDiscreteGpu(hardware.HardwareType, hwName);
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

        if (allowWakeDiscreteGpu && IsOpen && _sessionGpuEnabled)
        {
            presentGpus = Array.Empty<SleepingGpuInfo>();
            return true;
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
        IReadOnlyList<SleepingGpuInfo> presentGpus,
        long monotonicTimestampMs,
        List<RawHardwareSensorReading> readings,
        List<GpuHardwareMetadata> coveredGpus,
        ref int attemptedUpdates,
        ref int failedUpdates)
    {
        GpuHardwareMetadata gpuMeta = ResolveGpuMetadata(hardware, hwId);
        coveredGpus.Add(gpuMeta);
        bool isDiscrete = LhmSensorClassifier.InferIsDiscreteGpu(hardware.HardwareType, hwName);
        string powerState = QueryGpuPowerState(gpuMeta, presentGpus);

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
        catch (Exception ex)
        {
            OnRawPollException?.Invoke(hwId, ex);
            failedUpdates++;
            return;
        }

        if (context.AllowWakeDiscreteGpu && GpuPowerStateProbe.IsSleepingPowerState(powerState))
        {
            string refreshedState = QueryGpuPowerState(gpuMeta, presentGpus: null);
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
                SensorIdentifier: GetCachedIdentifierString(sensor.Identifier),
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

        string hwId = GetCachedIdentifierString(hardware.Identifier) ?? hardware.HardwareType.ToString();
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
            catch (Exception ex)
            {
                OnRawPollException?.Invoke(hwId, ex);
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
                SensorIdentifier: GetCachedIdentifierString(sensor.Identifier),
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

    private string? GetCachedIdentifierString(Identifier? identifier)
    {
        if (identifier is null)
        {
            return null;
        }

        if (_identifierStringCache.TryGetValue(identifier, out string? cached))
        {
            return cached;
        }

        string str = identifier.ToString();
        _identifierStringCache[identifier] = str;
        return str;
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
                LhmSensorClassifier.IsGpuHardwareType(hw.HardwareType) &&
                !LhmSensorClassifier.InferIsDiscreteGpu(hw.HardwareType, hw.Name))
            {
                return true;
            }
        }

        return false;
    }

    private string QueryGpuPowerState(GpuHardwareMetadata gpuMeta, IReadOnlyList<SleepingGpuInfo>? presentGpus = null)
    {
        if (presentGpus is { Count: > 0 } &&
            TryMatchPowerStateFromPresentGpus(gpuMeta, presentGpus, out string matchedState))
        {
            return matchedState;
        }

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

    private static bool TryMatchPowerStateFromPresentGpus(
        GpuHardwareMetadata gpuMeta,
        IReadOnlyList<SleepingGpuInfo> presentGpus,
        out string powerState)
    {
        powerState = GpuPowerStateProbe.PowerStateUnknown;

        if (!string.IsNullOrWhiteSpace(gpuMeta.NormalizedPnpId))
        {
            for (int i = 0; i < presentGpus.Count; i++)
            {
                SleepingGpuInfo gpu = presentGpus[i];
                if (string.Equals(gpu.PnpInstanceId, gpuMeta.NormalizedPnpId, StringComparison.OrdinalIgnoreCase))
                {
                    if (!string.Equals(gpu.PowerState, GpuPowerStateProbe.PowerStateUnknown, StringComparison.OrdinalIgnoreCase))
                    {
                        powerState = gpu.PowerState;
                        return true;
                    }

                    break;
                }
            }
        }

        if (gpuMeta.VendorId != 0)
        {
            string? fallbackVendorMatch = null;
            int vendorMatchCount = 0;

            for (int i = 0; i < presentGpus.Count; i++)
            {
                SleepingGpuInfo gpu = presentGpus[i];
                if (gpu.VendorId != gpuMeta.VendorId)
                {
                    continue;
                }

                if (gpuMeta.DeviceIdHex != 0 && gpu.DeviceIdHex != 0 && gpu.DeviceIdHex != gpuMeta.DeviceIdHex)
                {
                    continue;
                }

                if (gpuMeta.PciBus.HasValue && gpuMeta.PciDevice.HasValue && gpuMeta.PciFunction.HasValue &&
                    gpu.PciBus == gpuMeta.PciBus && gpu.PciDevice == gpuMeta.PciDevice && gpu.PciFunction == gpuMeta.PciFunction)
                {
                    if (!string.Equals(gpu.PowerState, GpuPowerStateProbe.PowerStateUnknown, StringComparison.OrdinalIgnoreCase))
                    {
                        powerState = gpu.PowerState;
                        return true;
                    }

                    return false;
                }

                vendorMatchCount++;
                fallbackVendorMatch = gpu.PowerState;
            }

            if (vendorMatchCount == 1 &&
                !string.IsNullOrWhiteSpace(fallbackVendorMatch) &&
                !string.Equals(fallbackVendorMatch, GpuPowerStateProbe.PowerStateUnknown, StringComparison.OrdinalIgnoreCase))
            {
                powerState = fallbackVendorMatch;
                return true;
            }
        }

        return false;
    }

    private GpuHardwareMetadata ResolveGpuMetadata(IHardware hardware, string hwId)
    {
        if (!LhmSensorClassifier.IsGpuHardwareType(hardware.HardwareType))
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
            ven = LhmSensorClassifier.InferVendorId(hardware.HardwareType);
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
