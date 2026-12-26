using System.Security.Principal;
using DiskInfoToolkit.Enums.Interop;
using LibreHardwareMonitor.Hardware;
using LibreHardwareMonitor.Hardware.Gpu;
using LibreHardwareMonitor.Hardware.Storage;
using NeonCat.Contracts;
using NeonCat.Protocol;
using NeonCat.SensorHost.Server;

namespace NeonCat.SensorHost.Providers;

/// <summary>
/// Clean wrapper around LibreHardwareMonitorLib 0.9.6 mapping CPU package temperature/power/clock/voltage,
/// motherboard temperatures, case/AIO fans, liquid cooling sensors, and GPU temperatures into
/// NeonCat.Contracts.MetricSample with explicit Unavailable/SkippedSleepingDevice semantics.
/// </summary>
public sealed partial class LhmSensorProvider : ISensorProvider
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
    private readonly object _readerSync = new();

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
    private long _lastVoltageObservedTimestampMs = long.MinValue;
    private int _lastVoltageCandidateCount = -1;
    private string? _lastStickyCpuFanId;
    private string? _lastStickyPumpFanId;
    private string? _lastStickyCaseFanId;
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

    public bool IsControllerEnabled
    {
        get
        {
            lock (_readerSync)
            {
                return _reader is IAdvancedLhmHardwareReader advanced && advanced.IsControllerEnabled;
            }
        }
    }

    public bool IsGpuEnabled
    {
        get
        {
            lock (_readerSync)
            {
                return _reader is not IAdvancedLhmHardwareReader advanced || advanced.IsGpuEnabled;
            }
        }
    }

    public bool IsStorageEnabled
    {
        get
        {
            lock (_readerSync)
            {
                return _reader is IAdvancedLhmHardwareReader advanced && advanced.IsStorageEnabled;
            }
        }
    }

    public int RebuildCount
    {
        get
        {
            lock (_readerSync)
            {
                return _reader is IAdvancedLhmHardwareReader advanced
                    ? advanced.RebuildCount
                    : Volatile.Read(ref _providerRebuildCount);
            }
        }
    }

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

    private PawnIoDetectionResult UpdateDriverStatusLocked(bool forceRefresh = false)
    {
        PawnIoDetectionResult prev = _lastPawnIoStatus;
        PawnIoDetectionResult detected = _pawnIoDetector.Detect(forceRefresh);
        bool statusChanged =
            prev.DriverInstalled != detected.DriverInstalled ||
            prev.VersionSupported != detected.VersionSupported ||
            !string.Equals(prev.StatusCode, detected.StatusCode, StringComparison.Ordinal);

        _lastPawnIoStatus = detected;
        if (!detected.DriverInstalled)
        {
            _voltageResolver.Reset();
        }

        if (statusChanged)
        {
            InvalidateCatalogAndBumpVersionLocked();
        }

        return detected;
    }

    public PawnIoDetectionResult RefreshDriverStatus(bool forceRefresh = false)
    {
        PawnIoDetectionResult detected;
        lock (_sync)
        {
            detected = UpdateDriverStatusLocked(forceRefresh);
        }

        if (!detected.DriverInstalled)
        {
            lock (_readerSync)
            {
                _reader.Close();
            }
        }

        return detected;
    }

    public bool ApplyProbePolicy(SensorProbePolicyDto? policy)
    {
        if (policy is null)
        {
            return false;
        }

        lock (_sync)
        {
            if (!HasAnyProbePolicyChangeLocked(policy))
            {
                return false;
            }
        }

        lock (_readerSync)
        {
            ControllerProbeMode nextMode;
            bool modeChanged;
            bool activeSubsystemsChanged;
            bool allowWakeChanged;
            bool diskModeChanged;
            bool excludeUsbChanged;
            bool exclusionsChanged;
            bool preferredSensorsChanged;
            bool preferredVoltageChanged;
            bool targetControllers = false;
            bool targetPolicyAllowsGpu = false;
            bool targetAllowWakeDiscreteGpu = false;
            bool targetStorage = false;
            bool rebuildRelevantChange;

            lock (_sync)
            {
                nextMode = ControllerProbePolicy.ParseMode(policy.ControllerProbeMode);
                modeChanged = nextMode != _controllerProbeMode;
                activeSubsystemsChanged = !SetEqualsOrdinalIgnoreCase(_probePolicy.ActiveSubsystems, policy.ActiveSubsystems);
                allowWakeChanged = _probePolicy.AllowWakeDiscreteGpu != policy.AllowWakeDiscreteGpu;
                diskModeChanged = !string.Equals(
                    NormalizeDiskProbeMode(_probePolicy.DiskProbeMode),
                    NormalizeDiskProbeMode(policy.DiskProbeMode),
                    StringComparison.OrdinalIgnoreCase);
                excludeUsbChanged = _probePolicy.ExcludeUsbStorage != policy.ExcludeUsbStorage;
                exclusionsChanged = !SetEqualsOrdinalIgnoreCase(_probePolicy.ControllerExclusions, policy.ControllerExclusions);
                preferredSensorsChanged = !DictionaryEqualsOrdinalIgnoreCase(_probePolicy.PreferredSensors, policy.PreferredSensors);
                preferredVoltageChanged = !string.Equals(
                    GetPreferredSensorId(_probePolicy.PreferredSensors, SensorMetricCatalog.CpuVoltage),
                    GetPreferredSensorId(policy.PreferredSensors, SensorMetricCatalog.CpuVoltage),
                    StringComparison.OrdinalIgnoreCase);

                bool anySemanticChange = modeChanged ||
                                         activeSubsystemsChanged ||
                                         allowWakeChanged ||
                                         diskModeChanged ||
                                         excludeUsbChanged ||
                                         exclusionsChanged ||
                                         preferredSensorsChanged;
                if (!anySemanticChange)
                {
                    return false;
                }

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
                    Interlocked.Increment(ref _voltageGeneration);
                    _cpuVoltageNeedsMotherboardSlowScan = true;
                }

                rebuildRelevantChange = modeChanged ||
                                        activeSubsystemsChanged ||
                                        allowWakeChanged ||
                                        diskModeChanged;
                if (rebuildRelevantChange)
                {
                    targetControllers = ControllerProbePolicy.ShouldEnableControllers(_controllerProbeMode, _controllerRequestedInAuto);
                    targetPolicyAllowsGpu = ResolvePolicyAllowsGpu(_probePolicy.ActiveSubsystems);
                    targetAllowWakeDiscreteGpu = _probePolicy.AllowWakeDiscreteGpu;
                    targetStorage = ShouldEnableStorage(_probePolicy);
                }
            }

            if (_reader is IAdvancedLhmHardwareReader advanced &&
                advanced.IsOpen &&
                rebuildRelevantChange)
            {
                if (advanced.NeedsSessionRebuild(
                        targetControllers,
                        targetPolicyAllowsGpu,
                        targetAllowWakeDiscreteGpu,
                        targetStorage))
                {
                    advanced.Rebuild(
                        targetControllers,
                        targetPolicyAllowsGpu,
                        targetAllowWakeDiscreteGpu,
                        targetStorage,
                        Environment.TickCount64);
                    lock (_sync)
                    {
                        _voltageResolver.Reset();
                        Interlocked.Increment(ref _voltageGeneration);
                        InvalidateCatalogAndBumpVersionLocked();
                    }
                }
                else if (excludeUsbChanged || exclusionsChanged)
                {
                    lock (_sync)
                    {
                        InvalidateCatalogLocked();
                    }
                }
            }
            else if (modeChanged || activeSubsystemsChanged || allowWakeChanged || diskModeChanged || excludeUsbChanged || exclusionsChanged)
            {
                lock (_sync)
                {
                    InvalidateCatalogLocked();
                }
            }

            return true;
        }
    }

    private bool HasAnyProbePolicyChangeLocked(SensorProbePolicyDto policy)
    {
        ControllerProbeMode nextMode = ControllerProbePolicy.ParseMode(policy.ControllerProbeMode);
        return nextMode != _controllerProbeMode ||
               !SetEqualsOrdinalIgnoreCase(_probePolicy.ActiveSubsystems, policy.ActiveSubsystems) ||
               _probePolicy.AllowWakeDiscreteGpu != policy.AllowWakeDiscreteGpu ||
               !string.Equals(
                   NormalizeDiskProbeMode(_probePolicy.DiskProbeMode),
                   NormalizeDiskProbeMode(policy.DiskProbeMode),
                   StringComparison.OrdinalIgnoreCase) ||
               _probePolicy.ExcludeUsbStorage != policy.ExcludeUsbStorage ||
               !SetEqualsOrdinalIgnoreCase(_probePolicy.ControllerExclusions, policy.ControllerExclusions) ||
               !DictionaryEqualsOrdinalIgnoreCase(_probePolicy.PreferredSensors, policy.PreferredSensors);
    }

    private static bool SetEqualsOrdinalIgnoreCase(IReadOnlyList<string>? a, IReadOnlyList<string>? b)
    {
        int countA = a?.Count ?? 0;
        int countB = b?.Count ?? 0;
        if (countA == 0 && countB == 0)
        {
            return true;
        }

        var setA = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (a is not null)
        {
            for (int i = 0; i < a.Count; i++)
            {
                string trimmed = a[i]?.Trim() ?? string.Empty;
                if (trimmed.Length > 0) setA.Add(trimmed);
            }
        }

        var setB = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (b is not null)
        {
            for (int i = 0; i < b.Count; i++)
            {
                string trimmed = b[i]?.Trim() ?? string.Empty;
                if (trimmed.Length > 0) setB.Add(trimmed);
            }
        }

        return setA.SetEquals(setB);
    }

    private static bool DictionaryEqualsOrdinalIgnoreCase(
        IReadOnlyDictionary<string, string>? a,
        IReadOnlyDictionary<string, string>? b)
    {
        int countA = a?.Count ?? 0;
        int countB = b?.Count ?? 0;
        if (countA == 0 && countB == 0)
        {
            return true;
        }

        if (countA != countB || a is null || b is null)
        {
            return false;
        }

        foreach (KeyValuePair<string, string> kv in a)
        {
            if (!b.TryGetValue(kv.Key, out string? otherVal) ||
                !string.Equals(kv.Value?.Trim(), otherVal?.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    public long RequestRescan(long monotonicTimestampMs)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        lock (_readerSync)
        {
            bool shouldRebuildNow;
            bool enableControllers = false;
            bool policyAllowsGpu = false;
            bool allowWakeDiscreteGpu = false;
            bool enableStorage = false;
            lock (_sync)
            {
                _voltageResolver.Reset();
                _consecutiveReadFailures = 0;
                shouldRebuildNow = !_powerSuspended && !_idleSleeping;
                if (shouldRebuildNow)
                {
                    enableControllers = ControllerProbePolicy.ShouldEnableControllers(_controllerProbeMode, _controllerRequestedInAuto);
                    policyAllowsGpu = ResolvePolicyAllowsGpu(_probePolicy.ActiveSubsystems);
                    allowWakeDiscreteGpu = _probePolicy.AllowWakeDiscreteGpu;
                    enableStorage = ShouldEnableStorage(_probePolicy);
                }
            }

            if (shouldRebuildNow)
            {
                if (_reader is IAdvancedLhmHardwareReader advanced)
                {
                    advanced.Rebuild(
                        enableControllers,
                        policyAllowsGpu,
                        allowWakeDiscreteGpu,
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

            lock (_sync)
            {
                InvalidateCatalogAndBumpVersionLocked();
                return _catalogVersion;
            }
        }
    }

    public (long CatalogVersion, IReadOnlyList<SensorCatalogEntry> Entries) GetCatalogSnapshot(long monotonicTimestampMs)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        bool closeReaderForMissingDriver = false;
        long unavailableVersion = 0;
        lock (_sync)
        {
            if (_powerSuspended)
            {
                return (_catalogVersion, Array.Empty<SensorCatalogEntry>());
            }

            _ = UpdateDriverStatusLocked();
            if (!_lastPawnIoStatus.DriverInstalled)
            {
                closeReaderForMissingDriver = true;
                unavailableVersion = _catalogVersion;
            }
            else if (_cachedCatalogVersion == _catalogVersion && _cachedCatalog.Count > 0)
            {
                return (_catalogVersion, _cachedCatalog);
            }
        }

        if (closeReaderForMissingDriver)
        {
            lock (_readerSync)
            {
                _reader.Close();
            }
            return (unavailableVersion, Array.Empty<SensorCatalogEntry>());
        }

        lock (_readerSync)
        {
            bool wasIdleSleeping = false;
            bool missingDriver = false;
            long missingDriverVersion = 0;
            IReadOnlyList<SensorCatalogEntry> entries;
            lock (_sync)
            {
                if (_powerSuspended)
                {
                    return (_catalogVersion, Array.Empty<SensorCatalogEntry>());
                }

                _ = UpdateDriverStatusLocked();
                if (!_lastPawnIoStatus.DriverInstalled)
                {
                    missingDriver = true;
                    missingDriverVersion = _catalogVersion;
                }
                else if (_cachedCatalogVersion == _catalogVersion && _cachedCatalog.Count > 0)
                {
                    return (_catalogVersion, _cachedCatalog);
                }
                else
                {
                    wasIdleSleeping = _idleSleeping;
                }
            }

            if (missingDriver)
            {
                _reader.Close();
                return (missingDriverVersion, Array.Empty<SensorCatalogEntry>());
            }

            try
            {
                LhmPollContext? context = null;
                lock (_sync)
                {
                    if (_reader is IAdvancedLhmHardwareReader)
                    {
                        bool enableControllers = ControllerProbePolicy.ShouldEnableControllers(_controllerProbeMode, _controllerRequestedInAuto);
                        bool policyAllowsGpu = ResolvePolicyAllowsGpu(_probePolicy.ActiveSubsystems);
                        bool enableStorage = ShouldEnableStorage(_probePolicy);
                        context = new LhmPollContext(
                            ActiveSubsystems: LhmHardwareSubsystems.All,
                            AllowWakeDiscreteGpu: _probePolicy.AllowWakeDiscreteGpu,
                            EnableControllers: enableControllers,
                            ControllerExclusion: _controllerExclusion,
                            PolicyAllowsGpu: policyAllowsGpu,
                            EnableStorage: enableStorage,
                            ExcludeUsbStorage: _probePolicy.ExcludeUsbStorage);
                    }
                }

                if (_reader is IAdvancedLhmHardwareReader advanced)
                {
                    entries = advanced.ReadCatalogEntries(context!, monotonicTimestampMs);
                }
                else
                {
                    IReadOnlyList<RawHardwareSensorReading> readings = _reader.UpdateAndReadAll();
                    entries = ConvertReadingsToCatalog(readings);
                }
            }
            finally
            {
                if (wasIdleSleeping)
                {
                    _reader.Close();
                }
            }

            IReadOnlyList<SensorCatalogEntry> redactedEntries = entries.Select(static e => e with
            {
                HardwareId = DiagnosticRedactor.Redact(e.HardwareId),
                ParentHardwareId = e.ParentHardwareId is null ? null : DiagnosticRedactor.Redact(e.ParentHardwareId),
                HardwareName = DiagnosticRedactor.Redact(e.HardwareName),
                HardwareType = DiagnosticRedactor.Redact(e.HardwareType),
                SensorId = DiagnosticRedactor.Redact(e.SensorId),
                SensorName = DiagnosticRedactor.Redact(e.SensorName),
                SensorType = DiagnosticRedactor.Redact(e.SensorType),
                Unit = DiagnosticRedactor.Redact(e.Unit)
            }).ToArray();

            lock (_sync)
            {
                _cachedCatalog = redactedEntries;
                _cachedCatalogVersion = _catalogVersion;
                return (_catalogVersion, _cachedCatalog);
            }
        }
    }

    public void OnSystemPowerSuspend()
    {
        lock (_readerSync)
        {
            bool wasOpen = _reader.IsOpen;
            lock (_sync)
            {
                _wasOpenBeforeSuspend = wasOpen;
                _powerSuspended = true;
                _voltageResolver.Reset();
            }

            _reader.Close();
        }
    }

    public void OnSystemPowerResumeRebuild(long monotonicTimestampMs)
    {
        if (_disposed)
        {
            return;
        }

        bool reopenNow;
        lock (_sync)
        {
            reopenNow = _wasOpenBeforeSuspend && !_idleSleeping;
            _wasOpenBeforeSuspend = false;
        }

        ClearSystemPowerSuspend(reopenNow, monotonicTimestampMs);
    }

    public void ClearSystemPowerSuspend(bool reopenHardwareNow, long monotonicTimestampMs)
    {
        if (_disposed)
        {
            return;
        }

        lock (_readerSync)
        {
            bool shouldRebuildNow;
            bool enableControllers = false;
            bool policyAllowsGpu = false;
            bool allowWakeDiscreteGpu = false;
            bool enableStorage = false;
            lock (_sync)
            {
                shouldRebuildNow = reopenHardwareNow && !_idleSleeping;
                _powerSuspended = false;
                _wasOpenBeforeSuspend = false;
                _consecutiveReadFailures = 0;
                _voltageResolver.Reset();
                if (shouldRebuildNow)
                {
                    enableControllers = ControllerProbePolicy.ShouldEnableControllers(_controllerProbeMode, _controllerRequestedInAuto);
                    policyAllowsGpu = ResolvePolicyAllowsGpu(_probePolicy.ActiveSubsystems);
                    allowWakeDiscreteGpu = _probePolicy.AllowWakeDiscreteGpu;
                    enableStorage = ShouldEnableStorage(_probePolicy);
                }
            }

            if (shouldRebuildNow)
            {
                try
                {
                    if (_reader is IAdvancedLhmHardwareReader advanced)
                    {
                        advanced.Rebuild(
                            enableControllers,
                            policyAllowsGpu,
                            allowWakeDiscreteGpu,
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

            lock (_sync)
            {
                InvalidateCatalogAndBumpVersionLocked();
            }
        }
    }

    public void EnterIdleSleep()
    {
        lock (_readerSync)
        {
            lock (_sync)
            {
                _idleSleeping = true;
                _controllerRequestedInAuto = false;
                _voltageResolver.Reset();
            }

            _reader.Close();

            lock (_sync)
            {
                InvalidateCatalogAndBumpVersionLocked();
            }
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

        lock (_readerSync)
        {
            List<MetricSample>? missingDriverSamples = null;
            string? unavailableReason = null;
            bool metricNeedsFanOrCooler = false;
            bool voltageRequested = false;
            LhmHardwareSubsystems activeSubsystems = LhmHardwareSubsystems.None;
            bool policyAllowsGpu = false;
            bool enableStorage = false;
            bool enableControllers = false;
            bool allowWakeDiscreteGpu = false;
            bool excludeUsbStorage = false;
            IReadOnlyDictionary<string, string>? preferredSensors = null;

            lock (_sync)
            {
                _ = UpdateDriverStatusLocked();

                if (!_lastPawnIoStatus.DriverInstalled)
                {
                    missingDriverSamples = new List<MetricSample>(requestedMetricIds.Count);
                    foreach (string metricId in requestedMetricIds)
                    {
                        missingDriverSamples.Add(CreateUnavailableSample(
                            metricId,
                            monotonicTimestampMs,
                            PawnIoDetector.StatusCodeNotInstalled));
                    }
                }
                else if (_powerSuspended)
                {
                    unavailableReason = "SYSTEM_POWER_SUSPENDED";
                }
                else
                {
                    if (_idleSleeping)
                    {
                        _idleSleeping = false;
                    }

                    metricNeedsFanOrCooler = RequestsFanOrCoolerMetrics(requestedMetricIds);
                    if (_probePolicy.ActiveSubsystems is null && metricNeedsFanOrCooler)
                    {
                        _controllerRequestedInAuto = true;
                    }

                    voltageRequested = requestedMetricIds.Contains(SensorMetricCatalog.CpuVoltage, StringComparer.Ordinal);
                    string? preferredVoltageId = GetPreferredSensorId(_probePolicy.PreferredSensors, SensorMetricCatalog.CpuVoltage);
                    if (voltageRequested && !string.IsNullOrWhiteSpace(preferredVoltageId) &&
                        CpuVoltageResolver.NeedsMotherboardSlowScan(null, preferredVoltageId))
                    {
                        _cpuVoltageNeedsMotherboardSlowScan = true;
                    }

                    activeSubsystems = ResolveEffectiveSubsystems(
                        requestedMetricIds,
                        _probePolicy.ActiveSubsystems,
                        voltageRequested && _cpuVoltageNeedsMotherboardSlowScan,
                        _probePolicy.PreferredSensors);

                    policyAllowsGpu = ResolvePolicyAllowsGpu(_probePolicy.ActiveSubsystems);
                    enableStorage = ShouldEnableStorage(_probePolicy);
                    if (enableStorage)
                    {
                        activeSubsystems |= LhmHardwareSubsystems.Storage;
                    }
                    else
                    {
                        activeSubsystems &= ~LhmHardwareSubsystems.Storage;
                    }

                    enableControllers = ControllerProbePolicy.ShouldEnableControllers(
                        _controllerProbeMode,
                        _controllerRequestedInAuto || metricNeedsFanOrCooler);
                    allowWakeDiscreteGpu = _probePolicy.AllowWakeDiscreteGpu;
                    excludeUsbStorage = _probePolicy.ExcludeUsbStorage;
                    preferredSensors = _probePolicy.PreferredSensors;
                }
            }

            if (missingDriverSamples is not null)
            {
                _reader.Close();
                return new ProviderSampleSnapshot(Array.Empty<DeviceDescriptor>(), missingDriverSamples);
            }

            if (unavailableReason is not null)
            {
                return BuildUnavailableSnapshot(requestedMetricIds, monotonicTimestampMs, unavailableReason);
            }

            IReadOnlyList<RawHardwareSensorReading> rawReadings;
            try
            {
                Interlocked.Increment(ref _pollCount);
                if (_reader is IAdvancedLhmHardwareReader advanced)
                {
                    int rebuildsBefore = advanced.RebuildCount;
                    LhmPollContext ctx = new(
                        ActiveSubsystems: activeSubsystems,
                        AllowWakeDiscreteGpu: allowWakeDiscreteGpu,
                        EnableControllers: enableControllers,
                        ControllerExclusion: _controllerExclusion,
                        PolicyAllowsGpu: policyAllowsGpu,
                        EnableStorage: enableStorage,
                        ExcludeUsbStorage: excludeUsbStorage);

                    rawReadings = advanced.UpdateAndReadFiltered(ctx, monotonicTimestampMs);
                    int rebuildsAfter = advanced.RebuildCount;
                    lock (_sync)
                    {
                        if (rebuildsAfter != rebuildsBefore)
                        {
                            _voltageResolver.Reset();
                            InvalidateCatalogAndBumpVersionLocked();
                        }
                        else
                        {
                            InvalidateCatalogLocked();
                        }

                        _consecutiveReadFailures = 0;
                    }
                }
                else
                {
                    rawReadings = _reader.UpdateAndReadAll();
                    lock (_sync)
                    {
                        _cachedCatalog = ConvertReadingsToCatalog(rawReadings);
                        _cachedCatalogVersion = _catalogVersion;
                        _consecutiveReadFailures = 0;
                    }
                }
            }
            catch (UnauthorizedAccessException)
            {
                return BuildUnavailableSnapshot(requestedMetricIds, monotonicTimestampMs, "ELEVATION_OR_DRIVER_ACCESS_REQUIRED");
            }
            catch (Exception)
            {
                bool shouldRebuild = false;
                lock (_sync)
                {
                    _consecutiveReadFailures++;
                    if (_consecutiveReadFailures >= ConsecutiveReadFailureRebuildThreshold)
                    {
                        _consecutiveReadFailures = 0;
                        shouldRebuild = true;
                    }
                }

                if (shouldRebuild)
                {
                    try
                    {
                        if (_reader is IAdvancedLhmHardwareReader advanced)
                        {
                            advanced.Rebuild(
                                enableControllers,
                                policyAllowsGpu,
                                allowWakeDiscreteGpu,
                                enableStorage,
                                monotonicTimestampMs);
                        }
                        else
                        {
                            _reader.Close();
                            Interlocked.Increment(ref _providerRebuildCount);
                        }

                        lock (_sync)
                        {
                            _voltageResolver.Reset();
                            InvalidateCatalogAndBumpVersionLocked();
                        }
                    }
                    catch
                    {
                    }
                }

                return BuildUnavailableSnapshot(requestedMetricIds, monotonicTimestampMs, "LHM_HARDWARE_POLL_ERROR");
            }

            lock (_sync)
            {
                UpdateSampleAgeStats(rawReadings, monotonicTimestampMs);

                ReadingBucketIndex bucketIndex = ReadingBucketIndex.Build(rawReadings);
                List<LhmGpuGroup> gpuGroups = GroupGpuReadings(rawReadings, allowWakeDiscreteGpu);
                List<DeviceDescriptor> devices = BuildDeviceDescriptors(rawReadings, gpuGroups);
                List<MetricSample> samples = new(requestedMetricIds.Count + Math.Max(0, gpuGroups.Count - 1));
                bool hasPrivilege = _hasElevatedDriverPrivilege();

                FanResolution? resolvedFans = null;
                if (RequestsFanMetrics(requestedMetricIds))
                {
                    resolvedFans = ResolveFans(
                        bucketIndex.GetBySensorType(SensorType.Fan),
                        preferredSensors,
                        ref _lastStickyCpuFanId,
                        ref _lastStickyPumpFanId,
                        ref _lastStickyCaseFanId);
                }

                foreach (string metricId in requestedMetricIds)
                {
                    ResolveMetricsInto(
                        metricId,
                        rawReadings,
                        bucketIndex,
                        gpuGroups,
                        resolvedFans,
                        monotonicTimestampMs,
                        hasPrivilege,
                        samples);
                }

                return new ProviderSampleSnapshot(devices, samples);
            }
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

    public void Dispose()
    {
        lock (_readerSync)
        {
            lock (_sync)
            {
                if (_disposed)
                {
                    return;
                }

                _disposed = true;
            }

            _reader.Dispose();
        }
    }
}
