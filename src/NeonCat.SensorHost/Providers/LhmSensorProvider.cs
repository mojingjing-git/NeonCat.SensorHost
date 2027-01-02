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
    internal const string ProviderSource = "NeonCat.SensorHost.Lhm";
    public const float AutoMotherboardSafeMinC = 15.0f;
    public const float AutoMotherboardSafeMaxC = 68.0f;
    public const float AutoMotherboardHardMaxC = 95.0f;
    public const float ManualMotherboardHardMaxC = 150.0f;
    public const float MinActiveFanRpm = 200.0f;
    public const float HighSpeedPumpHeuristicRpm = 3000.0f;
    public const double MinActiveCpuCoreClockMhz = 400.0;
    public const int ConsecutiveReadFailureRebuildThreshold = 3;
    public const long StaticCatalogTopologyTtlMs = 5_000;

    private static readonly Lazy<bool> CachedDefaultElevatedOrSystem = new(DefaultCheckElevatedOrSystem);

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
    private RedactedSensorCatalog _cachedCatalog = RedactedSensorCatalog.Empty;
    private long _cachedCatalogVersion = -1;
    private RedactedSensorCatalog _cachedStaticTopology = RedactedSensorCatalog.Empty;
    private long _cachedStaticTopologyVersion = -1;
    private long _cachedStaticTopologyAtMs = long.MinValue;
    private readonly Dictionary<string, (double? Value, double? MaxValue)> _latestDynamicValues = new(StringComparer.Ordinal);
    private PawnIoDetectionResult _lastPawnIoStatus;
    private long _driverProbeGeneration;
    private long _lastAppliedPawnIoGen;
    private bool _hasAppliedPawnIoGen;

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
        _hasElevatedDriverPrivilege = hasElevatedDriverPrivilege ?? (static () => CachedDefaultElevatedOrSystem.Value);
        (PawnIoDetectionResult initialResult, long initialGen) = _pawnIoDetector.DetectWithGeneration();
        _lastPawnIoStatus = initialResult;
        _lastAppliedPawnIoGen = initialGen;
        _hasAppliedPawnIoGen = true;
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

    private (PawnIoDetectionResult Result, long Generation) ProbeAndCommitDriverStatus(bool forceRefresh = false)
    {
        (PawnIoDetectionResult detected, long probeGen) = _pawnIoDetector.DetectWithGeneration(forceRefresh);
        lock (_sync)
        {
            if (!_hasAppliedPawnIoGen || probeGen > _lastAppliedPawnIoGen)
            {
                _lastAppliedPawnIoGen = probeGen;
                _hasAppliedPawnIoGen = true;
                long capturedGen = Interlocked.Increment(ref _driverProbeGeneration);
                ApplyDriverStatusLocked(detected);
                return (detected, capturedGen);
            }

            return (_lastPawnIoStatus, Volatile.Read(ref _driverProbeGeneration));
        }
    }

    private void ApplyDriverStatusLocked(PawnIoDetectionResult detected)
    {
        PawnIoDetectionResult prev = _lastPawnIoStatus;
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
    }

    public PawnIoDetectionResult RefreshDriverStatus(bool forceRefresh = false)
    {
        (PawnIoDetectionResult detected, long capturedGen) = ProbeAndCommitDriverStatus(forceRefresh);

        if (!detected.DriverInstalled)
        {
            lock (_readerSync)
            {
                bool shouldClose;
                lock (_sync)
                {
                    shouldClose = capturedGen == Volatile.Read(ref _driverProbeGeneration) &&
                                  !_lastPawnIoStatus.DriverInstalled;
                }

                if (shouldClose)
                {
                    _reader.Close();
                }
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
            bool catalogTopologyChanged;

            lock (_sync)
            {
                nextMode = ControllerProbePolicy.ParseMode(policy.ControllerProbeMode);
                modeChanged = nextMode != _controllerProbeMode;
                activeSubsystemsChanged = !SetEqualsOrdinalIgnoreCase(_probePolicy.ActiveSubsystems, policy.ActiveSubsystems);
                allowWakeChanged = _probePolicy.AllowWakeDiscreteGpu != policy.AllowWakeDiscreteGpu;
                diskModeChanged = !string.Equals(
                    LhmSensorClassifier.NormalizeDiskProbeMode(_probePolicy.DiskProbeMode),
                    LhmSensorClassifier.NormalizeDiskProbeMode(policy.DiskProbeMode),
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

                catalogTopologyChanged = modeChanged ||
                                         activeSubsystemsChanged ||
                                         allowWakeChanged ||
                                         diskModeChanged ||
                                         excludeUsbChanged ||
                                         exclusionsChanged;

                _probePolicy = policy;
                _controllerProbeMode = nextMode;
                _controllerExclusion = new ControllerDeviceExclusion(policy.ControllerExclusions);

                if (policy.ActiveSubsystems is not null)
                {
                    LhmHardwareSubsystems explicitSubsystems = LhmSensorClassifier.ParseActiveSubsystems(policy.ActiveSubsystems);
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
                    targetPolicyAllowsGpu = LhmSensorClassifier.ResolvePolicyAllowsGpu(_probePolicy.ActiveSubsystems);
                    targetAllowWakeDiscreteGpu = _probePolicy.AllowWakeDiscreteGpu;
                    targetStorage = LhmSensorClassifier.ShouldEnableStorage(_probePolicy);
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
                else if (catalogTopologyChanged)
                {
                    lock (_sync)
                    {
                        InvalidateCatalogLocked();
                    }
                }
            }
            else if (catalogTopologyChanged)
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
                   LhmSensorClassifier.NormalizeDiskProbeMode(_probePolicy.DiskProbeMode),
                   LhmSensorClassifier.NormalizeDiskProbeMode(policy.DiskProbeMode),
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
                    policyAllowsGpu = LhmSensorClassifier.ResolvePolicyAllowsGpu(_probePolicy.ActiveSubsystems);
                    allowWakeDiscreteGpu = _probePolicy.AllowWakeDiscreteGpu;
                    enableStorage = LhmSensorClassifier.ShouldEnableStorage(_probePolicy);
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
        (long catalogVersion, RedactedSensorCatalog catalog) = GetRedactedCatalogSnapshot(monotonicTimestampMs);
        return (catalogVersion, catalog.Entries);
    }

    internal (long CatalogVersion, RedactedSensorCatalog Catalog) GetRedactedCatalogSnapshot(long monotonicTimestampMs)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        lock (_sync)
        {
            if (_powerSuspended)
            {
                return (_catalogVersion, RedactedSensorCatalog.Empty);
            }
        }

        (PawnIoDetectionResult _, long capturedGen) = ProbeAndCommitDriverStatus();

        bool closeReaderForMissingDriver = false;
        long unavailableVersion = 0;
        lock (_sync)
        {
            if (_powerSuspended)
            {
                return (_catalogVersion, RedactedSensorCatalog.Empty);
            }

            if (!_lastPawnIoStatus.DriverInstalled)
            {
                closeReaderForMissingDriver = true;
                unavailableVersion = _catalogVersion;
            }
            else if (TryGetCachedOrOverlayedCatalogLocked(monotonicTimestampMs, out RedactedSensorCatalog? ready))
            {
                return (_catalogVersion, ready!);
            }
        }

        if (closeReaderForMissingDriver)
        {
            lock (_readerSync)
            {
                bool shouldClose;
                lock (_sync)
                {
                    shouldClose = capturedGen == Volatile.Read(ref _driverProbeGeneration) &&
                                  !_lastPawnIoStatus.DriverInstalled;
                }

                if (shouldClose)
                {
                    _reader.Close();
                }
            }
            return (unavailableVersion, RedactedSensorCatalog.Empty);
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
                    return (_catalogVersion, RedactedSensorCatalog.Empty);
                }

                if (!_lastPawnIoStatus.DriverInstalled)
                {
                    missingDriver = true;
                    missingDriverVersion = _catalogVersion;
                }
                else if (TryGetCachedOrOverlayedCatalogLocked(monotonicTimestampMs, out RedactedSensorCatalog? ready))
                {
                    return (_catalogVersion, ready!);
                }
                else
                {
                    wasIdleSleeping = _idleSleeping;
                }
            }

            if (missingDriver)
            {
                _reader.Close();
                return (missingDriverVersion, RedactedSensorCatalog.Empty);
            }

            try
            {
                LhmPollContext? context = null;
                lock (_sync)
                {
                    if (_reader is IAdvancedLhmHardwareReader)
                    {
                        bool enableControllers = ControllerProbePolicy.ShouldEnableControllers(_controllerProbeMode, _controllerRequestedInAuto);
                        bool policyAllowsGpu = LhmSensorClassifier.ResolvePolicyAllowsGpu(_probePolicy.ActiveSubsystems);
                        bool enableStorage = LhmSensorClassifier.ShouldEnableStorage(_probePolicy);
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
                    entries = LhmSensorClassifier.ConvertReadingsToCatalog(readings);
                }
            }
            finally
            {
                if (wasIdleSleeping)
                {
                    _reader.Close();
                }
            }

            RedactedSensorCatalog redactedCatalog = RedactedSensorCatalog.FromRaw(entries);

            lock (_sync)
            {
                _latestDynamicValues.Clear();
                _cachedStaticTopology = redactedCatalog;
                _cachedStaticTopologyVersion = _catalogVersion;
                _cachedStaticTopologyAtMs = monotonicTimestampMs;
                _cachedCatalog = redactedCatalog;
                _cachedCatalogVersion = _catalogVersion;
                return (_catalogVersion, _cachedCatalog);
            }
        }
    }

    private bool TryGetCachedOrOverlayedCatalogLocked(long monotonicTimestampMs, out RedactedSensorCatalog? catalog)
    {
        bool topologyFresh = _cachedStaticTopologyVersion == _catalogVersion &&
                             _cachedStaticTopology.Count > 0 &&
                             _cachedStaticTopologyAtMs != long.MinValue &&
                             monotonicTimestampMs >= _cachedStaticTopologyAtMs &&
                             (monotonicTimestampMs - _cachedStaticTopologyAtMs) < StaticCatalogTopologyTtlMs;
        if (!topologyFresh)
        {
            catalog = null;
            return false;
        }

        if (_cachedCatalogVersion == _catalogVersion && _cachedCatalog.Count > 0)
        {
            catalog = _cachedCatalog;
            return true;
        }

        _cachedCatalog = _cachedStaticTopology.WithDynamicValues(_latestDynamicValues);
        _cachedCatalogVersion = _catalogVersion;
        catalog = _cachedCatalog;
        return true;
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
                InvalidateCatalogLocked();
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
                    policyAllowsGpu = LhmSensorClassifier.ResolvePolicyAllowsGpu(_probePolicy.ActiveSubsystems);
                    allowWakeDiscreteGpu = _probePolicy.AllowWakeDiscreteGpu;
                    enableStorage = LhmSensorClassifier.ShouldEnableStorage(_probePolicy);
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

        (PawnIoDetectionResult _, long capturedGen) = ProbeAndCommitDriverStatus();

        lock (_readerSync)
        {
            List<MetricSample>? missingDriverSamples = null;
            bool closeReaderForMissingDriver = false;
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
                if (!_lastPawnIoStatus.DriverInstalled)
                {
                    closeReaderForMissingDriver = capturedGen == Volatile.Read(ref _driverProbeGeneration);
                    missingDriverSamples = new List<MetricSample>(requestedMetricIds.Count);
                    foreach (string metricId in requestedMetricIds)
                    {
                        missingDriverSamples.Add(LhmSensorClassifier.CreateUnavailableSample(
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

                    metricNeedsFanOrCooler = LhmSensorClassifier.RequestsFanOrCoolerMetrics(requestedMetricIds);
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

                    activeSubsystems = LhmSensorClassifier.ResolveEffectiveSubsystems(
                        requestedMetricIds,
                        _probePolicy.ActiveSubsystems,
                        voltageRequested && _cpuVoltageNeedsMotherboardSlowScan,
                        _probePolicy.PreferredSensors);

                    policyAllowsGpu = LhmSensorClassifier.ResolvePolicyAllowsGpu(_probePolicy.ActiveSubsystems);
                    enableStorage = LhmSensorClassifier.ShouldEnableStorage(_probePolicy);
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
                if (closeReaderForMissingDriver)
                {
                    _reader.Close();
                }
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
                            UpdateLatestDynamicValuesLocked(rawReadings);
                            _cachedCatalogVersion = -1;
                        }

                        _consecutiveReadFailures = 0;
                    }
                }
                else
                {
                    rawReadings = _reader.UpdateAndReadAll();
                    RedactedSensorCatalog redacted = RedactedSensorCatalog.FromRaw(LhmSensorClassifier.ConvertReadingsToCatalog(rawReadings));
                    lock (_sync)
                    {
                        _cachedCatalog = redacted;
                        _cachedCatalogVersion = _catalogVersion;
                        _cachedStaticTopology = redacted;
                        _cachedStaticTopologyVersion = _catalogVersion;
                        _cachedStaticTopologyAtMs = monotonicTimestampMs;
                        UpdateLatestDynamicValuesLocked(rawReadings);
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
                List<LhmGpuGroup> gpuGroups = LhmSensorClassifier.GroupGpuReadings(rawReadings, allowWakeDiscreteGpu);
                List<DeviceDescriptor> devices = LhmSensorClassifier.BuildDeviceDescriptors(rawReadings, gpuGroups);
                List<MetricSample> samples = new(requestedMetricIds.Count + Math.Max(0, gpuGroups.Count - 1));
                bool hasPrivilege = _hasElevatedDriverPrivilege();

                FanResolution? resolvedFans = null;
                if (LhmSensorClassifier.RequestsFanMetrics(requestedMetricIds))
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

    private void UpdateLatestDynamicValuesLocked(IReadOnlyList<RawHardwareSensorReading> rawReadings)
    {
        for (int i = 0; i < rawReadings.Count; i++)
        {
            RawHardwareSensorReading r = rawReadings[i];
            if (r.SkippedForSleep && string.Equals(r.SensorName, "__gpu_sleep_marker__", StringComparison.Ordinal))
            {
                continue;
            }

            string rawSensorId = !string.IsNullOrWhiteSpace(r.SensorIdentifier)
                ? r.SensorIdentifier!
                : $"{r.HardwareIdentifier}/{r.SensorType.ToString().ToLowerInvariant()}/{r.SensorName}";
            string redactedSensorId = DiagnosticRedactor.Redact(rawSensorId);
            double? val = r.SkippedForSleep ? null : LibreHardwareMonitorReader.SanitizeFinite(r.Value);
            double? maxVal = r.SkippedForSleep ? null : LibreHardwareMonitorReader.SanitizeFinite(r.MaxValue);
            _latestDynamicValues[redactedSensorId] = (val, maxVal);
        }
    }

    private void InvalidateCatalogLocked()
    {
        _cachedCatalogVersion = -1;
        _cachedStaticTopologyVersion = -1;
        _cachedStaticTopologyAtMs = long.MinValue;
        _latestDynamicValues.Clear();
    }

    private void InvalidateCatalogAndBumpVersionLocked()
    {
        Interlocked.Increment(ref _catalogVersion);
        InvalidateCatalogLocked();
    }

    private static ProviderSampleSnapshot BuildUnavailableSnapshot(
        IReadOnlyCollection<string> requestedMetricIds,
        long monotonicTimestampMs,
        string reason)
    {
        List<MetricSample> samples = new(requestedMetricIds.Count);
        foreach (string metricId in requestedMetricIds)
        {
            samples.Add(LhmSensorClassifier.CreateUnavailableSample(metricId, monotonicTimestampMs, reason));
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

/// <summary>
/// Typed wrapper guaranteeing that all cached catalog entries have passed through
/// <see cref="DiagnosticRedactor.Redact"/> before entering provider or pipe caches.
/// </summary>
internal sealed class RedactedSensorCatalog
{
    public static readonly RedactedSensorCatalog Empty = new(Array.Empty<SensorCatalogEntry>());

    public IReadOnlyList<SensorCatalogEntry> Entries { get; }
    public int Count => Entries.Count;

    private RedactedSensorCatalog(IReadOnlyList<SensorCatalogEntry> redactedEntries)
    {
        Entries = redactedEntries;
    }

    public static RedactedSensorCatalog FromRaw(IReadOnlyList<SensorCatalogEntry> rawEntries)
    {
        if (rawEntries.Count == 0)
        {
            return Empty;
        }

        SensorCatalogEntry[] redacted = new SensorCatalogEntry[rawEntries.Count];
        for (int i = 0; i < rawEntries.Count; i++)
        {
            redacted[i] = RedactEntry(rawEntries[i]);
        }

        return new RedactedSensorCatalog(redacted);
    }

    public RedactedSensorCatalog WithDynamicValues(
        IReadOnlyDictionary<string, (double? Value, double? MaxValue)> dynamicValues)
    {
        if (Entries.Count == 0 || dynamicValues.Count == 0)
        {
            return this;
        }

        SensorCatalogEntry[] updated = new SensorCatalogEntry[Entries.Count];
        bool anyChanged = false;
        for (int i = 0; i < Entries.Count; i++)
        {
            SensorCatalogEntry entry = Entries[i];
            if (dynamicValues.TryGetValue(entry.SensorId, out (double? Value, double? MaxValue) dyn) &&
                (entry.Value != dyn.Value || entry.MaxValue != dyn.MaxValue))
            {
                updated[i] = entry with { Value = dyn.Value, MaxValue = dyn.MaxValue };
                anyChanged = true;
            }
            else
            {
                updated[i] = entry;
            }
        }

        return anyChanged ? new RedactedSensorCatalog(updated) : this;
    }

    internal static SensorCatalogEntry RedactEntry(SensorCatalogEntry e) =>
        e with
        {
            HardwareId = DiagnosticRedactor.Redact(e.HardwareId),
            ParentHardwareId = e.ParentHardwareId is null ? null : DiagnosticRedactor.Redact(e.ParentHardwareId),
            HardwareName = DiagnosticRedactor.Redact(e.HardwareName),
            HardwareType = DiagnosticRedactor.Redact(e.HardwareType),
            SensorId = DiagnosticRedactor.Redact(e.SensorId),
            SensorName = DiagnosticRedactor.Redact(e.SensorName),
            SensorType = DiagnosticRedactor.Redact(e.SensorType),
            Unit = DiagnosticRedactor.Redact(e.Unit)
        };
}
