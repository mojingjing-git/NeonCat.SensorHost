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
            _reader.Close();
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
        lock (_sync)
        {
            return UpdateDriverStatusLocked(forceRefresh);
        }
    }

    public bool ApplyProbePolicy(SensorProbePolicyDto? policy)
    {
        if (policy is null)
        {
            return false;
        }

        lock (_sync)
        {
            ControllerProbeMode nextMode = ControllerProbePolicy.ParseMode(policy.ControllerProbeMode);
            bool modeChanged = nextMode != _controllerProbeMode;
            bool activeSubsystemsChanged = !SetEqualsOrdinalIgnoreCase(_probePolicy.ActiveSubsystems, policy.ActiveSubsystems);
            bool allowWakeChanged = _probePolicy.AllowWakeDiscreteGpu != policy.AllowWakeDiscreteGpu;
            bool diskModeChanged = !string.Equals(
                NormalizeDiskProbeMode(_probePolicy.DiskProbeMode),
                NormalizeDiskProbeMode(policy.DiskProbeMode),
                StringComparison.OrdinalIgnoreCase);
            bool excludeUsbChanged = _probePolicy.ExcludeUsbStorage != policy.ExcludeUsbStorage;
            bool exclusionsChanged = !SetEqualsOrdinalIgnoreCase(_probePolicy.ControllerExclusions, policy.ControllerExclusions);
            bool preferredSensorsChanged = !DictionaryEqualsOrdinalIgnoreCase(_probePolicy.PreferredSensors, policy.PreferredSensors);
            bool preferredVoltageChanged = !string.Equals(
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
                    Interlocked.Increment(ref _voltageGeneration);
                    InvalidateCatalogAndBumpVersionLocked();
                }
                else if (excludeUsbChanged || exclusionsChanged)
                {
                    InvalidateCatalogLocked();
                }
            }
            else if (modeChanged || activeSubsystemsChanged || allowWakeChanged || diskModeChanged || excludeUsbChanged || exclusionsChanged)
            {
                InvalidateCatalogLocked();
            }

            return true;
        }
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
            if (_powerSuspended)
            {
                return (_catalogVersion, Array.Empty<SensorCatalogEntry>());
            }

            _ = UpdateDriverStatusLocked();
            if (!_lastPawnIoStatus.DriverInstalled)
            {
                return (_catalogVersion, Array.Empty<SensorCatalogEntry>());
            }

            if (_cachedCatalogVersion == _catalogVersion && _cachedCatalog.Count > 0)
            {
                return (_catalogVersion, _cachedCatalog);
            }

            bool wasIdleSleeping = _idleSleeping;
            IReadOnlyList<SensorCatalogEntry> entries;
            try
            {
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
            }
            finally
            {
                if (wasIdleSleeping)
                {
                    _reader.Close();
                }
            }

            _cachedCatalog = entries.Select(static e => e with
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

        lock (_sync)
        {
            bool shouldRebuildNow = reopenHardwareNow && !_idleSleeping;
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
            InvalidateCatalogAndBumpVersionLocked();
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
            _ = UpdateDriverStatusLocked();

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

            ReadingBucketIndex bucketIndex = ReadingBucketIndex.Build(rawReadings);
            List<LhmGpuGroup> gpuGroups = GroupGpuReadings(rawReadings, _probePolicy.AllowWakeDiscreteGpu);
            List<DeviceDescriptor> devices = BuildDeviceDescriptors(rawReadings, gpuGroups);
            List<MetricSample> samples = new(requestedMetricIds.Count + Math.Max(0, gpuGroups.Count - 1));
            bool hasPrivilege = _hasElevatedDriverPrivilege();

            FanResolution? resolvedFans = null;
            if (RequestsFanMetrics(requestedMetricIds))
            {
                resolvedFans = ResolveFans(
                    bucketIndex.GetBySensorType(SensorType.Fan),
                    _probePolicy.PreferredSensors,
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
