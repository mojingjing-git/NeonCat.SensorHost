using LibreHardwareMonitor.Hardware;
using NeonCat.SensorHost.Providers;

namespace NeonCat.SensorHost.Tests;

internal sealed class FakeGpuPowerProbe : IGpuPowerStateProbe
{
    private readonly Dictionary<string, string> _states;
    private readonly Dictionary<string, SleepingGpuInfo> _metadata = new(StringComparer.OrdinalIgnoreCase);

    public FakeGpuPowerProbe(Dictionary<string, string>? states = null)
    {
        _states = states is null
            ? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, string>(states, StringComparer.OrdinalIgnoreCase);
    }

    public void SetState(string pnpId, string state) => _states[pnpId] = state;

    public void RegisterGpu(
        string pnpId,
        string deviceName,
        bool isDiscrete,
        string powerState,
        int? pciBus = null,
        int? pciDevice = null,
        int? pciFunction = null)
    {
        string normalized = GpuPowerStateProbe.NormalizePnpInstanceId(pnpId) ?? pnpId;
        (uint ven, uint dev) = GpuPowerStateProbe.ParsePciVenDev(normalized);
        (string vendor, _) = GpuPowerStateProbe.InferVendorAndDiscrete(ven, deviceName);
        _states[normalized] = powerState;
        _metadata[normalized] = new SleepingGpuInfo(
            PnpInstanceId: normalized,
            DeviceName: deviceName,
            Vendor: vendor,
            VendorId: ven,
            DeviceIdHex: dev,
            PciBus: pciBus,
            PciDevice: pciDevice,
            PciFunction: pciFunction,
            IsDiscrete: isDiscrete,
            PowerState: powerState);
    }

    public string QueryPowerState(string? rawOrNormalizedPnpInstanceId)
    {
        if (string.IsNullOrWhiteSpace(rawOrNormalizedPnpInstanceId))
        {
            return GpuPowerStateProbe.PowerStateUnknown;
        }

        string normalized = GpuPowerStateProbe.NormalizePnpInstanceId(rawOrNormalizedPnpInstanceId) ?? rawOrNormalizedPnpInstanceId;
        return _states.TryGetValue(normalized, out string? state) || _states.TryGetValue(rawOrNormalizedPnpInstanceId, out state)
            ? state
            : GpuPowerStateProbe.PowerStateUnknown;
    }

    public IReadOnlyList<SleepingGpuInfo> InspectPresentGpus()
    {
        if (_states.Count == 0)
        {
            return Array.Empty<SleepingGpuInfo>();
        }

        List<SleepingGpuInfo> list = new(_states.Count);
        foreach ((string rawKey, string state) in _states)
        {
            string normalized = GpuPowerStateProbe.NormalizePnpInstanceId(rawKey) ?? rawKey;
            if (_metadata.TryGetValue(normalized, out SleepingGpuInfo? meta))
            {
                list.Add(meta with { PowerState = state });
                continue;
            }

            (uint ven, uint dev) = GpuPowerStateProbe.ParsePciVenDev(normalized);
            (string vendor, bool isDiscrete) = GpuPowerStateProbe.InferVendorAndDiscrete(ven, deviceName: null);
            string fallbackName = ven switch
            {
                0x10DE => $"NVIDIA GeForce GPU ({dev:X4})",
                0x1002 => $"AMD Radeon RX GPU ({dev:X4})",
                0x8086 => $"Intel(R) Graphics ({dev:X4})",
                _ => $"Display Adapter ({dev:X4})"
            };

            list.Add(new SleepingGpuInfo(
                PnpInstanceId: normalized,
                DeviceName: fallbackName,
                Vendor: vendor,
                VendorId: ven,
                DeviceIdHex: dev,
                PciBus: null,
                PciDevice: null,
                PciFunction: null,
                IsDiscrete: isDiscrete,
                PowerState: state));
        }

        return list;
    }
}

internal sealed class FakeLhmSession : ILhmComputerSession
{
    private readonly IReadOnlyList<IHardware> _hardware;
    private readonly Action<FakeLhmSession>? _onOpen;
    private readonly bool _respectSubsystemFlags;

    public bool IsCpuEnabled { get; set; }
    public bool IsMotherboardEnabled { get; set; }
    public bool IsControllerEnabled { get; set; }
    public bool IsGpuEnabled { get; set; }
    public bool IsStorageEnabled { get; set; }
    public bool Opened { get; private set; }
    public bool Closed { get; private set; }

    public IReadOnlyList<IHardware> Hardware => !_respectSubsystemFlags
        ? _hardware
        : _hardware.Where(hw =>
            (!LhmSensorClassifier.IsGpuHardwareType(hw.HardwareType) || IsGpuEnabled) &&
            (hw.HardwareType != HardwareType.Storage || IsStorageEnabled) &&
            (hw.HardwareType != HardwareType.Cooler || IsControllerEnabled) &&
            (hw.HardwareType != HardwareType.Cpu || IsCpuEnabled) &&
            (hw.HardwareType is not (HardwareType.Motherboard or HardwareType.SuperIO or HardwareType.EmbeddedController) || IsMotherboardEnabled))
            .ToArray();

    public IEnumerable<FakeLhmSensor> AllSensors => EnumerateSensors(Hardware);

    public FakeLhmSession(
        IReadOnlyList<IHardware> hardware,
        Action<FakeLhmSession>? onOpen = null,
        bool respectSubsystemFlags = false)
    {
        _hardware = hardware;
        _onOpen = onOpen;
        _respectSubsystemFlags = respectSubsystemFlags;
    }

    public void Open()
    {
        Opened = true;
        _onOpen?.Invoke(this);
    }

    public void Close() => Closed = true;

    public void Accept(IVisitor visitor)
    {
        foreach (IHardware hw in _hardware)
        {
            hw.Accept(visitor);
        }
    }

    public void Dispose() => Close();

    private static IEnumerable<FakeLhmSensor> EnumerateSensors(IEnumerable<IHardware> hardwareList)
    {
        foreach (IHardware hw in hardwareList)
        {
            foreach (ISensor s in hw.Sensors)
            {
                if (s is FakeLhmSensor fs)
                {
                    yield return fs;
                }
            }

            foreach (FakeLhmSensor sub in EnumerateSensors(hw.SubHardware))
            {
                yield return sub;
            }
        }
    }
}

internal sealed class FakeLhmHardware : IHardware
{
    private readonly Action<FakeLhmHardware>? _onUpdate;
    private readonly IHardware[] _subHardware;

    public string Name { get; set; }
    public Identifier Identifier { get; }
    public HardwareType HardwareType { get; }
    public IHardware? Parent { get; private set; }
    public IDictionary<string, string> Properties { get; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    public List<FakeLhmSensor> MutableSensors { get; }
    public ISensor[] Sensors => MutableSensors.Cast<ISensor>().ToArray();
    public IHardware[] SubHardware => _subHardware;
    public int UpdateCount { get; private set; }

    public event SensorEventHandler? SensorAdded { add { } remove { } }
    public event SensorEventHandler? SensorRemoved { add { } remove { } }

    public FakeLhmHardware(
        string name,
        string identifier,
        HardwareType hardwareType,
        IEnumerable<FakeLhmSensor> sensors,
        IEnumerable<FakeLhmHardware>? subHardware = null,
        string? deviceId = null,
        Action<FakeLhmHardware>? onUpdate = null)
    {
        Name = name;
        Identifier = ParseIdentifier(identifier);
        HardwareType = hardwareType;
        MutableSensors = [.. sensors];
        foreach (FakeLhmSensor s in MutableSensors)
        {
            s.AttachHardware(this);
        }

        FakeLhmHardware[] subs = subHardware?.ToArray() ?? [];
        foreach (FakeLhmHardware sub in subs)
        {
            sub.Parent = this;
        }
        _subHardware = subs;

        if (!string.IsNullOrWhiteSpace(deviceId))
        {
            Properties["DeviceId"] = deviceId;
        }

        _onUpdate = onUpdate;
    }

    public void Update()
    {
        UpdateCount++;
        _onUpdate?.Invoke(this);
    }

    public string GetReport() => string.Empty;

    public void Accept(IVisitor visitor) => visitor.VisitHardware(this);

    public void Traverse(IVisitor visitor)
    {
        foreach (ISensor s in Sensors)
        {
            s.Accept(visitor);
        }

        foreach (IHardware sub in _subHardware)
        {
            sub.Accept(visitor);
        }
    }

    private static Identifier ParseIdentifier(string id)
    {
        string[] parts = id.Trim('/').Split('/', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length > 0 ? new Identifier(parts) : new Identifier("hw");
    }
}

internal sealed class FakeLhmSensor : ISensor
{
    public IHardware Hardware { get; private set; } = null!;
    public IControl Control => null!;
    public Identifier Identifier { get; }
    public int Index { get; }
    public bool IsDefaultHidden => false;
    public float? Max { get; set; }
    public float? Min { get; set; }
    public string Name { get; set; }
    public IReadOnlyList<IParameter> Parameters => Array.Empty<IParameter>();
    public SensorType SensorType { get; }
    public float? Value { get; set; }
    public IEnumerable<SensorValue> Values => Array.Empty<SensorValue>();
    public TimeSpan ValuesTimeWindow { get; set; }

    public FakeLhmSensor(
        string name,
        string identifier,
        SensorType sensorType,
        float? value,
        TimeSpan? valuesTimeWindow = null)
    {
        Name = name;
        Identifier = ParseIdentifier(identifier);
        SensorType = sensorType;
        Value = value;
        Max = value;
        Min = value;
        ValuesTimeWindow = valuesTimeWindow ?? TimeSpan.FromHours(24);
    }

    internal void AttachHardware(IHardware hw) => Hardware = hw;
    public void ResetMin() => Min = Value;
    public void ResetMax() => Max = Value;
    public void ClearValues() { }
    public void Accept(IVisitor visitor) => visitor.VisitSensor(this);
    public void Traverse(IVisitor visitor) { }

    private static Identifier ParseIdentifier(string id)
    {
        string[] parts = id.Trim('/').Split('/', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length > 0 ? new Identifier(parts) : new Identifier("sensor");
    }
}
