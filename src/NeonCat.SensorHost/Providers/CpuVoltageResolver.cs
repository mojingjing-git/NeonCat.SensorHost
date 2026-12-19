using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace NeonCat.SensorHost.Providers;

/// <summary>
/// Semantic classification of CPU voltage sensor candidates.
/// Priority order: MeasuredCoreRail &gt; MotherboardVcore &gt; RequestedVid.
/// Ambiguous rails are never auto-selected; Excluded rails are never accepted.
/// </summary>
public enum CpuVoltageSourceKind
{
    Unknown = 0,
    MeasuredCoreRail = 1,
    MotherboardVcore = 2,
    RequestedVid = 3,
    Ambiguous = 4,
    Excluded = 5
}

public enum CpuVoltageHardwareLevel
{
    Unknown = 0,
    Cpu = 1,
    SuperIO = 2,
    Motherboard = 3,
    Other = 4
}

public enum CpuVoltageGranularity
{
    Rail = 0,
    PerCore = 1
}

public sealed record CpuVoltageCandidate(
    string SensorName,
    string SensorIdentifier,
    string HardwareIdentifier,
    string HardwareName,
    CpuVoltageHardwareLevel HardwareLevel,
    double? Value,
    long? ObservedTimestampMs = null,
    CpuVoltageGranularity? Granularity = null);

public sealed record CpuVoltageQuery(
    IReadOnlyList<CpuVoltageCandidate> Candidates,
    long Generation,
    string? PreferredSensorIdentifier = null,
    long? NowTimestampMs = null,
    long? MaxAgeMs = null,
    bool AllowReferenceOnly = true);

public sealed record CpuVoltageResolution(
    long Generation,
    bool IsAvailable,
    bool IsValid,
    bool IsReferenceOnly,
    double? Value,
    CpuVoltageSourceKind SourceKind,
    string SourceLabel,
    string? AggregationNote,
    string? HardwareIdentifier,
    string? SensorIdentifier,
    string? SensorName,
    long? ObservedTimestampMs,
    bool IsZeroSuspect,
    bool NeedsMotherboardSlowScan,
    string? MissingReason,
    bool WasReused = false)
{
    public bool IsMotherboardSource =>
        SourceKind == CpuVoltageSourceKind.MotherboardVcore || NeedsMotherboardSlowScan;
}

/// <summary>
/// Deterministic, pure CPU voltage selector distinguishing processor core rail telemetry,
/// motherboard Vcore ADC readings, processor-requested VID reference values, ambiguous labels,
/// and non-core voltage rails.
/// </summary>
public sealed partial class CpuVoltageResolver
{
    public const string ReferenceCpuVidReason = "reference:cpu_vid";
    public const string ReferenceAmbiguousReason = "reference:cpu_voltage_ambiguous";
    public const int MotherboardSlowScanIntervalMs = 3000;

    private static readonly string[] ExcludedWholeTokens =
    [
        "gt", "sa", "vccsa", "ram", "vram", "gpu", "vin"
    ];

    private static readonly string[] ExcludedPhrases =
    [
        "soc", "aux", "dimm", "dram", "vbat", "battery", "cmos", "chipset", "pch",
        "termination", "vddio", "vref", "vtt", "vsmisc", "standby", "northbridge",
        "avcc", "avsb", "3vcc", "vcc3v", "vsb3v", "vsb", "vdd", "vddp",
        "12v", "5v", "3.3v", "1.8v", "1,8v", "mos", "system agent", "cpu i/o",
        "vin0", "vin1", "vin2", "vin3", "vin4", "vin5", "vin6", "vin7",
        "vin8", "vin9", "vin10", "vin11", "vin12", "vin13", "vin14", "vin15"
    ];

    private readonly object _sync = new();
    private long _cachedGeneration = long.MinValue;
    private string? _cachedPreferredIdentifier;
    private CpuVoltageQuery? _cachedQuery;
    private string? _cachedFingerprint;
    private CpuVoltageResolution? _cachedResult;

    public CpuVoltageResolution Resolve(CpuVoltageQuery query)
    {
        ArgumentNullException.ThrowIfNull(query);

        lock (_sync)
        {
            if (_cachedResult is not null &&
                _cachedGeneration == query.Generation &&
                string.Equals(_cachedPreferredIdentifier, query.PreferredSensorIdentifier, StringComparison.OrdinalIgnoreCase))
            {
                _cachedFingerprint ??= _cachedQuery is not null ? BuildFingerprint(_cachedQuery) : null;
                string incomingFingerprint = BuildFingerprint(query);
                if (string.Equals(_cachedFingerprint, incomingFingerprint, StringComparison.Ordinal))
                {
                    return _cachedResult with { WasReused = true };
                }
            }
        }

        CpuVoltageResolution computed = Compute(query);

        lock (_sync)
        {
            _cachedResult = computed;
            _cachedGeneration = query.Generation;
            _cachedPreferredIdentifier = query.PreferredSensorIdentifier;
            _cachedQuery = query;
            _cachedFingerprint = null;
        }

        return computed;
    }

    public void Reset()
    {
        lock (_sync)
        {
            _cachedResult = null;
            _cachedGeneration = long.MinValue;
            _cachedPreferredIdentifier = null;
            _cachedQuery = null;
            _cachedFingerprint = null;
        }
    }

    /// <summary>
    /// Classifies a voltage candidate into one of the five semantic buckets.
    /// </summary>
    public static CpuVoltageSourceKind Classify(
        CpuVoltageHardwareLevel level,
        string? sensorName,
        out CpuVoltageGranularity granularity)
    {
        granularity = CpuVoltageGranularity.Rail;
        string name = (sensorName ?? string.Empty).Trim();
        if (name.Length == 0)
        {
            return CpuVoltageSourceKind.Unknown;
        }

        if (level == CpuVoltageHardwareLevel.Other || IsExcludedRail(name))
        {
            return CpuVoltageSourceKind.Excluded;
        }

        if (level == CpuVoltageHardwareLevel.Cpu)
        {
            if (string.Equals(name, "CPU Core", StringComparison.OrdinalIgnoreCase))
            {
                granularity = CpuVoltageGranularity.Rail;
                return CpuVoltageSourceKind.MeasuredCoreRail;
            }

            if (PerCoreNameRegex().IsMatch(name) && !VidWordRegex().IsMatch(name))
            {
                granularity = CpuVoltageGranularity.PerCore;
                return CpuVoltageSourceKind.MeasuredCoreRail;
            }
        }

        if (VidWordRegex().IsMatch(name))
        {
            granularity = PerCoreNameRegex().IsMatch(name)
                ? CpuVoltageGranularity.PerCore
                : CpuVoltageGranularity.Rail;
            return CpuVoltageSourceKind.RequestedVid;
        }

        if (level == CpuVoltageHardwareLevel.Cpu &&
            (name.Contains("SVI", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(name, "CPU Cores", StringComparison.OrdinalIgnoreCase)))
        {
            granularity = CpuVoltageGranularity.Rail;
            return CpuVoltageSourceKind.RequestedVid;
        }

        if ((level is CpuVoltageHardwareLevel.SuperIO or CpuVoltageHardwareLevel.Motherboard) &&
            VcoreWordRegex().IsMatch(name))
        {
            granularity = CpuVoltageGranularity.Rail;
            return CpuVoltageSourceKind.MotherboardVcore;
        }

        return CpuVoltageSourceKind.Ambiguous;
    }

    /// <summary>
    /// Validates finite non-negative readings; 0 V is permitted (with IsZeroSuspect) to represent gated/sleeping cores.
    /// </summary>
    public static bool IsValueValid(CpuVoltageSourceKind kind, double? value)
    {
        if (kind is CpuVoltageSourceKind.Excluded or CpuVoltageSourceKind.Unknown)
        {
            return false;
        }

        if (!value.HasValue)
        {
            return false;
        }

        double v = value.Value;
        return double.IsFinite(v) && v >= 0.0;
    }

    /// <summary>
    /// Determines whether resolving CPU voltage requires pulling up the 3-second motherboard/SuperIO slow scan.
    /// </summary>
    public static bool NeedsMotherboardSlowScan(
        IReadOnlyList<CpuVoltageCandidate>? candidates,
        string? preferredSensorIdentifier)
    {
        if (!string.IsNullOrWhiteSpace(preferredSensorIdentifier))
        {
            string wanted = preferredSensorIdentifier.Trim();
            if (candidates is not null)
            {
                foreach (CpuVoltageCandidate c in candidates)
                {
                    if (MatchesPreferred(c, wanted))
                    {
                        return c.HardwareLevel is CpuVoltageHardwareLevel.SuperIO or CpuVoltageHardwareLevel.Motherboard;
                    }
                }
            }

            return wanted.Contains("/lpc/", StringComparison.OrdinalIgnoreCase) ||
                   wanted.Contains("/mainboard/", StringComparison.OrdinalIgnoreCase) ||
                   wanted.Contains("/motherboard/", StringComparison.OrdinalIgnoreCase) ||
                   VcoreWordRegex().IsMatch(wanted);
        }

        if (candidates is null || candidates.Count == 0)
        {
            // No candidates observed yet; allow motherboard discovery on slow scan.
            return true;
        }

        bool hasCpuMeasuredRail = false;
        bool hasMotherboardVcore = false;
        foreach (CpuVoltageCandidate c in candidates)
        {
            CpuVoltageSourceKind kind = Classify(c.HardwareLevel, c.SensorName, out _);
            if (kind == CpuVoltageSourceKind.MeasuredCoreRail && IsValueValid(kind, c.Value))
            {
                hasCpuMeasuredRail = true;
            }
            else if (kind == CpuVoltageSourceKind.MotherboardVcore)
            {
                hasMotherboardVcore = true;
            }
        }

        return !hasCpuMeasuredRail && hasMotherboardVcore;
    }

    private static CpuVoltageResolution Compute(CpuVoltageQuery query)
    {
        IReadOnlyList<CpuVoltageCandidate> input = query.Candidates ?? Array.Empty<CpuVoltageCandidate>();
        List<(CpuVoltageCandidate Candidate, CpuVoltageSourceKind Kind, CpuVoltageGranularity Granularity)> classified = new(input.Count);

        foreach (CpuVoltageCandidate c in input)
        {
            if (c is null)
            {
                continue;
            }

            CpuVoltageSourceKind kind = Classify(c.HardwareLevel, c.SensorName, out CpuVoltageGranularity granularity);
            if (c.Granularity.HasValue)
            {
                granularity = c.Granularity.Value;
            }

            classified.Add((c, kind, granularity));
        }

        // 1. Explicit manual sensor override (highest priority; never silently falls back to a different meaning).
        if (!string.IsNullOrWhiteSpace(query.PreferredSensorIdentifier))
        {
            string wanted = query.PreferredSensorIdentifier.Trim();
            var pickedEntry = classified
                .Where(t => MatchesPreferred(t.Candidate, wanted))
                .OrderBy(t => t.Candidate.SensorIdentifier ?? string.Empty, StringComparer.Ordinal)
                .FirstOrDefault();

            if (pickedEntry.Candidate is null)
            {
                return BuildMissing(query.Generation, "PREFERRED_SENSOR_NOT_FOUND");
            }

            if (pickedEntry.Kind == CpuVoltageSourceKind.Excluded)
            {
                return BuildMissing(query.Generation, "PREFERRED_SENSOR_EXCLUDED");
            }

            if (!IsValueValid(pickedEntry.Kind, pickedEntry.Candidate.Value))
            {
                return BuildMissing(query.Generation, "PREFERRED_SENSOR_VALUE_INVALID");
            }

            return BuildAvailable(
                query.Generation,
                pickedEntry.Candidate,
                pickedEntry.Kind,
                pickedEntry.Granularity,
                aggregationNote: null);
        }

        // 2. Automatic resolution: MeasuredCoreRail > MotherboardVcore > RequestedVid (never auto-select Ambiguous or Excluded).
        List<(CpuVoltageCandidate Candidate, CpuVoltageSourceKind Kind, CpuVoltageGranularity Granularity)> usable = [];
        bool sawInvalid = false;
        bool sawStale = false;
        bool sawAmbiguous = false;

        foreach (var entry in classified)
        {
            if (entry.Kind is CpuVoltageSourceKind.Excluded or CpuVoltageSourceKind.Unknown)
            {
                continue;
            }

            if (entry.Kind == CpuVoltageSourceKind.Ambiguous)
            {
                sawAmbiguous = true;
                continue;
            }

            if (entry.Kind == CpuVoltageSourceKind.RequestedVid && !query.AllowReferenceOnly)
            {
                continue;
            }

            if (!IsValueValid(entry.Kind, entry.Candidate.Value))
            {
                sawInvalid = true;
                continue;
            }

            if (query.MaxAgeMs.HasValue && query.NowTimestampMs.HasValue)
            {
                if (!entry.Candidate.ObservedTimestampMs.HasValue ||
                    query.NowTimestampMs.Value - entry.Candidate.ObservedTimestampMs.Value > query.MaxAgeMs.Value)
                {
                    sawStale = true;
                    continue;
                }
            }

            usable.Add(entry);
        }

        if (usable.Count == 0)
        {
            if (sawStale)
            {
                return BuildMissing(query.Generation, "CPU_VOLTAGE_STALE");
            }
            if (sawInvalid)
            {
                return BuildMissing(query.Generation, "CPU_VOLTAGE_INVALID");
            }
            if (sawAmbiguous)
            {
                return BuildMissing(query.Generation, "CPU_VOLTAGE_AMBIGUOUS_ONLY");
            }

            return BuildMissing(query.Generation, "SENSOR_NOT_FOUND");
        }

        List<(CpuVoltageCandidate Candidate, CpuVoltageSourceKind Kind, CpuVoltageGranularity Granularity)> ordered = usable
            .OrderBy(static t => (int)t.Kind)
            .ThenBy(static t => t.Candidate.HardwareLevel == CpuVoltageHardwareLevel.Cpu ? 0 : 1)
            .ThenBy(static t => (int)t.Granularity)
            .ThenBy(static t => t.Candidate.SensorIdentifier ?? string.Empty, StringComparer.Ordinal)
            .ToList();

        var best = ordered[0];
        bool bestIsCpu = best.Candidate.HardwareLevel == CpuVoltageHardwareLevel.Cpu;
        List<(CpuVoltageCandidate Candidate, CpuVoltageSourceKind Kind, CpuVoltageGranularity Granularity)> peerGroup = ordered
            .Where(t => t.Kind == best.Kind &&
                        t.Granularity == best.Granularity &&
                        (t.Candidate.HardwareLevel == CpuVoltageHardwareLevel.Cpu) == bestIsCpu)
            .ToList();

        // Multi-core sensors: explicitly select the highest core voltage (tie-breaking deterministically by SensorIdentifier).
        if (peerGroup.Count > 1 && best.Granularity == CpuVoltageGranularity.PerCore)
        {
            var maxCore = peerGroup
                .OrderByDescending(static t => t.Candidate.Value ?? double.MinValue)
                .ThenBy(static t => t.Candidate.SensorIdentifier ?? string.Empty, StringComparer.Ordinal)
                .First();

            string note = best.Kind == CpuVoltageSourceKind.RequestedVid
                ? $"max_core_vid({peerGroup.Count})"
                : $"max_core_voltage({peerGroup.Count})";

            return BuildAvailable(query.Generation, maxCore.Candidate, best.Kind, best.Granularity, note);
        }

        if (peerGroup.Count > 1)
        {
            string note = $"deterministic_first_by_id({peerGroup.Count})";
            return BuildAvailable(query.Generation, peerGroup[0].Candidate, best.Kind, best.Granularity, note);
        }

        return BuildAvailable(query.Generation, best.Candidate, best.Kind, best.Granularity, aggregationNote: null);
    }

    private static CpuVoltageResolution BuildAvailable(
        long generation,
        CpuVoltageCandidate candidate,
        CpuVoltageSourceKind kind,
        CpuVoltageGranularity granularity,
        string? aggregationNote)
    {
        double value = candidate.Value ?? 0.0;
        bool referenceOnly = kind is CpuVoltageSourceKind.RequestedVid or CpuVoltageSourceKind.Ambiguous;
        bool fromMotherboard = candidate.HardwareLevel is CpuVoltageHardwareLevel.SuperIO or CpuVoltageHardwareLevel.Motherboard;

        string label = kind switch
        {
            CpuVoltageSourceKind.MeasuredCoreRail => "CPU Core Voltage (Measured Rail)",
            CpuVoltageSourceKind.MotherboardVcore => "CPU Core Voltage (Motherboard Vcore)",
            CpuVoltageSourceKind.RequestedVid => "CPU VID (Requested Reference)",
            CpuVoltageSourceKind.Ambiguous => "CPU Voltage (Unverified Source)",
            _ => "CPU Voltage"
        };

        return new CpuVoltageResolution(
            Generation: generation,
            IsAvailable: true,
            IsValid: true,
            IsReferenceOnly: referenceOnly,
            Value: value,
            SourceKind: kind,
            SourceLabel: label,
            AggregationNote: aggregationNote,
            HardwareIdentifier: candidate.HardwareIdentifier,
            SensorIdentifier: candidate.SensorIdentifier,
            SensorName: candidate.SensorName,
            ObservedTimestampMs: candidate.ObservedTimestampMs,
            IsZeroSuspect: value == 0.0,
            NeedsMotherboardSlowScan: fromMotherboard,
            MissingReason: null,
            WasReused: false);
    }

    private static CpuVoltageResolution BuildMissing(long generation, string reason) =>
        new(
            Generation: generation,
            IsAvailable: false,
            IsValid: false,
            IsReferenceOnly: false,
            Value: null,
            SourceKind: CpuVoltageSourceKind.Unknown,
            SourceLabel: string.Empty,
            AggregationNote: null,
            HardwareIdentifier: null,
            SensorIdentifier: null,
            SensorName: null,
            ObservedTimestampMs: null,
            IsZeroSuspect: false,
            NeedsMotherboardSlowScan: false,
            MissingReason: reason,
            WasReused: false);

    private static bool MatchesPreferred(CpuVoltageCandidate candidate, string wanted)
    {
        if (string.Equals(candidate.SensorIdentifier, wanted, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(candidate.HardwareName) && !string.IsNullOrWhiteSpace(candidate.SensorName))
        {
            string composite = $"[{candidate.HardwareName}] {candidate.SensorName}";
            if (string.Equals(composite, wanted, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string BuildFingerprint(CpuVoltageQuery query)
    {
        StringBuilder sb = new(256);
        sb.Append(query.Generation).Append('|');
        sb.Append(query.PreferredSensorIdentifier ?? string.Empty).Append('|');
        sb.Append(query.AllowReferenceOnly ? '1' : '0').Append('|');
        sb.Append(query.MaxAgeMs?.ToString(CultureInfo.InvariantCulture) ?? "-").Append('|');

        IEnumerable<string> parts = (query.Candidates ?? Array.Empty<CpuVoltageCandidate>())
            .Where(static c => c is not null)
            .Select(static c => string.Join("~",
                c.SensorIdentifier ?? string.Empty,
                c.HardwareIdentifier ?? string.Empty,
                c.HardwareLevel.ToString(),
                c.Value?.ToString("R", CultureInfo.InvariantCulture) ?? string.Empty,
                c.ObservedTimestampMs?.ToString(CultureInfo.InvariantCulture) ?? string.Empty))
            .OrderBy(static s => s, StringComparer.Ordinal);

        foreach (string part in parts)
        {
            sb.Append(part).Append(';');
        }

        return sb.ToString();
    }

    private static bool IsExcludedRail(string name)
    {
        string lower = name.ToLowerInvariant();
        foreach (string phrase in ExcludedPhrases)
        {
            if (lower.Contains(phrase, StringComparison.Ordinal))
            {
                return true;
            }
        }

        foreach (string token in ExcludedWholeTokens)
        {
            if (HasWholeToken(lower, token))
            {
                return true;
            }
        }

        return VinNumberRegex().IsMatch(lower);
    }

    private static bool HasWholeToken(string lowerName, string token)
    {
        int idx = 0;
        while (idx < lowerName.Length)
        {
            int found = lowerName.IndexOf(token, idx, StringComparison.Ordinal);
            if (found < 0)
            {
                return false;
            }

            bool leftOk = found == 0 || !IsTokenChar(lowerName[found - 1]);
            int end = found + token.Length;
            bool rightOk = end >= lowerName.Length || !IsTokenChar(lowerName[end]);
            if (leftOk && rightOk)
            {
                return true;
            }

            idx = found + 1;
        }

        return false;
    }

    private static bool IsTokenChar(char c) =>
        char.IsLetterOrDigit(c) || c == '_' || c == '#';

    [GeneratedRegex(@"\bVID\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex VidWordRegex();

    [GeneratedRegex(@"\b(core|p-core|e-core|cpu core)\s*#\s*\d+\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PerCoreNameRegex();

    [GeneratedRegex(@"\bVCORE\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex VcoreWordRegex();

    [GeneratedRegex(@"\bvin\d*\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex VinNumberRegex();
}
