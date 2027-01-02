using System.Security.Principal;
using System.Text.RegularExpressions;
using NeonCat.Contracts;
using NeonCat.Protocol;

namespace NeonCat.SensorHost.Server;

public sealed class SensorHostConfiguration
{
    public string PipeName { get; init; } = SensorProtocolConstants.OfficialPipeName;
    public string ServiceVersion { get; init; } = "0.1.0";
    public string HostIdentityMode { get; init; } = "RestrictedWindowsService";
    public SecurityIdentifier? OwnerServiceSid { get; init; }
    public SecurityIdentifier? RestrictedServiceSid { get; init; }
    public SecurityIdentifier? AuthorizedClientSid { get; init; }
    public IReadOnlyCollection<SecurityIdentifier>? AllowedClientSids { get; init; }
    public uint? AllowedClientSessionId { get; init; }
    public bool EnforceInteractiveClientSession { get; init; }
    public bool RequireIdentificationSqos { get; init; } = true;
    public IReadOnlyCollection<SensorCapabilityKind> AuthorizedCapabilities { get; init; } =
        [SensorCapabilityKind.BaselineUserMode, SensorCapabilityKind.AdvancedHardwareSensors];
    public uint MaxPipeInstances { get; init; } = 8;
    public int OutboundSendQueueCapacity { get; init; } = 16;
    public int FirstFrameTimeoutMs { get; init; } = 5_000;
    public int SessionIdleTimeoutMs { get; init; } = 30_000;
    public int OutboundWriteTimeoutMs { get; init; } = 5_000;
    public int MinSampleCacheMs { get; init; } = 500;
    public long IdleSleepThresholdMs { get; init; } = IdleSleepController.DefaultIdleThresholdMs;
    public int IdleMonitorTickMs { get; init; } = 500;
}

/// <summary>
/// Redacts local file paths, Windows SIDs, and command-line fragments from diagnostic strings
/// so no sensitive host metadata leaks over the read-only sensor pipe.
/// </summary>
public static partial class DiagnosticRedactor
{
    [GeneratedRegex(@"[A-Za-z]:\\[^\s""',;]+", RegexOptions.Compiled)]
    private static partial Regex WindowsPathRegex();

    [GeneratedRegex(@"\\\\[^\s""',;]+", RegexOptions.Compiled)]
    private static partial Regex UncPathRegex();

    [GeneratedRegex(@"S-1-\d+(?:-\d+)+", RegexOptions.Compiled)]
    private static partial Regex WindowsSidRegex();

    public static string Redact(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        string s = WindowsPathRegex().Replace(raw, "<redacted-path>");
        s = UncPathRegex().Replace(s, "<redacted-unc>");
        s = WindowsSidRegex().Replace(s, "<redacted-sid>");
        return s.Length <= 160 ? s : s[..160];
    }
}
