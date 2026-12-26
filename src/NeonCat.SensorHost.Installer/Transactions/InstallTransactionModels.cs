using System.Text.Json.Serialization;

namespace NeonCat.SensorHost.Installer.Transactions;

public enum InstallTransactionState
{
    Pending = 0,
    Verified = 1,
    Staged = 2,
    Installed = 3,
    ServiceStopped = 4,
    ServiceConfigurationSwitched = 5,
    HealthChecked = 6,
    Committed = 7,
    RollingBack = 8,
    RolledBack = 9,
    Failed = 10
}

public enum SensorHostInstallLifecycleState
{
    Active = 0,
    Disabled = 1,
    Uninstalled = 2
}

public enum ServiceAccountMode
{
    RestrictedLocalService = 0,
    LocalSystemWithServiceSid = 1
}

public sealed record ManifestFileEntry(
    string RelativePath,
    long SizeBytes,
    string Sha256Hex);

public sealed record RollbackPolicy(
    bool AllowControlledRollback,
    long MinimumAllowedMonotonicVersion);

public sealed record DeploymentManifest(
    int SchemaVersion,
    string PackageId,
    string Version,
    long MonotonicVersion,
    RollbackPolicy RollbackPolicy,
    IReadOnlyList<ManifestFileEntry> Files,
    string SignedAtUtc);

public sealed record SignedManifestEnvelope(
    string Algorithm,
    string KeyId,
    string PayloadBase64,
    string SignatureBase64);

public sealed record TransactionStateTransition(
    InstallTransactionState State,
    string TimestampUtc,
    string Detail);

public sealed record LiveServiceStatus(
    bool Exists,
    string RuntimeState,
    uint ProcessId,
    string? BinaryCommandLine,
    string? ProcessImagePath);

public sealed record InstallTransactionRecord(
    string TransactionId,
    string PackageId,
    string TargetVersion,
    long TargetMonotonicVersion,
    string? PreviousVersion,
    long? PreviousMonotonicVersion,
    string? PreviousVersionDirectory,
    string? TargetVersionDirectory,
    InstallTransactionState CurrentState,
    string? FailureCode,
    string? FailureDetail,
    IReadOnlyList<TransactionStateTransition> TransitionHistory)
{
    public bool HasCapturedPreviousReleaseSnapshot { get; init; }
    public bool WasFirstInstall { get; init; }
    public string? StagingDirectory { get; init; }
    public bool CandidateDirectoryOwnedByTx { get; init; }
    public bool CandidateDirectoryPromoted { get; init; }
    public bool HadPreExistingInstaller { get; init; }
    public bool HadPreExistingArpEntry { get; init; }
    public bool HadPreExistingService { get; init; }
    public CurrentReleaseRecord? PreviousReleaseSnapshot { get; init; }
    public ServiceRegistrationRecord? PreviousServiceRegistration { get; init; }
    public string? PreviousInstallerBackupPath { get; init; }
}

public sealed record CurrentReleaseRecord(
    string PackageId,
    string Version,
    long MonotonicVersion,
    string VersionDirectory,
    string CommittedAtUtc,
    IReadOnlyList<ManifestFileEntry> Files,
    bool EnableEtwFps = false,
    ServiceAccountMode AccountMode = ServiceAccountMode.RestrictedLocalService,
    RollbackPolicy? RollbackPolicy = null);

public sealed record ServiceRegistrationRecord(
    string ServiceName,
    string DisplayName,
    string ActiveVersion,
    long ActiveMonotonicVersion,
    string QuotedBinaryCommandLine,
    string ServiceAccount,
    uint ServiceSidType,
    bool ScmDaclHardened,
    SensorHostInstallLifecycleState LifecycleState,
    string RuntimeState,
    string UpdatedAtUtc);

public sealed record AddRemoveProgramsEntry(
    string RegistryKeyName,
    string DisplayName,
    string DisplayVersion,
    string Publisher,
    string InstallLocation,
    string QuotedUninstallCommand,
    bool NoModify,
    bool NoRepair);

public sealed record HealthCheckOutcome(bool Healthy, string Detail);

public sealed record InstallExecutionResult(
    bool Succeeded,
    bool RolledBack,
    string? ErrorCode,
    string? ErrorDetail,
    InstallTransactionRecord? TransactionRecord);

public sealed record LifecycleActionResult(
    bool Succeeded,
    SensorHostInstallLifecycleState ResultingState,
    bool PawnIoDetected,
    bool PawnIoPreserved,
    string Detail);

public sealed record InstallerSelfTestCheck(
    string Name,
    bool Passed,
    string Detail);

public sealed record InstallerSelfTestReport(
    bool OverallPass,
    int PassedCount,
    int FailedCount,
    int TotalCount,
    IReadOnlyList<InstallerSelfTestCheck> Checks);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    WriteIndented = true,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(DeploymentManifest))]
[JsonSerializable(typeof(SignedManifestEnvelope))]
[JsonSerializable(typeof(InstallTransactionRecord))]
[JsonSerializable(typeof(CurrentReleaseRecord))]
[JsonSerializable(typeof(ServiceRegistrationRecord))]
[JsonSerializable(typeof(AddRemoveProgramsEntry))]
[JsonSerializable(typeof(InstallerSelfTestCheck))]
[JsonSerializable(typeof(InstallerSelfTestReport))]
public sealed partial class InstallJsonContext : JsonSerializerContext
{
}
