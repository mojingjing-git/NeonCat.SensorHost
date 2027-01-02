using System.Buffers.Binary;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using NeonCat.SensorHost.Installer.Security;

namespace NeonCat.SensorHost.Installer.Transactions;

/// <summary>
/// Persisted 7-state recoverable signed install transaction manager for NeonCat.SensorHost:
/// Verified -&gt; Staged -&gt; Installed -&gt; ServiceStopped -&gt; ServiceConfigurationSwitched -&gt; HealthChecked -&gt; Committed
/// with automatic rollback on HealthCheck failure, crash recovery, and clean 3-state disable/uninstall.
/// </summary>
public sealed class InstallTransactionManager
{
    public const string PersistedInstallerFileName = "NeonCat.SensorHost.Installer.exe";

    public string InstallRoot { get; }
    public string PersistedInstallerPath => Path.Combine(InstallRoot, PersistedInstallerFileName);
    public string StagingRoot => Path.Combine(InstallRoot, "staging");
    public string VersionsRoot => Path.Combine(InstallRoot, "versions");
    public string StateRoot => Path.Combine(InstallRoot, "state");
    public string LogsRoot => Path.Combine(StateRoot, "Logs");
    public string TransactionJournalPath => Path.Combine(StateRoot, "install-transaction.json");
    public string CurrentReleasePath => Path.Combine(StateRoot, "current-release.json");
    public string ServiceConfigPath => Path.Combine(StateRoot, "service-config.json");

    private bool IsLiveScmMode => _serviceAdapter is WindowsScmServiceAdapter;

    private readonly byte[] _pinnedPublicKeySpki;
    private readonly IServiceControllerAdapter _serviceAdapter;
    private readonly IUninstallRegistryStore _uninstallStore;
    private readonly IPawnIoPresenceChecker _pawnIoChecker;
    private readonly ServiceAccountMode? _serviceAccountMode;
    private readonly string _installerExecutablePath;
    private readonly string? _currentProcessPath;
    private readonly Func<string, bool> _scheduleDeleteOnReboot;
    private readonly bool? _enableEtwFps;

    public InstallTransactionManager(
        string installRoot,
        byte[]? pinnedPublicKeySpki = null,
        IServiceControllerAdapter? serviceAdapter = null,
        IUninstallRegistryStore? uninstallStore = null,
        IPawnIoPresenceChecker? pawnIoChecker = null,
        ServiceAccountMode? serviceAccountMode = null,
        string? installerExecutablePath = null,
        bool? enableEtwFps = null,
        string? currentProcessPath = null,
        Func<string, bool>? scheduleDeleteOnReboot = null)
    {
        InstallRoot = Path.GetFullPath(installRoot);
        _pinnedPublicKeySpki = (pinnedPublicKeySpki ?? EmbeddedReleaseTrustAnchor.GetDefaultPublicKeySpki()).ToArray();
        _serviceAccountMode = serviceAccountMode;
        _enableEtwFps = enableEtwFps;
        _installerExecutablePath = installerExecutablePath
            ?? Environment.ProcessPath
            ?? Path.Combine(InstallRoot, PersistedInstallerFileName);
        _currentProcessPath = currentProcessPath ?? Environment.ProcessPath;
        _scheduleDeleteOnReboot = scheduleDeleteOnReboot
            ?? (static path => Win32InstallerInterop.MoveFileEx(path, null, Win32InstallerInterop.MoveFileDelayUntilReboot));

        _serviceAdapter = serviceAdapter ?? new FileBackedServiceAdapter(ServiceConfigPath);
        _uninstallStore = uninstallStore ?? new FileBackedUninstallRegistryStore(Path.Combine(StateRoot, "add-remove-programs.json"));
        _pawnIoChecker = pawnIoChecker ?? new WindowsPawnIoPresenceChecker();
    }

    private void EnsureWorkingDirectories()
    {
        if (IsLiveScmMode)
        {
            ValidateLiveScmInstallRoot();
        }

        Directory.CreateDirectory(InstallRoot);
        if (IsLiveScmMode)
        {
            ApplyProtectedInstallRootAcl(InstallRoot);
        }

        Directory.CreateDirectory(StagingRoot);
        Directory.CreateDirectory(VersionsRoot);
        Directory.CreateDirectory(StateRoot);

        if (IsLiveScmMode)
        {
            Directory.CreateDirectory(LogsRoot);
            ApplyProtectedServiceLogsAcl(LogsRoot);
        }
    }

    private void ValidateLiveScmInstallRoot()
    {
        ValidateProgramFilesInstallRoot(InstallRoot);
        ValidateExistingDirectoryAncestorsNoReparsePoint(InstallRoot);
        foreach (string subDir in (string[])[StagingRoot, VersionsRoot, StateRoot, LogsRoot])
        {
            if (Directory.Exists(subDir))
            {
                HandleLockedFileAccess.EnsureDirectoryNotReparsePoint(subDir);
            }
        }
    }

    internal static void ValidateProgramFilesInstallRoot(string installRoot, string? programFilesOverride = null)
    {
        if (string.IsNullOrWhiteSpace(installRoot))
        {
            throw new SecurityRejectionException("UNSAFE_INSTALL_ROOT", "InstallRoot cannot be empty.");
        }

        string programFiles = programFilesOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (string.IsNullOrWhiteSpace(programFiles))
        {
            throw new SecurityRejectionException("UNSAFE_INSTALL_ROOT", "Unable to resolve %ProgramFiles% root.");
        }

        string fullInstallRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(installRoot));
        string fullProgramFiles = Path.TrimEndingDirectorySeparator(Path.GetFullPath(programFiles));
        string requiredPrefix = fullProgramFiles + Path.DirectorySeparatorChar;

        if (!fullInstallRoot.StartsWith(requiredPrefix, StringComparison.OrdinalIgnoreCase))
        {
            throw new SecurityRejectionException(
                "UNSAFE_INSTALL_ROOT",
                $"Live SCM install root '{fullInstallRoot}' must reside strictly under '{fullProgramFiles}'.");
        }
    }

    internal static void ValidateExistingDirectoryAncestorsNoReparsePoint(string targetPath)
    {
        string fullTarget = Path.TrimEndingDirectorySeparator(Path.GetFullPath(targetPath));
        string? root = Path.GetPathRoot(fullTarget);
        if (string.IsNullOrWhiteSpace(root))
        {
            throw new SecurityRejectionException("UNSAFE_INSTALL_ROOT", $"Unable to resolve path root for '{fullTarget}'.");
        }

        if ((File.GetAttributes(root) & FileAttributes.ReparsePoint) != 0)
        {
            throw new SecurityRejectionException("REPARSE_POINT_REJECTED", $"Rejected reparse point on root '{root}'.");
        }

        string remainder = fullTarget[root.Length..].TrimStart(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string[] segments = remainder.Split(
            [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar],
            StringSplitOptions.RemoveEmptyEntries);

        string current = root;
        foreach (string seg in segments)
        {
            current = Path.Combine(current, seg);
            if (!Directory.Exists(current))
            {
                if (File.Exists(current))
                {
                    throw new SecurityRejectionException("UNSAFE_INSTALL_ROOT", $"Path component '{current}' is a file, not a directory.");
                }
                break;
            }

            HandleLockedFileAccess.EnsureDirectoryNotReparsePoint(current);
        }
    }

    private static void ApplyProtectedInstallRootAcl(string installRoot)
    {
        DirectorySecurity security = new();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        const InheritanceFlags inheritAll = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl,
            inheritAll,
            PropagationFlags.None,
            AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.FullControl,
            inheritAll,
            PropagationFlags.None,
            AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            FileSystemRights.ReadAndExecute,
            inheritAll,
            PropagationFlags.None,
            AccessControlType.Allow));

        new DirectoryInfo(installRoot).SetAccessControl(security);
    }

    private static void ApplyProtectedServiceLogsAcl(string logsRoot)
    {
        DirectorySecurity security = new();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        const InheritanceFlags inheritAll = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl,
            inheritAll,
            PropagationFlags.None,
            AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.FullControl,
            inheritAll,
            PropagationFlags.None,
            AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            ResolveServiceAccountSid(ScmServiceRegistrationHelper.DefaultServiceName),
            FileSystemRights.Modify,
            inheritAll,
            PropagationFlags.None,
            AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
            FileSystemRights.Read,
            inheritAll,
            PropagationFlags.None,
            AccessControlType.Allow));

        new DirectoryInfo(logsRoot).SetAccessControl(security);
    }

    internal static SecurityIdentifier ResolveServiceAccountSid(string serviceName)
    {
        try
        {
            return (SecurityIdentifier)new NTAccount($@"NT SERVICE\{serviceName}").Translate(typeof(SecurityIdentifier));
        }
        catch (IdentityNotMappedException)
        {
            byte[] nameUtf16Upper = Encoding.Unicode.GetBytes(serviceName.ToUpperInvariant());
            byte[] sha1 = SHA1.HashData(nameUtf16Upper);
            uint s0 = BinaryPrimitives.ReadUInt32LittleEndian(sha1.AsSpan(0, 4));
            uint s1 = BinaryPrimitives.ReadUInt32LittleEndian(sha1.AsSpan(4, 4));
            uint s2 = BinaryPrimitives.ReadUInt32LittleEndian(sha1.AsSpan(8, 4));
            uint s3 = BinaryPrimitives.ReadUInt32LittleEndian(sha1.AsSpan(12, 4));
            uint s4 = BinaryPrimitives.ReadUInt32LittleEndian(sha1.AsSpan(16, 4));
            return new SecurityIdentifier($"S-1-5-80-{s0}-{s1}-{s2}-{s3}-{s4}");
        }
    }

    public CurrentReleaseRecord? ReadCurrentRelease()
    {
        if (!File.Exists(CurrentReleasePath))
        {
            return null;
        }

        byte[] bytes = File.ReadAllBytes(CurrentReleasePath);
        return JsonSerializer.Deserialize(bytes, InstallJsonContext.Default.CurrentReleaseRecord);
    }

    public ServiceRegistrationRecord? ReadServiceRegistration() => _serviceAdapter.ReadRegistration();

    public AddRemoveProgramsEntry? ReadAddRemoveProgramsEntry() =>
        _uninstallStore.ReadEntry(ScmServiceRegistrationHelper.DefaultUninstallKeyName);

    public InstallTransactionRecord? ReadTransactionJournal()
    {
        if (!File.Exists(TransactionJournalPath))
        {
            return null;
        }

        byte[] bytes = File.ReadAllBytes(TransactionJournalPath);
        return JsonSerializer.Deserialize(bytes, InstallJsonContext.Default.InstallTransactionRecord);
    }

    public InstallExecutionResult ExecuteSignedInstall(
        string sourceDirectory,
        SignedManifestEnvelope signedEnvelope,
        Func<ServiceRegistrationRecord, HealthCheckOutcome> healthCheck,
        bool isControlledRollback = false,
        Action<string, string>? onLockedFileCopyHook = null,
        Action<InstallTransactionState>? onStatePersistedObserver = null,
        string? sourceManifestPath = null)
    {
        if (IsLiveScmMode)
        {
            ValidateLiveScmInstallRoot();
        }

        using IDisposable txLock = AcquireTransactionLock();
        EnsureWorkingDirectories();

        InstallTransactionRecord? existingJournal = ReadTransactionJournal();
        if (existingJournal is not null &&
            existingJournal.CurrentState is not (InstallTransactionState.Committed or InstallTransactionState.RolledBack or InstallTransactionState.Failed))
        {
            InstallExecutionResult recovery = RecoverInterruptedTransactionLocked();
            InstallTransactionRecord? afterRecovery = ReadTransactionJournal();
            bool recoveryBlocked =
                recovery.ErrorCode is "RECOVERY_CLEANUP_INCOMPLETE" or "ROLLBACK_INCOMPLETE" ||
                (afterRecovery is not null &&
                 afterRecovery.CurrentState is not (InstallTransactionState.Committed or InstallTransactionState.RolledBack or InstallTransactionState.Failed));
            if (recoveryBlocked)
            {
                return new InstallExecutionResult(
                    Succeeded: false,
                    RolledBack: false,
                    ErrorCode: "INTERRUPTED_TRANSACTION_RECOVERY_FAILED",
                    ErrorDetail: recovery.ErrorDetail ?? "Interrupted transaction recovery could not reach a terminal state.",
                    TransactionRecord: afterRecovery);
            }
        }

        string txId = Guid.NewGuid().ToString("N");
        string stagingDir = Path.Combine(StagingRoot, txId);

        // 1. Cryptographic signature verification against pinned ECDSA P-256 public key
        (bool sigOk, DeploymentManifest? manifest, string? sigErr) =
            SignedManifestCrypto.VerifyEnvelope(signedEnvelope, _pinnedPublicKeySpki);

        if (!sigOk || manifest is null)
        {
            return new InstallExecutionResult(
                Succeeded: false,
                RolledBack: false,
                ErrorCode: sigErr ?? "SIGNATURE_VERIFICATION_FAILED",
                ErrorDetail: "Signed manifest rejected by cryptographic verifier.",
                TransactionRecord: null);
        }

        // 2. Monotonic anti-downgrade & controlled rollback policy enforcement
        CurrentReleaseRecord? previousRelease = ReadCurrentRelease();
        if (previousRelease is not null)
        {
            if (!isControlledRollback)
            {
                if (manifest.MonotonicVersion <= previousRelease.MonotonicVersion)
                {
                    return new InstallExecutionResult(
                        Succeeded: false,
                        RolledBack: false,
                        ErrorCode: "DOWNGRADE_REJECTED",
                        ErrorDetail:
                            $"Candidate monotonic version {manifest.MonotonicVersion} is not strictly greater than installed {previousRelease.MonotonicVersion}.",
                        TransactionRecord: null);
                }
            }
            else
            {
                if (!manifest.RollbackPolicy.AllowControlledRollback ||
                    manifest.MonotonicVersion < manifest.RollbackPolicy.MinimumAllowedMonotonicVersion)
                {
                    return new InstallExecutionResult(
                        Succeeded: false,
                        RolledBack: false,
                        ErrorCode: "ROLLBACK_POLICY_REJECTED",
                        ErrorDetail: "Controlled rollback denied by manifest rollback policy.",
                        TransactionRecord: null);
                }

                if (previousRelease.RollbackPolicy is { } prevPolicy &&
                    (!prevPolicy.AllowControlledRollback ||
                     manifest.MonotonicVersion < prevPolicy.MinimumAllowedMonotonicVersion))
                {
                    return new InstallExecutionResult(
                        Succeeded: false,
                        RolledBack: false,
                        ErrorCode: "ROLLBACK_POLICY_REJECTED",
                        ErrorDetail: "Controlled rollback denied by active release rollback policy.",
                        TransactionRecord: null);
                }
            }
        }

        // 3. Allocate a transaction-exclusive candidate directory (never deleting pre-existing unowned dirs)
        List<(ManifestFileEntry Entry, string FullSourcePath, FileStream LockedStream)> lockedFiles = [];
        List<TransactionStateTransition> history = [];
        string baseTargetVersionDir = Path.Combine(VersionsRoot, $"{manifest.Version}-m{manifest.MonotonicVersion}");
        string targetVersionDir = baseTargetVersionDir;
        if ((previousRelease is not null && ArePathsEqual(targetVersionDir, previousRelease.VersionDirectory)) ||
            Directory.Exists(targetVersionDir))
        {
            targetVersionDir = Path.Combine(VersionsRoot, $"{manifest.Version}-m{manifest.MonotonicVersion}-{txId[..8]}");
            if (Directory.Exists(targetVersionDir))
            {
                return new InstallExecutionResult(
                    Succeeded: false,
                    RolledBack: false,
                    ErrorCode: "TARGET_VERSION_DIRECTORY_CONFLICT",
                    ErrorDetail: $"Candidate version directory already exists: '{targetVersionDir}'.",
                    TransactionRecord: null);
            }
        }

        ServiceRegistrationRecord? previousServiceReg = _serviceAdapter.ReadRegistration();
        LiveServiceStatus preStopLiveStatus = _serviceAdapter.QueryLiveServiceStatus(ScmServiceRegistrationHelper.DefaultServiceName);
        string persistedInstallerPath = Path.Combine(InstallRoot, PersistedInstallerFileName);
        bool hadPreExistingInstaller = File.Exists(persistedInstallerPath);
        bool hadPreExistingArp = _uninstallStore.ReadEntry(ScmServiceRegistrationHelper.DefaultUninstallKeyName) is not null;
        bool hadPreExistingService = previousServiceReg is not null || preStopLiveStatus.Exists;
        bool isGenuineFirstInstall = previousRelease is null && !hadPreExistingService && !hadPreExistingInstaller && !hadPreExistingArp;
        string? installerBackupPath = null;

        InstallTransactionRecord record = new(
            TransactionId: txId,
            PackageId: manifest.PackageId,
            TargetVersion: manifest.Version,
            TargetMonotonicVersion: manifest.MonotonicVersion,
            PreviousVersion: previousRelease?.Version,
            PreviousMonotonicVersion: previousRelease?.MonotonicVersion,
            PreviousVersionDirectory: previousRelease?.VersionDirectory,
            TargetVersionDirectory: targetVersionDir,
            CurrentState: InstallTransactionState.Pending,
            FailureCode: null,
            FailureDetail: null,
            TransitionHistory: history)
        {
            HasCapturedPreviousReleaseSnapshot = true,
            WasFirstInstall = isGenuineFirstInstall,
            StagingDirectory = stagingDir,
            CandidateDirectoryOwnedByTx = false,
            CandidateDirectoryPromoted = false,
            HadPreExistingInstaller = hadPreExistingInstaller,
            HadPreExistingArpEntry = hadPreExistingArp,
            HadPreExistingService = hadPreExistingService,
            PreviousReleaseSnapshot = previousRelease,
            PreviousServiceRegistration = previousServiceReg
        };

        bool committedPersisted = false;

        try
        {
            lockedFiles = SignedManifestCrypto.OpenAndVerifyLockedSourceInventory(sourceDirectory, manifest, sourceManifestPath);

            // State 1: Verified
            PersistTransition(ref record, history, InstallTransactionState.Verified,
                "ECDSA P-256 signature, monotonic policy, reparse checks, inventory, and payload SHA-256 verified.",
                onStatePersistedObserver);

            // State 2: Staged (stream-copy from the exact still-locked handles, re-verifying SHA-256)
            Directory.CreateDirectory(stagingDir);
            foreach ((ManifestFileEntry entry, string fullSourcePath, FileStream lockedStream) in lockedFiles)
            {
                string destFile = Path.Combine(stagingDir, entry.RelativePath);
                Action<string>? perFileHook = onLockedFileCopyHook is null
                    ? null
                    : _ => onLockedFileCopyHook(fullSourcePath, entry.RelativePath);

                (long copiedBytes, byte[] copiedHash) = HandleLockedFileAccess.CopyAndHashFromLockedStream(
                    lockedStream,
                    destFile,
                    perFileHook);

                AssertHashAndSize(entry, copiedBytes, copiedHash);
            }

            ReleaseLockedStreams(lockedFiles);
            PersistTransition(ref record, history, InstallTransactionState.Staged,
                $"All {manifest.Files.Count} files staged with handle-locked SHA-256 verification.",
                onStatePersistedObserver);

            // State 3: Installed (record exclusive ownership BEFORE moving staging dir into versions\)
            if (Directory.Exists(targetVersionDir))
            {
                throw new SecurityRejectionException("TARGET_VERSION_DIRECTORY_CONFLICT", $"Candidate version directory already exists: '{targetVersionDir}'.");
            }
            record = record with { CandidateDirectoryOwnedByTx = true };
            WriteAtomicJson(TransactionJournalPath, record, InstallJsonContext.Default.InstallTransactionRecord);

            Directory.Move(stagingDir, targetVersionDir);
            record = record with { CandidateDirectoryPromoted = true };
            VerifyDirectoryMatchesManifest(targetVersionDir, manifest.Files);
            PersistTransition(ref record, history, InstallTransactionState.Installed,
                $"Promoted to '{targetVersionDir}'; previous version retained.",
                onStatePersistedObserver);

            // State 4: ServiceStopped (if stop fails before SCM is mutated, never issue a second stop)
            try
            {
                _serviceAdapter.StopService(ScmServiceRegistrationHelper.DefaultServiceName);
            }
            catch (Exception stopEx)
            {
                string stopCode = stopEx is ServiceStopTimeoutException
                    ? "SERVICE_STOP_TIMEOUT"
                    : "SERVICE_STOP_FAILED";
                return HandlePreSwitchStopFailure(
                    ref record,
                    history,
                    previousRelease,
                    targetVersionDir,
                    stagingDir,
                    stopCode,
                    stopEx.Message,
                    onStatePersistedObserver);
            }

            PersistTransition(ref record, history, InstallTransactionState.ServiceStopped,
                "SensorHost service stopped.",
                onStatePersistedObserver);

            // State 5: ServiceConfigurationSwitched
            bool effectiveEnableEtwFps = _enableEtwFps ?? previousRelease?.EnableEtwFps ?? false;
            ServiceAccountMode effectiveAccountMode = _serviceAccountMode
                ?? previousRelease?.AccountMode
                ?? ServiceAccountMode.LocalSystemWithServiceSid;
            ServiceRegistrationRecord switchedConfig = _serviceAdapter.RegisterOrSwitchService(
                serviceName: ScmServiceRegistrationHelper.DefaultServiceName,
                displayName: ScmServiceRegistrationHelper.DefaultDisplayName,
                version: manifest.Version,
                monotonicVersion: manifest.MonotonicVersion,
                versionDirectory: targetVersionDir,
                accountMode: effectiveAccountMode,
                enableEtwFps: effectiveEnableEtwFps);
            PersistTransition(ref record, history, InstallTransactionState.ServiceConfigurationSwitched,
                $"Switched service binary command line to {switchedConfig.QuotedBinaryCommandLine}.",
                onStatePersistedObserver);

            // State 6: HealthChecked (verify live SCM process identity + caller health callback; previous version remains intact)
            HealthCheckOutcome liveIdentityCheck = VerifyLiveSwitchedProcess(targetVersionDir, preStopLiveStatus);
            HealthCheckOutcome healthOutcome = liveIdentityCheck.Healthy
                ? healthCheck(switchedConfig)
                : liveIdentityCheck;
            if (!healthOutcome.Healthy)
            {
                return PerformAutomaticRollback(
                    ref record,
                    history,
                    previousRelease,
                    targetVersionDir,
                    stagingDir,
                    healthOutcome.Detail,
                    onStatePersistedObserver);
            }

            PersistTransition(ref record, history, InstallTransactionState.HealthChecked,
                $"HealthCheck passed: {healthOutcome.Detail}",
                onStatePersistedObserver);

            // State 7: Committed (backup previous installer first, update installer & ARP, atomically update CurrentRelease, then persist Committed)
            installerBackupPath = BackupExistingPersistedInstallerIfPresent(persistedInstallerPath);
            if (!string.IsNullOrEmpty(installerBackupPath))
            {
                record = record with { PreviousInstallerBackupPath = installerBackupPath };
                WriteAtomicJson(TransactionJournalPath, record, InstallJsonContext.Default.InstallTransactionRecord);
            }

            string uninstallInstallerPath = PersistInstallerBinaryIfApplicable(persistedInstallerPath);

            AddRemoveProgramsEntry arpEntry = ScmServiceRegistrationHelper.BuildAddRemoveProgramsEntry(
                InstallRoot,
                manifest.Version,
                uninstallInstallerPath);
            _uninstallStore.WriteEntry(arpEntry);

            CurrentReleaseRecord newCurrentRelease = new(
                PackageId: manifest.PackageId,
                Version: manifest.Version,
                MonotonicVersion: manifest.MonotonicVersion,
                VersionDirectory: targetVersionDir,
                CommittedAtUtc: UtcNowIso(),
                Files: manifest.Files,
                EnableEtwFps: effectiveEnableEtwFps,
                AccountMode: effectiveAccountMode,
                RollbackPolicy: manifest.RollbackPolicy);
            WriteAtomicJson(CurrentReleasePath, newCurrentRelease, InstallJsonContext.Default.CurrentReleaseRecord);

            PersistTransition(
                ref record,
                history,
                InstallTransactionState.Committed,
                $"Committed version {manifest.Version} (monotonic={manifest.MonotonicVersion}).",
                observer: null);
            committedPersisted = true;

            if (onStatePersistedObserver is not null)
            {
                try { onStatePersistedObserver(InstallTransactionState.Committed); } catch { }
            }

            // Post-commit best-effort cleanup: failures after Committed NEVER rollback or downgrade Committed state.
            try
            {
                if (previousRelease is not null &&
                    !ArePathsEqual(previousRelease.VersionDirectory, targetVersionDir) &&
                    Directory.Exists(previousRelease.VersionDirectory))
                {
                    Directory.Delete(previousRelease.VersionDirectory, recursive: true);
                }
            }
            catch
            {
            }

            TryDeleteFileBestEffort(installerBackupPath);

            return new InstallExecutionResult(
                Succeeded: true,
                RolledBack: false,
                ErrorCode: null,
                ErrorDetail: null,
                TransactionRecord: record);
        }
        catch (SecurityRejectionException ex)
        {
            ReleaseLockedStreams(lockedFiles);
            return HandleTransactionFailure(
                ref record,
                history,
                previousRelease,
                targetVersionDir,
                stagingDir,
                committedPersisted,
                failureCode: ex.ErrorCode,
                detail: ex.Message,
                rolledBackErrorCode: ex.ErrorCode,
                noRollbackTargetErrorCode: ex.ErrorCode,
                observer: onStatePersistedObserver);
        }
        catch (Exception ex)
        {
            ReleaseLockedStreams(lockedFiles);
            return HandleTransactionFailure(
                ref record,
                history,
                previousRelease,
                targetVersionDir,
                stagingDir,
                committedPersisted,
                failureCode: "INSTALL_UNEXPECTED_ERROR",
                detail: ex.Message,
                rolledBackErrorCode: "INSTALL_FAILED_ROLLED_BACK",
                noRollbackTargetErrorCode: "INSTALL_FAILED_NO_ROLLBACK_TARGET",
                observer: onStatePersistedObserver);
        }
        finally
        {
            ReleaseLockedStreams(lockedFiles);
        }
    }

    private InstallExecutionResult HandleTransactionFailure(
        ref InstallTransactionRecord record,
        List<TransactionStateTransition> history,
        CurrentReleaseRecord? previousRelease,
        string targetVersionDir,
        string stagingDir,
        bool committedPersisted,
        string failureCode,
        string detail,
        string rolledBackErrorCode,
        string noRollbackTargetErrorCode,
        Action<InstallTransactionState>? observer)
    {
        if (committedPersisted || record.CurrentState == InstallTransactionState.Committed)
        {
            return new InstallExecutionResult(
                Succeeded: true,
                RolledBack: false,
                ErrorCode: null,
                ErrorDetail: null,
                TransactionRecord: record);
        }

        // Reconcile latest durable journal state on disk in case an observer threw after journal persistence.
        InstallTransactionRecord? diskRecord = null;
        try { diskRecord = ReadTransactionJournal(); } catch { }
        if (diskRecord is not null && string.Equals(diskRecord.TransactionId, record.TransactionId, StringComparison.Ordinal))
        {
            record = diskRecord;
            history.Clear();
            history.AddRange(diskRecord.TransitionHistory);
            if (record.CurrentState == InstallTransactionState.Committed)
            {
                return new InstallExecutionResult(
                    Succeeded: true,
                    RolledBack: false,
                    ErrorCode: null,
                    ErrorDetail: null,
                    TransactionRecord: record);
            }
        }

        if (record.CurrentState is InstallTransactionState.Installed
            or InstallTransactionState.ServiceStopped
            or InstallTransactionState.ServiceConfigurationSwitched
            or InstallTransactionState.HealthChecked)
        {
            return PerformAutomaticRollback(
                ref record,
                history,
                previousRelease,
                targetVersionDir,
                stagingDir,
                detail,
                observer,
                failureCode: failureCode,
                rolledBackErrorCode: rolledBackErrorCode,
                noRollbackTargetErrorCode: noRollbackTargetErrorCode);
        }

        TryDeleteDirectoryBestEffort(stagingDir);
        if (record.CandidateDirectoryOwnedByTx &&
            !string.IsNullOrWhiteSpace(targetVersionDir) &&
            (previousRelease is null || !ArePathsEqual(targetVersionDir, previousRelease.VersionDirectory)))
        {
            TryDeleteDirectoryBestEffort(targetVersionDir);
        }

        if (record.CurrentState != InstallTransactionState.Pending)
        {
            record = record with
            {
                FailureCode = failureCode,
                FailureDetail = detail
            };
            PersistTransition(
                ref record,
                history,
                InstallTransactionState.Failed,
                $"Transaction aborted ({failureCode}): {detail}",
                observer,
                swallowObserverException: true);
        }

        return new InstallExecutionResult(
            Succeeded: false,
            RolledBack: false,
            ErrorCode: failureCode,
            ErrorDetail: detail,
            TransactionRecord: record.CurrentState == InstallTransactionState.Pending ? null : record);
    }

    public HealthCheckOutcome VerifyLiveServiceHealth(ServiceRegistrationRecord registered)
    {
        LiveServiceStatus live = _serviceAdapter.QueryLiveServiceStatus(registered.ServiceName);
        if (!live.Exists || !string.Equals(live.RuntimeState, "Running", StringComparison.OrdinalIgnoreCase))
        {
            return new HealthCheckOutcome(false, $"Service '{registered.ServiceName}' live state is '{live.RuntimeState}'.");
        }

        if (live.ProcessId == 0)
        {
            return new HealthCheckOutcome(false, $"Service '{registered.ServiceName}' reported Running with PID 0.");
        }

        string? expectedExe = FileBackedServiceAdapter.ExtractQuotedExecutablePath(registered.QuotedBinaryCommandLine);
        if (!string.IsNullOrWhiteSpace(expectedExe))
        {
            if (!string.IsNullOrWhiteSpace(live.BinaryCommandLine) &&
                !live.BinaryCommandLine.Contains(expectedExe, StringComparison.OrdinalIgnoreCase))
            {
                return new HealthCheckOutcome(false, $"SCM binary command line '{live.BinaryCommandLine}' does not match '{expectedExe}'.");
            }

            if (!string.IsNullOrWhiteSpace(live.ProcessImagePath) &&
                !ArePathsEqual(live.ProcessImagePath, expectedExe))
            {
                return new HealthCheckOutcome(false, $"Running process image '{live.ProcessImagePath}' does not match '{expectedExe}'.");
            }
        }

        return new HealthCheckOutcome(true, $"Service running (pid={live.ProcessId}).");
    }

    /// <summary>
    /// Recovers an interrupted non-terminal transaction journal after unexpected termination/power loss.
    /// Rolls back cleanly to the last committed verified release and prunes orphaned staging/candidate directories.
    /// </summary>
    public InstallExecutionResult RecoverInterruptedTransaction()
    {
        if (IsLiveScmMode)
        {
            ValidateLiveScmInstallRoot();
        }

        using IDisposable txLock = AcquireTransactionLock();
        return RecoverInterruptedTransactionLocked();
    }

    private InstallExecutionResult RecoverInterruptedTransactionLocked()
    {
        InstallTransactionRecord? journal = ReadTransactionJournal();
        if (journal is null ||
            journal.CurrentState is InstallTransactionState.Committed or InstallTransactionState.RolledBack or InstallTransactionState.Failed)
        {
            EnsureWorkingDirectories();
            return new InstallExecutionResult(
                Succeeded: true,
                RolledBack: false,
                ErrorCode: null,
                ErrorDetail: "No interrupted transaction requires recovery.",
                TransactionRecord: journal);
        }

        if (!TryValidateRecoveryJournalOwnership(journal, out string ownershipError))
        {
            return new InstallExecutionResult(
                Succeeded: false,
                RolledBack: false,
                ErrorCode: "INTERRUPTED_TRANSACTION_OWNERSHIP_MISMATCH",
                ErrorDetail: ownershipError,
                TransactionRecord: journal);
        }

        EnsureWorkingDirectories();

        List<TransactionStateTransition> history = journal.TransitionHistory.ToList();
        CurrentReleaseRecord? previousRelease;
        if (journal.HasCapturedPreviousReleaseSnapshot)
        {
            previousRelease = journal.WasFirstInstall ? null : journal.PreviousReleaseSnapshot;
        }
        else
        {
            CurrentReleaseRecord? diskCurrent = ReadCurrentRelease();
            bool diskIsCandidate = diskCurrent is not null &&
                                   string.Equals(diskCurrent.Version, journal.TargetVersion, StringComparison.OrdinalIgnoreCase) &&
                                   diskCurrent.MonotonicVersion == journal.TargetMonotonicVersion;
            previousRelease = diskIsCandidate ? null : diskCurrent;
        }

        string stagingDir = !string.IsNullOrWhiteSpace(journal.StagingDirectory)
            ? journal.StagingDirectory
            : Path.Combine(StagingRoot, journal.TransactionId);
        string candidateDir = journal.TargetVersionDirectory ?? string.Empty;

        // Pre-SCM states never modified the live service: clean ONLY transaction-owned files idempotently.
        if (journal.CurrentState is InstallTransactionState.Pending
            or InstallTransactionState.Verified
            or InstallTransactionState.Staged
            or InstallTransactionState.Installed)
        {
            bool stagingRemoved = TryDeleteDirectoryChecked(stagingDir);
            bool candidateRemoved = true;
            if ((journal.CandidateDirectoryOwnedByTx || journal.CandidateDirectoryPromoted) &&
                !string.IsNullOrWhiteSpace(candidateDir) &&
                (previousRelease is null || !ArePathsEqual(candidateDir, previousRelease.VersionDirectory)))
            {
                candidateRemoved = TryDeleteDirectoryChecked(candidateDir);
            }

            if (!stagingRemoved || !candidateRemoved)
            {
                string blockedDetail = $"Interrupted {journal.CurrentState} cleanup incomplete; retry recovery.";
                journal = journal with
                {
                    FailureCode = "RECOVERY_CLEANUP_INCOMPLETE",
                    FailureDetail = blockedDetail
                };
                WriteAtomicJson(TransactionJournalPath, journal, InstallJsonContext.Default.InstallTransactionRecord);
                return new InstallExecutionResult(
                    Succeeded: false,
                    RolledBack: false,
                    ErrorCode: "RECOVERY_CLEANUP_INCOMPLETE",
                    ErrorDetail: blockedDetail,
                    TransactionRecord: journal);
            }

            journal = journal with
            {
                FailureCode = "INTERRUPTED_TRANSACTION_CLEANED",
                FailureDetail = $"Cleaned interrupted {journal.CurrentState} transaction without touching active service."
            };
            PersistTransition(
                ref journal,
                history,
                InstallTransactionState.Failed,
                journal.FailureDetail,
                observer: null,
                swallowObserverException: true);

            return new InstallExecutionResult(
                Succeeded: false,
                RolledBack: false,
                ErrorCode: "INTERRUPTED_TRANSACTION_CLEANED",
                ErrorDetail: journal.FailureDetail,
                TransactionRecord: journal);
        }

        return PerformAutomaticRollback(
            ref journal,
            history,
            previousRelease,
            candidateDir,
            stagingDir,
            $"Recovered interrupted transaction from state {journal.CurrentState}.",
            observer: null,
            failureCode: journal.FailureCode ?? "INTERRUPTED_TRANSACTION_RECOVERY",
            rolledBackErrorCode: "INTERRUPTED_TRANSACTION_ROLLED_BACK",
            noRollbackTargetErrorCode: "INTERRUPTED_TRANSACTION_NO_ROLLBACK_TARGET");
    }

    private bool TryValidateRecoveryJournalOwnership(InstallTransactionRecord journal, out string error)
    {
        error = string.Empty;
        string normalizedRoot = TrimFullPath(InstallRoot);
        string normalizedStagingRoot = TrimFullPath(StagingRoot);
        string normalizedVersionsRoot = TrimFullPath(VersionsRoot);
        string? stagingCandidate;
        if (!string.IsNullOrWhiteSpace(journal.StagingDirectory))
        {
            stagingCandidate = journal.StagingDirectory;
        }
        else if (!string.IsNullOrWhiteSpace(journal.TransactionId))
        {
            stagingCandidate = Path.Combine(StagingRoot, journal.TransactionId);
        }
        else
        {
            stagingCandidate = normalizedStagingRoot;
        }

        List<string> problems = [];
        AddRecoveryPathProblem(stagingCandidate, normalizedStagingRoot, "staging directory", problems);
        AddRecoveryPathProblem(journal.TargetVersionDirectory, normalizedVersionsRoot, "target version directory", problems);
        AddRecoveryPathProblem(journal.PreviousVersionDirectory, normalizedVersionsRoot, "previous version directory", problems);
        AddRecoveryPathProblem(
            journal.PreviousReleaseSnapshot?.VersionDirectory,
            normalizedVersionsRoot,
            "previous release snapshot directory",
            problems);
        AddRecoveryInstallerBackupProblem(
            journal.PreviousInstallerBackupPath,
            normalizedRoot,
            problems);

        if (problems.Count == 0)
        {
            return true;
        }

        error = $"Interrupted {journal.CurrentState} transaction journal references paths that do not belong to install root '{normalizedRoot}': "
            + string.Join("; ", problems)
            + ". Existing files were preserved.";
        return false;
    }

    private static void AddRecoveryInstallerBackupProblem(
        string? backupPath,
        string normalizedInstallRoot,
        List<string> problems)
    {
        if (string.IsNullOrWhiteSpace(backupPath))
        {
            return;
        }

        string fullCandidate;
        try
        {
            fullCandidate = TrimFullPath(backupPath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            problems.Add($"previous installer backup path '{backupPath}' is not a valid path");
            return;
        }

        string expectedBackupPath = TrimFullPath(Path.Combine(normalizedInstallRoot, PersistedInstallerFileName + ".rollback.bak"));
        if (!string.Equals(fullCandidate, expectedBackupPath, StringComparison.OrdinalIgnoreCase))
        {
            problems.Add($"previous installer backup path '{fullCandidate}' does not match expected '{expectedBackupPath}'");
            return;
        }

        if (ContainsReparsePointOnExistingSegment(normalizedInstallRoot, fullCandidate))
        {
            problems.Add($"previous installer backup path '{fullCandidate}' traverses or targets a reparse point");
        }
    }

    private static void AddRecoveryPathProblem(
        string? candidatePath,
        string expectedRoot,
        string label,
        List<string> problems)
    {
        if (string.IsNullOrWhiteSpace(candidatePath))
        {
            return;
        }

        string fullCandidate;
        try
        {
            fullCandidate = TrimFullPath(candidatePath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            problems.Add($"{label} '{candidatePath}' is not a valid path");
            return;
        }

        string rootPrefix = expectedRoot + Path.DirectorySeparatorChar;
        if (!fullCandidate.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase))
        {
            problems.Add($"{label} '{fullCandidate}' is outside '{expectedRoot}'");
            return;
        }

        if (ContainsReparsePointOnExistingSegment(expectedRoot, fullCandidate))
        {
            problems.Add($"{label} '{fullCandidate}' traverses or targets a reparse point");
        }
    }

    private static bool ContainsReparsePointOnExistingSegment(string root, string fullPath)
    {
        try
        {
            // Validate expectedRoot itself (and its existing ancestors) before checking child segments.
            string fullRoot = TrimFullPath(root);
            string? volumeRoot = Path.GetPathRoot(fullRoot);
            if (string.IsNullOrWhiteSpace(volumeRoot))
            {
                return true;
            }

            if ((Directory.Exists(volumeRoot) || File.Exists(volumeRoot)) &&
                (File.GetAttributes(volumeRoot) & FileAttributes.ReparsePoint) != 0)
            {
                return true;
            }

            string rootRemainder = fullRoot[volumeRoot.Length..].TrimStart(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string ancestor = volumeRoot;
            foreach (string segment in rootRemainder.Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries))
            {
                ancestor = Path.Combine(ancestor, segment);
                if (!Directory.Exists(ancestor) && !File.Exists(ancestor))
                {
                    break;
                }

                if ((File.GetAttributes(ancestor) & FileAttributes.ReparsePoint) != 0)
                {
                    return true;
                }
            }

            string current = fullRoot;
            string remainder = fullPath[fullRoot.Length..].TrimStart(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            foreach (string segment in remainder.Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries))
            {
                current = Path.Combine(current, segment);
                if (!Directory.Exists(current) && !File.Exists(current))
                {
                    break;
                }

                if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                {
                    return true;
                }
            }
        }
        catch
        {
            return true;
        }

        return false;
    }

    private static string TrimFullPath(string path) =>
        Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));

    /// <summary>
    /// Clean 3-state transition: Active -&gt; Disabled.
    /// Stops and disables the NeonCatSensorHost service while preserving installed binaries and shared PawnIO.
    /// </summary>
    public LifecycleActionResult DisableSensorHost()
    {
        if (IsLiveScmMode)
        {
            ValidateLiveScmInstallRoot();
        }

        using IDisposable txLock = AcquireTransactionLock();
        bool pawnIoPresent = _pawnIoChecker.IsPawnIoPresent();
        _serviceAdapter.DisableService(ScmServiceRegistrationHelper.DefaultServiceName);

        return new LifecycleActionResult(
            Succeeded: true,
            ResultingState: SensorHostInstallLifecycleState.Disabled,
            PawnIoDetected: pawnIoPresent,
            PawnIoPreserved: true,
            Detail: pawnIoPresent
                ? "NeonCatSensorHost stopped and disabled. Shared PawnIO driver was left untouched."
                : "NeonCatSensorHost stopped and disabled.");
    }

    /// <summary>
    /// Clean 3-state transition: Disabled -&gt; Active (re-enables currently committed verified release).
    /// </summary>
    public LifecycleActionResult ReenableSensorHost()
    {
        if (IsLiveScmMode)
        {
            ValidateLiveScmInstallRoot();
        }

        using IDisposable txLock = AcquireTransactionLock();
        CurrentReleaseRecord? current = ReadCurrentRelease();
        if (current is null || !Directory.Exists(current.VersionDirectory))
        {
            return new LifecycleActionResult(
                Succeeded: false,
                ResultingState: SensorHostInstallLifecycleState.Uninstalled,
                PawnIoDetected: _pawnIoChecker.IsPawnIoPresent(),
                PawnIoPreserved: true,
                Detail: "No committed NeonCat.SensorHost release is installed to re-enable.");
        }

        VerifyDirectoryMatchesManifest(current.VersionDirectory, current.Files);
        if (IsLiveScmMode)
        {
            ApplyProtectedInstallRootAcl(InstallRoot);
            Directory.CreateDirectory(LogsRoot);
            ApplyProtectedServiceLogsAcl(LogsRoot);
        }
        bool effectiveEnableEtwFps = _enableEtwFps ?? current.EnableEtwFps;
        ServiceAccountMode effectiveAccountMode = _serviceAccountMode ?? current.AccountMode;

        // Stop any running instance before reconfiguring SCM so updated command-line flags take effect immediately.
        _serviceAdapter.StopService(ScmServiceRegistrationHelper.DefaultServiceName);
        _serviceAdapter.RegisterOrSwitchService(
            ScmServiceRegistrationHelper.DefaultServiceName,
            ScmServiceRegistrationHelper.DefaultDisplayName,
            current.Version,
            current.MonotonicVersion,
            current.VersionDirectory,
            effectiveAccountMode,
            effectiveEnableEtwFps);

        WriteAtomicJson(
            CurrentReleasePath,
            current with { EnableEtwFps = effectiveEnableEtwFps, AccountMode = effectiveAccountMode },
            InstallJsonContext.Default.CurrentReleaseRecord);

        return new LifecycleActionResult(
            Succeeded: true,
            ResultingState: SensorHostInstallLifecycleState.Active,
            PawnIoDetected: _pawnIoChecker.IsPawnIoPresent(),
            PawnIoPreserved: true,
            Detail: $"NeonCatSensorHost v{current.Version} re-enabled and started.");
    }

    /// <summary>
    /// Clean 3-state transition: Active/Disabled -&gt; Uninstalled.
    /// Removes the NeonCatSensorHost service, Add/Remove Programs registration, and versioned binaries.
    /// NEVER uninstalls the shared external PawnIO driver.
    /// </summary>
    private enum UninstallOwnershipDecision
    {
        Owned,
        NothingToClean,
        IdentityMismatch,
        IdentityUnverified
    }

    public LifecycleActionResult UninstallSensorHost()
    {
        if (IsLiveScmMode)
        {
            ValidateLiveScmInstallRoot();
        }

        bool pawnIoPresent = _pawnIoChecker.IsPawnIoPresent();
        UninstallOwnershipDecision preDecision = ValidateUninstallOwnership(
            out string preReason,
            out bool liveServiceExists,
            holdingTransactionLock: false);
        if (preDecision is UninstallOwnershipDecision.IdentityMismatch or UninstallOwnershipDecision.IdentityUnverified)
        {
            return BuildUninstallRejection(preDecision, preReason, liveServiceExists, pawnIoPresent);
        }

        if (preDecision == UninstallOwnershipDecision.NothingToClean)
        {
            TryDeleteDirectoryIfEmpty(InstallRoot);
            return new LifecycleActionResult(
                Succeeded: true,
                ResultingState: SensorHostInstallLifecycleState.Uninstalled,
                PawnIoDetected: pawnIoPresent,
                PawnIoPreserved: true,
                Detail: pawnIoPresent
                    ? "NeonCatSensorHost is already uninstalled. Shared PawnIO driver was left untouched."
                    : "NeonCatSensorHost is already uninstalled.");
        }

        bool cleanedByConcurrentUninstall = false;
        IDisposable? txLock = AcquireTransactionLock();
        try
        {
            UninstallOwnershipDecision decision = ValidateUninstallOwnership(
                out string reason,
                out bool liveExistsInsideLock,
                holdingTransactionLock: true);
            if (decision is UninstallOwnershipDecision.IdentityMismatch or UninstallOwnershipDecision.IdentityUnverified)
            {
                return BuildUninstallRejection(decision, reason, liveExistsInsideLock, pawnIoPresent);
            }

            if (decision == UninstallOwnershipDecision.NothingToClean)
            {
                cleanedByConcurrentUninstall = true;
            }
            else
            {
                string? selfFullPath = string.IsNullOrWhiteSpace(_currentProcessPath)
                    ? null
                    : Path.GetFullPath(_currentProcessPath);
                string persistedInstallerPath = Path.Combine(InstallRoot, PersistedInstallerFileName);

                CurrentReleaseRecord? currentRelease = TryReadCurrentReleaseSafe();
                InstallTransactionRecord? journal = TryReadTransactionJournalSafe();
                ServiceRegistrationRecord? persistedRegistration = TryReadServiceRegistrationSafe();
                LiveServiceStatus? liveStatus = TryQueryLiveServiceStatusSafe();

                _serviceAdapter.DeleteService(ScmServiceRegistrationHelper.DefaultServiceName);
                _uninstallStore.DeleteEntry(ScmServiceRegistrationHelper.DefaultUninstallKeyName);

                DeleteKnownUninstallStateFiles();
                DeleteOwnedUninstallStagingDirectories(journal);
                DeleteOwnedUninstallVersionDirectories(currentRelease, journal, persistedRegistration, liveStatus);
                DeleteKnownUninstallRootTransients();

                if (IsPathInsideDirectory(selfFullPath, InstallRoot))
                {
                    if (File.Exists(persistedInstallerPath) &&
                        !string.Equals(selfFullPath, Path.GetFullPath(persistedInstallerPath), StringComparison.OrdinalIgnoreCase))
                    {
                        try { File.Delete(persistedInstallerPath); } catch { }
                    }

                    _ = _scheduleDeleteOnReboot(selfFullPath!);
                    if (!HasForeignEntriesInInstallRoot(persistedInstallerPath))
                    {
                        _ = _scheduleDeleteOnReboot(InstallRoot);
                    }
                }
                else if (File.Exists(persistedInstallerPath))
                {
                    File.Delete(persistedInstallerPath);
                }
            }
        }
        finally
        {
            txLock?.Dispose();
            txLock = null;
        }

        // Release tx.lock first so empty owned directories can be removed; foreign entries or a newly
        // started transaction creating tx.lock keep the directory intact atomically.
        TryDeleteDirectoryIfEmpty(StateRoot);
        if (!IsPathInsideDirectory(string.IsNullOrWhiteSpace(_currentProcessPath) ? null : Path.GetFullPath(_currentProcessPath), InstallRoot))
        {
            TryDeleteDirectoryIfEmpty(InstallRoot);
        }

        if (cleanedByConcurrentUninstall)
        {
            return new LifecycleActionResult(
                Succeeded: true,
                ResultingState: SensorHostInstallLifecycleState.Uninstalled,
                PawnIoDetected: pawnIoPresent,
                PawnIoPreserved: true,
                Detail: pawnIoPresent
                    ? "NeonCatSensorHost is already uninstalled. Shared PawnIO driver was left untouched."
                    : "NeonCatSensorHost is already uninstalled.");
        }

        string detail = pawnIoPresent
            ? "NeonCatSensorHost uninstalled cleanly. Shared PawnIO driver was intentionally preserved because other monitoring applications may depend on it; remove PawnIO separately via Windows Installed Apps or 'winget uninstall namazso.PawnIO' if no longer needed."
            : "NeonCatSensorHost uninstalled cleanly.";

        return new LifecycleActionResult(
            Succeeded: true,
            ResultingState: SensorHostInstallLifecycleState.Uninstalled,
            PawnIoDetected: pawnIoPresent,
            PawnIoPreserved: true,
            Detail: detail);
    }

    private LifecycleActionResult BuildUninstallRejection(
        UninstallOwnershipDecision decision,
        string reason,
        bool liveServiceExists,
        bool pawnIoPresent)
    {
        string code = decision == UninstallOwnershipDecision.IdentityMismatch
            ? "UNINSTALL_IDENTITY_MISMATCH"
            : "UNINSTALL_IDENTITY_UNVERIFIED";
        return new LifecycleActionResult(
            Succeeded: false,
            ResultingState: liveServiceExists
                ? SensorHostInstallLifecycleState.Active
                : SensorHostInstallLifecycleState.Uninstalled,
            PawnIoDetected: pawnIoPresent,
            PawnIoPreserved: true,
            Detail: $"{code}: {reason} Existing state was preserved.");
    }

    private UninstallOwnershipDecision ValidateUninstallOwnership(
        out string reason,
        out bool liveServiceExists,
        bool holdingTransactionLock = false)
    {
        reason = string.Empty;
        liveServiceExists = false;
        string normalizedRoot = TrimFullPath(InstallRoot);

        LiveServiceStatus liveStatus;
        try
        {
            liveStatus = _serviceAdapter.QueryLiveServiceStatus(ScmServiceRegistrationHelper.DefaultServiceName);
        }
        catch (Exception ex)
        {
            reason = $"unable to query live service status: {ex.Message}";
            return UninstallOwnershipDecision.IdentityUnverified;
        }

        liveServiceExists = liveStatus.Exists;
        if (liveStatus.Exists)
        {
            string? serviceExe = FileBackedServiceAdapter.ExtractQuotedExecutablePath(liveStatus.BinaryCommandLine);
            string? liveRoot = TryDeriveInstallRootFromServiceExecutable(serviceExe);
            if (string.IsNullOrWhiteSpace(liveRoot))
            {
                reason = $"live service binary path '{liveStatus.BinaryCommandLine ?? "(none)"}' does not identify an install root under 'versions'.";
                return UninstallOwnershipDecision.IdentityUnverified;
            }

            if (!ArePathsEqual(liveRoot, normalizedRoot))
            {
                reason = $"live service is registered to install root '{liveRoot}', which does not match requested '{normalizedRoot}'.";
                return UninstallOwnershipDecision.IdentityMismatch;
            }
        }

        ServiceRegistrationRecord? persistedReg = null;
        try
        {
            persistedReg = _serviceAdapter.ReadRegistration();
        }
        catch (Exception ex)
        {
            reason = $"unable to read persisted service registration: {ex.Message}";
            return UninstallOwnershipDecision.IdentityUnverified;
        }

        if (persistedReg is not null)
        {
            string? regExe = FileBackedServiceAdapter.ExtractQuotedExecutablePath(persistedReg.QuotedBinaryCommandLine);
            string? regRoot = TryDeriveInstallRootFromServiceExecutable(regExe);
            if (string.IsNullOrWhiteSpace(regRoot))
            {
                reason = $"service registration for '{persistedReg.ServiceName}' does not identify an install root under 'versions'.";
                return UninstallOwnershipDecision.IdentityUnverified;
            }

            if (!ArePathsEqual(regRoot, normalizedRoot))
            {
                reason = $"service registration for '{persistedReg.ServiceName}' points to install root '{regRoot}', which does not match requested '{normalizedRoot}'.";
                return UninstallOwnershipDecision.IdentityMismatch;
            }
        }

        AddRemoveProgramsEntry? arp = null;
        try
        {
            arp = _uninstallStore.ReadEntry(ScmServiceRegistrationHelper.DefaultUninstallKeyName);
        }
        catch (Exception ex)
        {
            reason = $"unable to read Add/Remove Programs registration: {ex.Message}";
            return UninstallOwnershipDecision.IdentityUnverified;
        }

        if (arp is not null)
        {
            if (string.IsNullOrWhiteSpace(arp.InstallLocation) || !ArePathsEqual(arp.InstallLocation, normalizedRoot))
            {
                reason = $"Add/Remove Programs registration belongs to install root '{arp.InstallLocation}', which does not match requested '{normalizedRoot}'.";
                return UninstallOwnershipDecision.IdentityMismatch;
            }
        }

        CurrentReleaseRecord? current = null;
        try
        {
            current = ReadCurrentRelease();
        }
        catch (Exception ex)
        {
            reason = $"unable to read current release record: {ex.Message}";
            return UninstallOwnershipDecision.IdentityUnverified;
        }

        if (current is not null)
        {
            string? releaseRoot = TryDeriveInstallRootFromVersionDirectory(current.VersionDirectory);
            if (string.IsNullOrWhiteSpace(releaseRoot))
            {
                reason = $"current release directory '{current.VersionDirectory}' does not identify an install root under 'versions'.";
                return UninstallOwnershipDecision.IdentityUnverified;
            }

            if (!ArePathsEqual(releaseRoot, normalizedRoot))
            {
                reason = $"current release directory '{current.VersionDirectory}' belongs to install root '{releaseRoot}', which does not match requested '{normalizedRoot}'.";
                return UninstallOwnershipDecision.IdentityMismatch;
            }
        }

        InstallTransactionRecord? journal = null;
        try
        {
            journal = ReadTransactionJournal();
        }
        catch (Exception ex)
        {
            reason = $"unable to read transaction journal: {ex.Message}";
            return UninstallOwnershipDecision.IdentityUnverified;
        }

        if (journal is not null && !string.IsNullOrWhiteSpace(journal.TargetVersionDirectory))
        {
            string? journalRoot = TryDeriveInstallRootFromVersionDirectory(journal.TargetVersionDirectory);
            if (string.IsNullOrWhiteSpace(journalRoot))
            {
                reason = $"transaction journal target '{journal.TargetVersionDirectory}' does not identify an install root under 'versions'.";
                return UninstallOwnershipDecision.IdentityUnverified;
            }

            if (!ArePathsEqual(journalRoot, normalizedRoot))
            {
                reason = $"transaction journal target '{journal.TargetVersionDirectory}' belongs to install root '{journalRoot}', which does not match requested '{normalizedRoot}'.";
                return UninstallOwnershipDecision.IdentityMismatch;
            }
        }

        if (liveStatus.Exists ||
            persistedReg is not null ||
            arp is not null ||
            current is not null ||
            IsValidTransactionJournal(journal))
        {
            return UninstallOwnershipDecision.Owned;
        }

        if (!Directory.Exists(normalizedRoot))
        {
            return UninstallOwnershipDecision.NothingToClean;
        }

        bool hasUnownedEntries = false;
        try
        {
            foreach (string entry in Directory.EnumerateFileSystemEntries(normalizedRoot))
            {
                if (holdingTransactionLock && IsKnownStateLockOnlyDirectory(entry))
                {
                    continue;
                }

                hasUnownedEntries = true;
                break;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            reason = $"unable to inspect requested install root '{normalizedRoot}': {ex.Message}";
            return UninstallOwnershipDecision.IdentityUnverified;
        }

        if (!hasUnownedEntries)
        {
            return UninstallOwnershipDecision.NothingToClean;
        }

        reason = $"no matching service, Add/Remove Programs entry, release record, or verified transaction journal confirms ownership of '{normalizedRoot}', which contains unowned files.";
        return UninstallOwnershipDecision.IdentityUnverified;
    }

    private static bool IsKnownStateLockOnlyDirectory(string entry)
    {
        if (!Directory.Exists(entry) ||
            !string.Equals(Path.GetFileName(entry), "state", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        try
        {
            foreach (string child in Directory.EnumerateFileSystemEntries(entry))
            {
                if (File.Exists(child) &&
                    string.Equals(Path.GetFileName(child), TransactionLockFileName, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                return false;
            }

            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool IsValidTransactionJournal(InstallTransactionRecord? journal) =>
        journal is not null &&
        !string.IsNullOrWhiteSpace(journal.TransactionId) &&
        string.Equals(journal.PackageId, "NeonCat.SensorHost", StringComparison.OrdinalIgnoreCase) &&
        !string.IsNullOrWhiteSpace(journal.TargetVersion) &&
        !string.IsNullOrWhiteSpace(journal.TargetVersionDirectory) &&
        journal.TransitionHistory is not null;

    private CurrentReleaseRecord? TryReadCurrentReleaseSafe()
    {
        try
        {
            return File.Exists(CurrentReleasePath) ? ReadCurrentRelease() : null;
        }
        catch
        {
            return null;
        }
    }

    private InstallTransactionRecord? TryReadTransactionJournalSafe()
    {
        try
        {
            return File.Exists(TransactionJournalPath) ? ReadTransactionJournal() : null;
        }
        catch
        {
            return null;
        }
    }

    private ServiceRegistrationRecord? TryReadServiceRegistrationSafe()
    {
        try
        {
            return _serviceAdapter.ReadRegistration();
        }
        catch
        {
            return null;
        }
    }

    private LiveServiceStatus? TryQueryLiveServiceStatusSafe()
    {
        try
        {
            return _serviceAdapter.QueryLiveServiceStatus(ScmServiceRegistrationHelper.DefaultServiceName);
        }
        catch
        {
            return null;
        }
    }

    private void DeleteKnownUninstallStateFiles()
    {
        if (!Directory.Exists(StateRoot))
        {
            return;
        }

        string[] knownStateFiles =
        [
            "current-release.json",
            "install-transaction.json",
            "service-config.json",
            "add-remove-programs.json"
        ];
        foreach (string knownName in knownStateFiles)
        {
            TryDeleteFileBestEffort(Path.Combine(StateRoot, knownName));
        }

        foreach (string entry in Directory.EnumerateFiles(StateRoot))
        {
            string name = Path.GetFileName(entry);
            if (string.Equals(name, TransactionLockFileName, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            foreach (string knownName in knownStateFiles)
            {
                if (name.StartsWith(knownName + ".tmp.", StringComparison.OrdinalIgnoreCase))
                {
                    TryDeleteFileBestEffort(entry);
                    break;
                }
            }
        }

        if (Directory.Exists(LogsRoot))
        {
            TryDeleteFileBestEffort(Path.Combine(LogsRoot, "crash-sensorhost.log"));
            TryDeleteFileBestEffort(Path.Combine(LogsRoot, "crash-sensorhost.log.1"));
            TryDeleteDirectoryIfEmpty(LogsRoot);
        }
    }

    private void DeleteKnownUninstallRootTransients()
    {
        if (!Directory.Exists(InstallRoot))
        {
            return;
        }

        string installerPrefix = PersistedInstallerFileName + ".";
        foreach (string entry in Directory.EnumerateFiles(InstallRoot))
        {
            string name = Path.GetFileName(entry);
            bool isKnownTransient =
                string.Equals(name, PersistedInstallerFileName + ".rollback.bak", StringComparison.OrdinalIgnoreCase) ||
                name.StartsWith(installerPrefix + "tmp.", StringComparison.OrdinalIgnoreCase);
            if (isKnownTransient)
            {
                TryDeleteFileBestEffort(entry);
            }
        }
    }

    private void DeleteOwnedUninstallStagingDirectories(InstallTransactionRecord? journal)
    {
        if (!Directory.Exists(StagingRoot))
        {
            return;
        }

        if (IsValidTransactionJournal(journal))
        {
            string? stagingCandidate = !string.IsNullOrWhiteSpace(journal!.StagingDirectory)
                ? journal.StagingDirectory
                : Path.Combine(StagingRoot, journal.TransactionId);
            if (TryGetStrictChildPath(stagingCandidate, StagingRoot, out string? fullStaging))
            {
                TryDeleteDirectoryBestEffort(fullStaging!);
            }
        }

        TryDeleteDirectoryIfEmpty(StagingRoot);
    }

    private void DeleteOwnedUninstallVersionDirectories(
        CurrentReleaseRecord? currentRelease,
        InstallTransactionRecord? journal,
        ServiceRegistrationRecord? persistedRegistration,
        LiveServiceStatus? liveStatus)
    {
        if (!Directory.Exists(VersionsRoot))
        {
            return;
        }

        List<string?> candidates = [];
        if (currentRelease is not null)
        {
            candidates.Add(currentRelease.VersionDirectory);
        }

        if (IsValidTransactionJournal(journal))
        {
            candidates.Add(journal!.TargetVersionDirectory);
            candidates.Add(journal.PreviousVersionDirectory);
            candidates.Add(journal.PreviousReleaseSnapshot?.VersionDirectory);
        }

        if (persistedRegistration is not null)
        {
            string? regExe = FileBackedServiceAdapter.ExtractQuotedExecutablePath(persistedRegistration.QuotedBinaryCommandLine);
            if (regExe is not null && ArePathsEqual(TryDeriveInstallRootFromServiceExecutable(regExe), TrimFullPath(InstallRoot)))
            {
                candidates.Add(Path.GetDirectoryName(Path.GetFullPath(regExe)));
            }
        }

        if (liveStatus is not null)
        {
            string? liveExe = FileBackedServiceAdapter.ExtractQuotedExecutablePath(liveStatus.BinaryCommandLine);
            if (liveExe is not null && ArePathsEqual(TryDeriveInstallRootFromServiceExecutable(liveExe), TrimFullPath(InstallRoot)))
            {
                candidates.Add(Path.GetDirectoryName(Path.GetFullPath(liveExe)));
            }
        }

        HashSet<string> deleted = new(StringComparer.OrdinalIgnoreCase);
        foreach (string? candidate in candidates)
        {
            if (!TryGetStrictChildPath(candidate, VersionsRoot, out string? fullVersionDir))
            {
                continue;
            }

            if (deleted.Add(fullVersionDir!))
            {
                TryDeleteDirectoryBestEffort(fullVersionDir!);
            }
        }

        TryDeleteDirectoryIfEmpty(VersionsRoot);
    }

    private static bool TryGetStrictChildPath(string? candidatePath, string expectedRoot, out string? fullPath)
    {
        fullPath = null;
        if (string.IsNullOrWhiteSpace(candidatePath))
        {
            return false;
        }

        string fullCandidate;
        string root;
        try
        {
            fullCandidate = TrimFullPath(candidatePath);
            root = TrimFullPath(expectedRoot);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }

        if (!fullCandidate.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        fullPath = fullCandidate;
        return true;
    }

    private bool IsKnownInstallDirectoryPendingRemoval(string entry)
    {
        if (!Directory.Exists(entry))
        {
            return false;
        }

        string name = Path.GetFileName(entry);
        bool isState = string.Equals(name, "state", StringComparison.OrdinalIgnoreCase);
        bool isStaging = string.Equals(name, "staging", StringComparison.OrdinalIgnoreCase);
        bool isVersions = string.Equals(name, "versions", StringComparison.OrdinalIgnoreCase);
        if (!isState && !isStaging && !isVersions)
        {
            return false;
        }

        try
        {
            foreach (string child in Directory.EnumerateFileSystemEntries(entry))
            {
                if (isState &&
                    File.Exists(child) &&
                    string.Equals(Path.GetFileName(child), TransactionLockFileName, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                return false;
            }

            return true;
        }
        catch
        {
            return false;
        }
    }

    private bool HasForeignEntriesInInstallRoot(string persistedInstallerPath)
    {
        if (!Directory.Exists(InstallRoot))
        {
            return false;
        }

        string persistedFull = Path.GetFullPath(persistedInstallerPath);
        foreach (string entry in Directory.EnumerateFileSystemEntries(InstallRoot))
        {
            if (string.Equals(Path.GetFullPath(entry), persistedFull, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (IsKnownInstallDirectoryPendingRemoval(entry))
            {
                continue;
            }

            return true;
        }

        return false;
    }

    internal static string? TryDeriveInstallRootFromServiceExecutable(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return null;
        }

        string fullExe;
        try
        {
            fullExe = Path.GetFullPath(executablePath.Trim().Trim('"'));
        }
        catch
        {
            return null;
        }

        if (!string.Equals(Path.GetFileName(fullExe), "NeonCat.SensorHost.exe", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return TryDeriveInstallRootFromVersionDirectory(Path.GetDirectoryName(fullExe));
    }

    internal static string? TryDeriveInstallRootFromVersionDirectory(string? versionDirectory)
    {
        if (string.IsNullOrWhiteSpace(versionDirectory))
        {
            return null;
        }

        string fullVersionDir;
        try
        {
            fullVersionDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(versionDirectory));
        }
        catch
        {
            return null;
        }

        string? versionsDir = Path.GetDirectoryName(fullVersionDir);
        if (string.IsNullOrWhiteSpace(versionsDir) ||
            !string.Equals(Path.GetFileName(versionsDir), "versions", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        string? installRoot = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(versionsDir));
        return string.IsNullOrWhiteSpace(installRoot) ? null : Path.TrimEndingDirectorySeparator(installRoot);
    }

    private HealthCheckOutcome VerifyLiveSwitchedProcess(string targetVersionDir, LiveServiceStatus preStopStatus)
    {
        LiveServiceStatus live = _serviceAdapter.QueryLiveServiceStatus(ScmServiceRegistrationHelper.DefaultServiceName);
        if (!live.Exists || !string.Equals(live.RuntimeState, "Running", StringComparison.OrdinalIgnoreCase))
        {
            return new HealthCheckOutcome(false, $"Live service state after switch is '{live.RuntimeState}'.");
        }

        if (live.ProcessId == 0)
        {
            return new HealthCheckOutcome(false, "Live service reported Running with PID 0.");
        }

        if (preStopStatus.Exists &&
            string.Equals(preStopStatus.RuntimeState, "Running", StringComparison.OrdinalIgnoreCase) &&
            preStopStatus.ProcessId != 0 &&
            live.ProcessId == preStopStatus.ProcessId)
        {
            return new HealthCheckOutcome(
                false,
                $"Service PID remained unchanged ({live.ProcessId}); previous process instance is still running.");
        }

        string expectedExe = Path.Combine(Path.GetFullPath(targetVersionDir), "NeonCat.SensorHost.exe");
        if (!string.IsNullOrWhiteSpace(live.BinaryCommandLine) &&
            !live.BinaryCommandLine.Contains(expectedExe, StringComparison.OrdinalIgnoreCase))
        {
            return new HealthCheckOutcome(
                false,
                $"SCM binary command line '{live.BinaryCommandLine}' does not point to '{expectedExe}'.");
        }

        if (!string.IsNullOrWhiteSpace(live.ProcessImagePath) &&
            !ArePathsEqual(live.ProcessImagePath, expectedExe))
        {
            return new HealthCheckOutcome(
                false,
                $"Running service process image '{live.ProcessImagePath}' does not match '{expectedExe}'.");
        }

        return new HealthCheckOutcome(true, $"Verified live service PID {live.ProcessId}.");
    }

    private InstallExecutionResult HandlePreSwitchStopFailure(
        ref InstallTransactionRecord record,
        List<TransactionStateTransition> history,
        CurrentReleaseRecord? previousRelease,
        string candidateVersionDir,
        string stagingDir,
        string errorCode,
        string failureDetail,
        Action<InstallTransactionState>? observer)
    {
        record = record with
        {
            FailureCode = errorCode,
            FailureDetail = failureDetail
        };

        // SCM configuration has not been altered yet; never issue a second StopService on the active service.
        if (record.CandidateDirectoryOwnedByTx &&
            !string.IsNullOrWhiteSpace(candidateVersionDir) &&
            (previousRelease is null || !ArePathsEqual(candidateVersionDir, previousRelease.VersionDirectory)))
        {
            TryDeleteDirectoryBestEffort(candidateVersionDir);
        }

        TryDeleteDirectoryBestEffort(stagingDir);

        InstallTransactionState terminalState = previousRelease is not null
            ? InstallTransactionState.RolledBack
            : InstallTransactionState.Failed;
        PersistTransition(
            ref record,
            history,
            terminalState,
            $"Aborted before SCM switch because service stop failed ({failureDetail}); existing service preserved.",
            observer,
            swallowObserverException: true);

        return new InstallExecutionResult(
            Succeeded: false,
            RolledBack: previousRelease is not null,
            ErrorCode: errorCode,
            ErrorDetail: failureDetail,
            TransactionRecord: record);
    }

    private InstallExecutionResult PerformAutomaticRollback(
        ref InstallTransactionRecord record,
        List<TransactionStateTransition> history,
        CurrentReleaseRecord? previousRelease,
        string failedVersionDir,
        string stagingDir,
        string failureDetail,
        Action<InstallTransactionState>? observer,
        string failureCode = "HEALTH_CHECK_FAILED",
        string rolledBackErrorCode = "HEALTH_CHECK_FAILED_ROLLED_BACK",
        string noRollbackTargetErrorCode = "HEALTH_CHECK_FAILED_NO_ROLLBACK_TARGET")
    {
        record = record with
        {
            FailureCode = failureCode,
            FailureDetail = failureDetail
        };
        PersistTransition(
            ref record,
            history,
            InstallTransactionState.RollingBack,
            $"Initiating automatic rollback ({failureDetail}).",
            observer,
            swallowObserverException: true);

        if (previousRelease is null || !Directory.Exists(previousRelease.VersionDirectory))
        {
            bool genuineFirstInstall = record.HasCapturedPreviousReleaseSnapshot
                ? record.WasFirstInstall
                : (!record.HadPreExistingService && !record.HadPreExistingInstaller && !record.HadPreExistingArpEntry);

            if (genuineFirstInstall || record.PreviousServiceRegistration is null)
            {
                try { _serviceAdapter.StopService(ScmServiceRegistrationHelper.DefaultServiceName); } catch { }
                if (genuineFirstInstall)
                {
                    try { _serviceAdapter.DeleteService(ScmServiceRegistrationHelper.DefaultServiceName); } catch { }
                }
            }

            RestorePersistedInstallerBackupBestEffort(record.PreviousInstallerBackupPath);
            if (genuineFirstInstall)
            {
                _uninstallStore.DeleteEntry(ScmServiceRegistrationHelper.DefaultUninstallKeyName);
                TryDeleteFileBestEffort(CurrentReleasePath);
                if (!record.HadPreExistingInstaller)
                {
                    TryDeleteFileBestEffort(Path.Combine(InstallRoot, PersistedInstallerFileName));
                }
            }

            bool candidateClean = true;
            if ((record.CandidateDirectoryOwnedByTx || !record.HasCapturedPreviousReleaseSnapshot) &&
                !string.IsNullOrWhiteSpace(failedVersionDir))
            {
                candidateClean = TryDeleteDirectoryChecked(failedVersionDir);
            }
            bool stagingClean = TryDeleteDirectoryChecked(stagingDir);

            if (!candidateClean || !stagingClean)
            {
                string incompleteDetail = $"{failureDetail}; cleanup incomplete on rollback failure.";
                record = record with { FailureDetail = incompleteDetail };
                try
                {
                    WriteAtomicJson(TransactionJournalPath, record, InstallJsonContext.Default.InstallTransactionRecord);
                }
                catch
                {
                }

                return new InstallExecutionResult(
                    Succeeded: false,
                    RolledBack: false,
                    ErrorCode: "ROLLBACK_INCOMPLETE",
                    ErrorDetail: incompleteDetail,
                    TransactionRecord: record);
            }

            string noTargetMsg = previousRelease is null
                ? "No previous verified version available for rollback; cleaned up registered service and candidate files."
                : "Previous verified version directory missing; preserved pre-existing state without destructive overwrite.";
            PersistTransition(
                ref record,
                history,
                InstallTransactionState.Failed,
                noTargetMsg,
                observer,
                swallowObserverException: true);

            return new InstallExecutionResult(
                Succeeded: false,
                RolledBack: false,
                ErrorCode: noRollbackTargetErrorCode,
                ErrorDetail: failureDetail,
                TransactionRecord: record);
        }

        try
        {
            VerifyDirectoryMatchesManifest(previousRelease.VersionDirectory, previousRelease.Files);

            _serviceAdapter.StopService(ScmServiceRegistrationHelper.DefaultServiceName);
            _serviceAdapter.RegisterOrSwitchService(
                serviceName: ScmServiceRegistrationHelper.DefaultServiceName,
                displayName: ScmServiceRegistrationHelper.DefaultDisplayName,
                version: previousRelease.Version,
                monotonicVersion: previousRelease.MonotonicVersion,
                versionDirectory: previousRelease.VersionDirectory,
                accountMode: previousRelease.AccountMode,
                enableEtwFps: previousRelease.EnableEtwFps);

            RestorePersistedInstallerBackupBestEffort(record.PreviousInstallerBackupPath);

            // Restore CurrentRelease and Add/Remove Programs metadata to the verified previous release
            WriteAtomicJson(CurrentReleasePath, previousRelease, InstallJsonContext.Default.CurrentReleaseRecord);
            string persistedInstaller = Path.Combine(InstallRoot, PersistedInstallerFileName);
            string restoreUninstallExe = File.Exists(persistedInstaller) ? persistedInstaller : _installerExecutablePath;
            AddRemoveProgramsEntry restoredArp = ScmServiceRegistrationHelper.BuildAddRemoveProgramsEntry(
                InstallRoot,
                previousRelease.Version,
                restoreUninstallExe);
            _uninstallStore.WriteEntry(restoredArp);

            // Clean up failed candidate and staging ONLY AFTER previous service configuration is restored
            bool candidateClean = true;
            if ((record.CandidateDirectoryOwnedByTx || !record.HasCapturedPreviousReleaseSnapshot) &&
                !string.IsNullOrWhiteSpace(failedVersionDir) &&
                !ArePathsEqual(failedVersionDir, previousRelease.VersionDirectory))
            {
                candidateClean = TryDeleteDirectoryChecked(failedVersionDir);
            }
            bool stagingClean = TryDeleteDirectoryChecked(stagingDir);

            if (!candidateClean || !stagingClean)
            {
                throw new IOException("Failed to remove failed candidate or staging directory after restoring previous release.");
            }

            PersistTransition(
                ref record,
                history,
                InstallTransactionState.RolledBack,
                $"Restored verified version {previousRelease.Version} (monotonic={previousRelease.MonotonicVersion}) at '{previousRelease.VersionDirectory}'.",
                observer,
                swallowObserverException: true);

            return new InstallExecutionResult(
                Succeeded: false,
                RolledBack: true,
                ErrorCode: rolledBackErrorCode,
                ErrorDetail: failureDetail,
                TransactionRecord: record);
        }
        catch (Exception rollbackEx)
        {
            // Keep journal in recoverable RollingBack state so --recover can retry without losing original failure context.
            string combinedDetail = $"{failureDetail}; rollback error: {rollbackEx.Message}";
            record = record with { FailureDetail = combinedDetail };
            try
            {
                WriteAtomicJson(TransactionJournalPath, record, InstallJsonContext.Default.InstallTransactionRecord);
            }
            catch
            {
            }

            return new InstallExecutionResult(
                Succeeded: false,
                RolledBack: false,
                ErrorCode: "ROLLBACK_INCOMPLETE",
                ErrorDetail: combinedDetail,
                TransactionRecord: record);
        }
    }

    internal static void VerifyDirectoryMatchesManifest(string directory, IReadOnlyList<ManifestFileEntry> files)
    {
        List<(ManifestFileEntry Entry, string FullSourcePath, FileStream LockedStream)> lockedFiles =
            SignedManifestCrypto.OpenAndVerifyLockedInventory(directory, files);
        foreach ((_, _, FileStream s) in lockedFiles)
        {
            s.Dispose();
        }
    }

    private static void AssertHashAndSize(ManifestFileEntry entry, long actualSize, byte[] actualHash)
    {
        if (actualSize != entry.SizeBytes)
        {
            throw new SecurityRejectionException(
                "PAYLOAD_SIZE_MISMATCH",
                $"Payload '{entry.RelativePath}' size mismatch: expected {entry.SizeBytes}, got {actualSize}.");
        }

        byte[] expectedHash = Convert.FromHexString(entry.Sha256Hex);
        if (!CryptographicOperations.FixedTimeEquals(actualHash, expectedHash))
        {
            throw new SecurityRejectionException(
                "PAYLOAD_HASH_MISMATCH",
                $"Payload '{entry.RelativePath}' SHA-256 mismatch.");
        }
    }

    private const string TransactionLockFileName = "tx.lock";

    private IDisposable AcquireTransactionLock()
    {
        Directory.CreateDirectory(StateRoot);
        string lockPath = Path.Combine(StateRoot, TransactionLockFileName);
        long deadlineMs = Environment.TickCount64 + 15_000;

        while (true)
        {
            try
            {
                FileStream lockStream = new(
                    lockPath,
                    FileMode.OpenOrCreate,
                    FileAccess.ReadWrite,
                    FileShare.None,
                    bufferSize: 1,
                    FileOptions.DeleteOnClose);
                return new FileTransactionLockGuard(lockStream);
            }
            catch (IOException) when (Environment.TickCount64 < deadlineMs)
            {
                Thread.Sleep(25);
            }
            catch (UnauthorizedAccessException) when (Environment.TickCount64 < deadlineMs)
            {
                Thread.Sleep(25);
            }
        }
    }

    private sealed class FileTransactionLockGuard(FileStream lockStream) : IDisposable
    {
        private FileStream? _lockStream = lockStream;

        public void Dispose()
        {
            FileStream? fs = Interlocked.Exchange(ref _lockStream, null);
            if (fs is null)
            {
                return;
            }

            try
            {
                fs.Dispose();
            }
            catch
            {
            }
        }
    }

    private void PersistTransition(
        ref InstallTransactionRecord record,
        List<TransactionStateTransition> history,
        InstallTransactionState nextState,
        string detail,
        Action<InstallTransactionState>? observer,
        bool swallowObserverException = false)
    {
        history.Add(new TransactionStateTransition(nextState, UtcNowIso(), detail));
        InstallTransactionRecord updated = record with
        {
            CurrentState = nextState,
            TransitionHistory = history.ToArray()
        };
        WriteAtomicJson(TransactionJournalPath, updated, InstallJsonContext.Default.InstallTransactionRecord);
        record = updated;

        if (observer is not null)
        {
            if (swallowObserverException)
            {
                try { observer(nextState); } catch { }
            }
            else
            {
                observer(nextState);
            }
        }
    }

    private static bool TryDeleteDirectoryChecked(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Directory.Exists(path))
        {
            return true;
        }

        try
        {
            Directory.Delete(path, recursive: true);
            return !Directory.Exists(path);
        }
        catch
        {
            return false;
        }
    }

    private static void WriteAtomicJson<T>(
        string targetPath,
        T value,
        System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> typeInfo)
    {
        string tempPath = $"{targetPath}.tmp.{Guid.NewGuid():N}";
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(value, typeInfo);
        using (FileStream fs = new(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        {
            fs.Write(bytes, 0, bytes.Length);
            fs.Flush(flushToDisk: true);
        }

        File.Move(tempPath, targetPath, overwrite: true);
    }

    private static void ReleaseLockedStreams(List<(ManifestFileEntry Entry, string FullSourcePath, FileStream LockedStream)> lockedFiles)
    {
        foreach ((_, _, FileStream stream) in lockedFiles)
        {
            stream.Dispose();
        }
        lockedFiles.Clear();
    }

    private string PersistInstallerBinaryIfApplicable(string persistedInstallerPath)
    {
        string dstFull = Path.GetFullPath(persistedInstallerPath);
        if (string.IsNullOrWhiteSpace(_installerExecutablePath))
        {
            return dstFull;
        }

        string srcFull = Path.GetFullPath(_installerExecutablePath);
        bool isNamedInstaller = string.Equals(
            Path.GetFileName(srcFull),
            PersistedInstallerFileName,
            StringComparison.OrdinalIgnoreCase);

        if (isNamedInstaller && File.Exists(srcFull))
        {
            if (!string.Equals(srcFull, dstFull, StringComparison.OrdinalIgnoreCase))
            {
                Directory.CreateDirectory(InstallRoot);
                string tempPath = $"{dstFull}.tmp.{Guid.NewGuid():N}";
                try
                {
                    using (FileStream srcStream = new(
                        srcFull,
                        FileMode.Open,
                        FileAccess.Read,
                        FileShare.ReadWrite | FileShare.Delete,
                        64 * 1024,
                        FileOptions.SequentialScan))
                    using (FileStream dstStream = new(
                        tempPath,
                        FileMode.CreateNew,
                        FileAccess.Write,
                        FileShare.None,
                        64 * 1024,
                        FileOptions.WriteThrough))
                    {
                        srcStream.CopyTo(dstStream);
                        dstStream.Flush(flushToDisk: true);
                    }

                    File.Move(tempPath, dstFull, overwrite: true);
                }
                finally
                {
                    if (File.Exists(tempPath))
                    {
                        try { File.Delete(tempPath); } catch { }
                    }
                }
            }

            return dstFull;
        }

        return File.Exists(dstFull) ? dstFull : srcFull;
    }

    private static bool IsPathInsideDirectory(string? candidateFilePath, string directoryPath)
    {
        if (string.IsNullOrWhiteSpace(candidateFilePath) || string.IsNullOrWhiteSpace(directoryPath))
        {
            return false;
        }

        string fullCandidate = Path.GetFullPath(candidateFilePath);
        string fullDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directoryPath)) + Path.DirectorySeparatorChar;
        return fullCandidate.StartsWith(fullDir, StringComparison.OrdinalIgnoreCase);
    }

    private static void TryDeleteDirectoryIfEmpty(string path)
    {
        try
        {
            if (!string.IsNullOrWhiteSpace(path) &&
                Directory.Exists(path) &&
                !Directory.EnumerateFileSystemEntries(path).Any())
            {
                Directory.Delete(path, recursive: false);
            }
        }
        catch
        {
        }
    }

    private static string? BackupExistingPersistedInstallerIfPresent(string persistedInstallerPath)
    {
        string dstFull = Path.GetFullPath(persistedInstallerPath);
        if (!File.Exists(dstFull))
        {
            return null;
        }

        string backupPath = dstFull + ".rollback.bak";
        File.Copy(dstFull, backupPath, overwrite: true);
        return backupPath;
    }

    private void RestorePersistedInstallerBackupBestEffort(string? backupPath)
    {
        if (string.IsNullOrWhiteSpace(backupPath) || !File.Exists(backupPath))
        {
            return;
        }

        try
        {
            string dstFull = Path.Combine(InstallRoot, PersistedInstallerFileName);
            File.Move(backupPath, dstFull, overwrite: true);
        }
        catch
        {
        }
    }

    private static bool ArePathsEqual(string? left, string? right)
    {
        if (string.IsNullOrWhiteSpace(left) || string.IsNullOrWhiteSpace(right))
        {
            return false;
        }

        string normLeft = Path.TrimEndingDirectorySeparator(Path.GetFullPath(left));
        string normRight = Path.TrimEndingDirectorySeparator(Path.GetFullPath(right));
        return string.Equals(normLeft, normRight, StringComparison.OrdinalIgnoreCase);
    }

    private static void TryDeleteFileBestEffort(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
        }
    }

    private static void TryDeleteDirectoryBestEffort(string path)
    {
        try
        {
            if (!string.IsNullOrWhiteSpace(path) && Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch
        {
        }
    }

    private static string UtcNowIso() => DateTimeOffset.UtcNow.ToString("O");
}
