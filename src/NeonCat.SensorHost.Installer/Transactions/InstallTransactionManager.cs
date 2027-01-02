using System.Text.Json;
using NeonCat.SensorHost.Installer.Security;

namespace NeonCat.SensorHost.Installer.Transactions;

/// <summary>
/// Persisted 7-state recoverable signed install transaction manager for NeonCat.SensorHost:
/// Verified -&gt; Staged -&gt; Installed -&gt; ServiceStopped -&gt; ServiceConfigurationSwitched -&gt; HealthChecked -&gt; Committed
/// with automatic rollback on HealthCheck failure, crash recovery, and clean 3-state disable/uninstall.
/// </summary>
public sealed partial class InstallTransactionManager
{
    public const string PersistedInstallerFileName = "NeonCat.SensorHost.Installer.exe";
    private const string TransactionLockFileName = "tx.lock";

    public string InstallRoot => _layout.InstallRoot;
    public string PersistedInstallerPath => Path.Combine(InstallRoot, PersistedInstallerFileName);
    public string StagingRoot => _layout.StagingRoot;
    public string VersionsRoot => _layout.VersionsRoot;
    public string StateRoot => _layout.StateRoot;
    public string LogsRoot => _layout.LogsRoot;
    public string TransactionJournalPath => Path.Combine(StateRoot, "install-transaction.json");
    public string CurrentReleasePath => Path.Combine(StateRoot, "current-release.json");
    public string ServiceConfigPath => Path.Combine(StateRoot, "service-config.json");

    private bool IsLiveScmMode => _layout.IsRealScmAdapter;

    private readonly InstallDirectoryLayout _layout;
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
        IServiceControllerAdapter serviceAdapter,
        IUninstallRegistryStore uninstallStore,
        byte[]? pinnedPublicKeySpki = null,
        IPawnIoPresenceChecker? pawnIoChecker = null,
        ServiceAccountMode? serviceAccountMode = null,
        string? installerExecutablePath = null,
        bool? enableEtwFps = null,
        string? currentProcessPath = null,
        Func<string, bool>? scheduleDeleteOnReboot = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(installRoot);
        ArgumentNullException.ThrowIfNull(serviceAdapter);
        ArgumentNullException.ThrowIfNull(uninstallStore);

        _layout = InstallDirectoryLayout.FromInstallRoot(installRoot, serviceAdapter is WindowsScmServiceAdapter);
        _pinnedPublicKeySpki = (pinnedPublicKeySpki ?? EmbeddedReleaseTrustAnchor.GetDefaultPublicKeySpki()).ToArray();
        _serviceAdapter = serviceAdapter;
        _uninstallStore = uninstallStore;
        _pawnIoChecker = pawnIoChecker ?? new WindowsPawnIoPresenceChecker();
        _serviceAccountMode = serviceAccountMode;
        _enableEtwFps = enableEtwFps;
        _installerExecutablePath = installerExecutablePath
            ?? Environment.ProcessPath
            ?? Path.Combine(InstallRoot, PersistedInstallerFileName);
        _currentProcessPath = currentProcessPath ?? Environment.ProcessPath;
        _scheduleDeleteOnReboot = scheduleDeleteOnReboot
            ?? (static path => Win32InstallerInterop.MoveFileEx(path, null, Win32InstallerInterop.MoveFileDelayUntilReboot));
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
            InstallSecurityAndAclValidator.ValidateLiveScmInstallRoot(_layout);
        }

        using IDisposable txLock = AcquireTransactionLock();
        InstallSecurityAndAclValidator.EnsureWorkingDirectories(_layout);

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
        if ((previousRelease is not null && InstallSecurityAndAclValidator.ArePathsEqual(targetVersionDir, previousRelease.VersionDirectory)) ||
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

                InstallSecurityAndAclValidator.AssertHashAndSize(entry, copiedBytes, copiedHash);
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
            InstallSecurityAndAclValidator.VerifyDirectoryMatchesManifest(targetVersionDir, manifest.Files);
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
                    !InstallSecurityAndAclValidator.ArePathsEqual(previousRelease.VersionDirectory, targetVersionDir) &&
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
            (previousRelease is null || !InstallSecurityAndAclValidator.ArePathsEqual(targetVersionDir, previousRelease.VersionDirectory)))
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
