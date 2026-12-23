using System.Security.Cryptography;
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
    public string TransactionJournalPath => Path.Combine(StateRoot, "install-transaction.json");
    public string CurrentReleasePath => Path.Combine(StateRoot, "current-release.json");
    public string ServiceConfigPath => Path.Combine(StateRoot, "service-config.json");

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

        Directory.CreateDirectory(InstallRoot);
        Directory.CreateDirectory(StagingRoot);
        Directory.CreateDirectory(VersionsRoot);
        Directory.CreateDirectory(StateRoot);

        _serviceAdapter = serviceAdapter ?? new FileBackedServiceAdapter(ServiceConfigPath);
        _uninstallStore = uninstallStore ?? new FileBackedUninstallRegistryStore(Path.Combine(StateRoot, "add-remove-programs.json"));
        _pawnIoChecker = pawnIoChecker ?? new WindowsPawnIoPresenceChecker();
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
        Action<InstallTransactionState>? onStatePersistedObserver = null)
    {
        string txId = Guid.NewGuid().ToString("N");
        string stagingDir = Path.Combine(StagingRoot, txId);
        Directory.CreateDirectory(InstallRoot);
        Directory.CreateDirectory(StagingRoot);
        Directory.CreateDirectory(VersionsRoot);
        Directory.CreateDirectory(StateRoot);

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
            }
        }

        // 3. Handle-locked TOCTOU defense + pre-staging payload hash verification
        List<(ManifestFileEntry Entry, string FullSourcePath, FileStream LockedStream)> lockedFiles = [];
        List<TransactionStateTransition> history = [];
        string targetVersionDir = Path.Combine(VersionsRoot, $"{manifest.Version}-m{manifest.MonotonicVersion}");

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
            TransitionHistory: history);

        try
        {
            foreach (ManifestFileEntry entry in manifest.Files)
            {
                string fullSourcePath = HandleLockedFileAccess.ValidateAndCheckAncestorDirectories(sourceDirectory, entry.RelativePath);
                SafeFileHandle lockedHandle = HandleLockedFileAccess.OpenLockedSourceFile(fullSourcePath);
                FileStream lockedStream = new(lockedHandle, FileAccess.Read, bufferSize: 64 * 1024, isAsync: false);
                lockedFiles.Add((entry, fullSourcePath, lockedStream));

                (long actualSize, byte[] actualHash) = HandleLockedFileAccess.HashLockedStreamFromStart(lockedStream);
                AssertHashAndSize(entry, actualSize, actualHash);
            }

            // State 1: Verified
            record = PersistTransition(record, history, InstallTransactionState.Verified,
                "ECDSA P-256 signature, monotonic policy, reparse checks, and payload SHA-256 verified.",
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
            record = PersistTransition(record, history, InstallTransactionState.Staged,
                $"All {manifest.Files.Count} files staged with handle-locked SHA-256 verification.",
                onStatePersistedObserver);

            // State 3: Installed (promote staging dir side-by-side into versions\, keeping previous version untouched)
            if (Directory.Exists(targetVersionDir))
            {
                Directory.Delete(targetVersionDir, recursive: true);
            }
            Directory.Move(stagingDir, targetVersionDir);
            VerifyDirectoryMatchesManifest(targetVersionDir, manifest.Files);
            record = PersistTransition(record, history, InstallTransactionState.Installed,
                $"Promoted to '{targetVersionDir}'; previous version retained.",
                onStatePersistedObserver);

            // State 4: ServiceStopped
            _serviceAdapter.StopService(ScmServiceRegistrationHelper.DefaultServiceName);
            record = PersistTransition(record, history, InstallTransactionState.ServiceStopped,
                "SensorHost service stopped.",
                onStatePersistedObserver);

            // State 5: ServiceConfigurationSwitched
            bool effectiveEnableEtwFps = _enableEtwFps ?? false;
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
            record = PersistTransition(record, history, InstallTransactionState.ServiceConfigurationSwitched,
                $"Switched service binary command line to {switchedConfig.QuotedBinaryCommandLine}.",
                onStatePersistedObserver);

            // State 6: HealthChecked (previous version MUST remain intact on disk here!)
            HealthCheckOutcome healthOutcome = healthCheck(switchedConfig);
            if (!healthOutcome.Healthy)
            {
                return PerformAutomaticRollback(
                    record,
                    history,
                    previousRelease,
                    targetVersionDir,
                    stagingDir,
                    healthOutcome.Detail,
                    onStatePersistedObserver);
            }

            record = PersistTransition(record, history, InstallTransactionState.HealthChecked,
                $"HealthCheck passed: {healthOutcome.Detail}",
                onStatePersistedObserver);

            // State 7: Committed (durably update current release + Add/Remove Programs first, then persist Committed)
            CurrentReleaseRecord newCurrentRelease = new(
                PackageId: manifest.PackageId,
                Version: manifest.Version,
                MonotonicVersion: manifest.MonotonicVersion,
                VersionDirectory: targetVersionDir,
                CommittedAtUtc: UtcNowIso(),
                Files: manifest.Files,
                EnableEtwFps: effectiveEnableEtwFps,
                AccountMode: effectiveAccountMode);
            WriteAtomicJson(CurrentReleasePath, newCurrentRelease, InstallJsonContext.Default.CurrentReleaseRecord);

            string persistedInstallerPath = Path.Combine(InstallRoot, PersistedInstallerFileName);
            string uninstallInstallerPath = PersistInstallerBinaryIfApplicable(persistedInstallerPath);

            AddRemoveProgramsEntry arpEntry = ScmServiceRegistrationHelper.BuildAddRemoveProgramsEntry(
                InstallRoot,
                manifest.Version,
                uninstallInstallerPath);
            _uninstallStore.WriteEntry(arpEntry);

            record = PersistTransition(record, history, InstallTransactionState.Committed,
                $"Committed version {manifest.Version} (monotonic={manifest.MonotonicVersion}).",
                onStatePersistedObserver);

            // Post-commit cleanup ONLY: delete superseded previous version directory AFTER Committed is persisted
            if (previousRelease is not null &&
                !string.Equals(previousRelease.VersionDirectory, targetVersionDir, StringComparison.OrdinalIgnoreCase) &&
                Directory.Exists(previousRelease.VersionDirectory))
            {
                Directory.Delete(previousRelease.VersionDirectory, recursive: true);
            }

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
            TryDeleteDirectory(stagingDir);
            return new InstallExecutionResult(
                Succeeded: false,
                RolledBack: false,
                ErrorCode: ex.ErrorCode,
                ErrorDetail: ex.Message,
                TransactionRecord: record.CurrentState == InstallTransactionState.Pending ? null : record);
        }
        catch (Exception ex)
        {
            ReleaseLockedStreams(lockedFiles);
            if (record.CurrentState is InstallTransactionState.Installed
                or InstallTransactionState.ServiceStopped
                or InstallTransactionState.ServiceConfigurationSwitched
                or InstallTransactionState.HealthChecked)
            {
                return PerformAutomaticRollback(
                    record,
                    history,
                    previousRelease,
                    targetVersionDir,
                    stagingDir,
                    ex.Message,
                    onStatePersistedObserver,
                    failureCode: "INSTALL_TRANSACTION_EXCEPTION",
                    rolledBackErrorCode: "INSTALL_FAILED_ROLLED_BACK",
                    noRollbackTargetErrorCode: "INSTALL_FAILED_NO_ROLLBACK_TARGET");
            }

            TryDeleteDirectory(stagingDir);
            if (record.CurrentState != InstallTransactionState.Pending)
            {
                record = record with
                {
                    FailureCode = "INSTALL_TRANSACTION_EXCEPTION",
                    FailureDetail = ex.Message
                };
                record = PersistTransition(
                    record,
                    history,
                    InstallTransactionState.Failed,
                    $"Transaction aborted due to unexpected error: {ex.Message}",
                    onStatePersistedObserver);
            }

            return new InstallExecutionResult(
                Succeeded: false,
                RolledBack: false,
                ErrorCode: "INSTALL_TRANSACTION_EXCEPTION",
                ErrorDetail: ex.Message,
                TransactionRecord: record.CurrentState == InstallTransactionState.Pending ? null : record);
        }
        finally
        {
            ReleaseLockedStreams(lockedFiles);
        }
    }

    /// <summary>
    /// Recovers an interrupted non-terminal transaction journal after unexpected termination/power loss.
    /// Rolls back cleanly to the last committed verified release and prunes orphaned staging/candidate directories.
    /// </summary>
    public InstallExecutionResult RecoverInterruptedTransaction()
    {
        InstallTransactionRecord? journal = ReadTransactionJournal();
        if (journal is null ||
            journal.CurrentState is InstallTransactionState.Committed or InstallTransactionState.RolledBack or InstallTransactionState.Failed)
        {
            return new InstallExecutionResult(
                Succeeded: true,
                RolledBack: false,
                ErrorCode: null,
                ErrorDetail: "No interrupted transaction requires recovery.",
                TransactionRecord: journal);
        }

        List<TransactionStateTransition> history = journal.TransitionHistory.ToList();
        CurrentReleaseRecord? previousRelease = ReadCurrentRelease();
        string stagingDir = Path.Combine(StagingRoot, journal.TransactionId);

        return PerformAutomaticRollback(
            journal,
            history,
            previousRelease,
            journal.TargetVersionDirectory ?? string.Empty,
            stagingDir,
            $"Recovered interrupted transaction from state {journal.CurrentState}.",
            observer: null);
    }

    /// <summary>
    /// Clean 3-state transition: Active -&gt; Disabled.
    /// Stops and disables the NeonCatSensorHost service while preserving installed binaries and shared PawnIO.
    /// </summary>
    public LifecycleActionResult DisableSensorHost()
    {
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
    public LifecycleActionResult UninstallSensorHost()
    {
        bool pawnIoPresent = _pawnIoChecker.IsPawnIoPresent();

        _serviceAdapter.DeleteService(ScmServiceRegistrationHelper.DefaultServiceName);
        _uninstallStore.DeleteEntry(ScmServiceRegistrationHelper.DefaultUninstallKeyName);

        if (File.Exists(CurrentReleasePath))
        {
            File.Delete(CurrentReleasePath);
        }
        if (File.Exists(TransactionJournalPath))
        {
            File.Delete(TransactionJournalPath);
        }

        TryDeleteDirectory(StagingRoot);
        TryDeleteDirectory(VersionsRoot);
        TryDeleteDirectory(StateRoot);

        string persistedInstallerPath = Path.Combine(InstallRoot, PersistedInstallerFileName);
        string? selfFullPath = string.IsNullOrWhiteSpace(_currentProcessPath)
            ? null
            : Path.GetFullPath(_currentProcessPath);

        if (IsPathInsideDirectory(selfFullPath, InstallRoot))
        {
            if (File.Exists(persistedInstallerPath) &&
                !string.Equals(selfFullPath, Path.GetFullPath(persistedInstallerPath), StringComparison.OrdinalIgnoreCase))
            {
                try { File.Delete(persistedInstallerPath); } catch { }
            }

            _ = _scheduleDeleteOnReboot(selfFullPath!);
            _ = _scheduleDeleteOnReboot(InstallRoot);
        }
        else
        {
            if (File.Exists(persistedInstallerPath))
            {
                File.Delete(persistedInstallerPath);
            }

            TryDeleteDirectoryIfEmpty(InstallRoot);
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

    private InstallExecutionResult PerformAutomaticRollback(
        InstallTransactionRecord record,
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
        record = PersistTransition(
            record,
            history,
            InstallTransactionState.RollingBack,
            $"Initiating automatic rollback ({failureDetail}).",
            observer);

        if (previousRelease is null || !Directory.Exists(previousRelease.VersionDirectory))
        {
            // Clean up any newly registered service on failed first-time installation before deleting files.
            try
            {
                _serviceAdapter.StopService(ScmServiceRegistrationHelper.DefaultServiceName);
            }
            catch
            {
            }

            try
            {
                _serviceAdapter.DeleteService(ScmServiceRegistrationHelper.DefaultServiceName);
            }
            catch
            {
            }

            TryDeleteDirectory(failedVersionDir);
            TryDeleteDirectory(stagingDir);
            record = PersistTransition(
                record,
                history,
                InstallTransactionState.Failed,
                "No previous verified version available for rollback; cleaned up registered service and candidate files.",
                observer);

            return new InstallExecutionResult(
                Succeeded: false,
                RolledBack: false,
                ErrorCode: noRollbackTargetErrorCode,
                ErrorDetail: failureDetail,
                TransactionRecord: record);
        }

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

        // Clean up failed candidate and staging ONLY AFTER previous service configuration is restored
        if (!string.IsNullOrWhiteSpace(failedVersionDir) &&
            !string.Equals(failedVersionDir, previousRelease.VersionDirectory, StringComparison.OrdinalIgnoreCase))
        {
            TryDeleteDirectory(failedVersionDir);
        }
        TryDeleteDirectory(stagingDir);

        record = PersistTransition(
            record,
            history,
            InstallTransactionState.RolledBack,
            $"Restored verified version {previousRelease.Version} (monotonic={previousRelease.MonotonicVersion}) at '{previousRelease.VersionDirectory}'.",
            observer);

        return new InstallExecutionResult(
            Succeeded: false,
            RolledBack: true,
            ErrorCode: rolledBackErrorCode,
            ErrorDetail: failureDetail,
            TransactionRecord: record);
    }

    private static void VerifyDirectoryMatchesManifest(string directory, IReadOnlyList<ManifestFileEntry> files)
    {
        foreach (ManifestFileEntry entry in files)
        {
            string fullPath = Path.Combine(directory, entry.RelativePath);
            if (!File.Exists(fullPath))
            {
                throw new SecurityRejectionException("INSTALLED_FILE_MISSING", $"Expected file missing: '{fullPath}'.");
            }

            FileInfo fi = new(fullPath);
            byte[] expectedHash = Convert.FromHexString(entry.Sha256Hex);
            byte[] actualHash;
            using (FileStream fs = new(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                actualHash = SHA256.HashData(fs);
            }

            if (fi.Length != entry.SizeBytes || !CryptographicOperations.FixedTimeEquals(actualHash, expectedHash))
            {
                throw new SecurityRejectionException(
                    "INSTALLED_FILE_INTEGRITY_MISMATCH",
                    $"Integrity check failed for '{fullPath}'.");
            }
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

    private InstallTransactionRecord PersistTransition(
        InstallTransactionRecord record,
        List<TransactionStateTransition> history,
        InstallTransactionState nextState,
        string detail,
        Action<InstallTransactionState>? observer)
    {
        history.Add(new TransactionStateTransition(nextState, UtcNowIso(), detail));
        InstallTransactionRecord updated = record with
        {
            CurrentState = nextState,
            TransitionHistory = history.ToArray()
        };
        WriteAtomicJson(TransactionJournalPath, updated, InstallJsonContext.Default.InstallTransactionRecord);
        observer?.Invoke(nextState);
        return updated;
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

    private static void TryDeleteDirectory(string path)
    {
        if (!string.IsNullOrWhiteSpace(path) && Directory.Exists(path))
        {
            Directory.Delete(path, recursive: true);
        }
    }

    private static string UtcNowIso() => DateTimeOffset.UtcNow.ToString("O");
}
