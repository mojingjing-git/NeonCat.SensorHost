namespace NeonCat.SensorHost.Installer.Transactions;

public sealed partial class InstallTransactionManager
{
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

        string? expectedExe = ScmServiceRegistrationHelper.ExtractQuotedExecutablePath(registered.QuotedBinaryCommandLine);
        if (!string.IsNullOrWhiteSpace(expectedExe))
        {
            if (!string.IsNullOrWhiteSpace(live.BinaryCommandLine) &&
                !live.BinaryCommandLine.Contains(expectedExe, StringComparison.OrdinalIgnoreCase))
            {
                return new HealthCheckOutcome(false, $"SCM binary command line '{live.BinaryCommandLine}' does not match '{expectedExe}'.");
            }

            if (!string.IsNullOrWhiteSpace(live.ProcessImagePath) &&
                !InstallSecurityAndAclValidator.ArePathsEqual(live.ProcessImagePath, expectedExe))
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
            InstallSecurityAndAclValidator.ValidateLiveScmInstallRoot(_layout);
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
            InstallSecurityAndAclValidator.EnsureWorkingDirectories(_layout);
            return new InstallExecutionResult(
                Succeeded: true,
                RolledBack: false,
                ErrorCode: null,
                ErrorDetail: "No interrupted transaction requires recovery.",
                TransactionRecord: journal);
        }

        if (!InstallSecurityAndAclValidator.TryValidateRecoveryJournalOwnership(_layout, journal, out string ownershipError))
        {
            return new InstallExecutionResult(
                Succeeded: false,
                RolledBack: false,
                ErrorCode: "INTERRUPTED_TRANSACTION_OWNERSHIP_MISMATCH",
                ErrorDetail: ownershipError,
                TransactionRecord: journal);
        }

        InstallSecurityAndAclValidator.EnsureWorkingDirectories(_layout);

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
                (previousRelease is null || !InstallSecurityAndAclValidator.ArePathsEqual(candidateDir, previousRelease.VersionDirectory)))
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
            !InstallSecurityAndAclValidator.ArePathsEqual(live.ProcessImagePath, expectedExe))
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
            (previousRelease is null || !InstallSecurityAndAclValidator.ArePathsEqual(candidateVersionDir, previousRelease.VersionDirectory)))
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
            InstallSecurityAndAclValidator.VerifyDirectoryMatchesManifest(previousRelease.VersionDirectory, previousRelease.Files);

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
                !InstallSecurityAndAclValidator.ArePathsEqual(failedVersionDir, previousRelease.VersionDirectory))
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
}
