namespace NeonCat.SensorHost.Installer.Transactions;

public sealed partial class InstallTransactionManager
{
    /// <summary>
    /// Clean 3-state transition: Active -&gt; Disabled.
    /// Stops and disables the NeonCatSensorHost service while preserving installed binaries and shared PawnIO.
    /// </summary>
    public LifecycleActionResult DisableSensorHost()
    {
        if (IsLiveScmMode)
        {
            InstallSecurityAndAclValidator.ValidateLiveScmInstallRoot(_layout);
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
            InstallSecurityAndAclValidator.ValidateLiveScmInstallRoot(_layout);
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

        InstallSecurityAndAclValidator.VerifyDirectoryMatchesManifest(current.VersionDirectory, current.Files);
        if (IsLiveScmMode)
        {
            InstallSecurityAndAclValidator.ApplyProtectedInstallRootAcl(InstallRoot);
            Directory.CreateDirectory(LogsRoot);
            InstallSecurityAndAclValidator.ApplyProtectedServiceLogsAcl(LogsRoot);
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

    private enum UninstallOwnershipDecision
    {
        Owned,
        NothingToClean,
        IdentityMismatch,
        IdentityUnverified
    }

    /// <summary>
    /// Clean 3-state transition: Active/Disabled -&gt; Uninstalled.
    /// Removes the NeonCatSensorHost service, Add/Remove Programs registration, and versioned binaries.
    /// NEVER uninstalls the shared external PawnIO driver.
    /// </summary>
    public LifecycleActionResult UninstallSensorHost()
    {
        if (IsLiveScmMode)
        {
            InstallSecurityAndAclValidator.ValidateLiveScmInstallRoot(_layout);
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

                if (InstallSecurityAndAclValidator.IsPathInsideDirectory(selfFullPath, InstallRoot))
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
        if (!InstallSecurityAndAclValidator.IsPathInsideDirectory(string.IsNullOrWhiteSpace(_currentProcessPath) ? null : Path.GetFullPath(_currentProcessPath), InstallRoot))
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
        string normalizedRoot = InstallSecurityAndAclValidator.TrimFullPath(InstallRoot);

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
            string? serviceExe = ScmServiceRegistrationHelper.ExtractQuotedExecutablePath(liveStatus.BinaryCommandLine);
            string? liveRoot = InstallSecurityAndAclValidator.TryDeriveInstallRootFromServiceExecutable(serviceExe);
            if (string.IsNullOrWhiteSpace(liveRoot))
            {
                reason = $"live service binary path '{liveStatus.BinaryCommandLine ?? "(none)"}' does not identify an install root under 'versions'.";
                return UninstallOwnershipDecision.IdentityUnverified;
            }

            if (!InstallSecurityAndAclValidator.ArePathsEqual(liveRoot, normalizedRoot))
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
            string? regExe = ScmServiceRegistrationHelper.ExtractQuotedExecutablePath(persistedReg.QuotedBinaryCommandLine);
            string? regRoot = InstallSecurityAndAclValidator.TryDeriveInstallRootFromServiceExecutable(regExe);
            if (string.IsNullOrWhiteSpace(regRoot))
            {
                reason = $"service registration for '{persistedReg.ServiceName}' does not identify an install root under 'versions'.";
                return UninstallOwnershipDecision.IdentityUnverified;
            }

            if (!InstallSecurityAndAclValidator.ArePathsEqual(regRoot, normalizedRoot))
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
            if (string.IsNullOrWhiteSpace(arp.InstallLocation) || !InstallSecurityAndAclValidator.ArePathsEqual(arp.InstallLocation, normalizedRoot))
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
            string? releaseRoot = InstallSecurityAndAclValidator.TryDeriveInstallRootFromVersionDirectory(current.VersionDirectory);
            if (string.IsNullOrWhiteSpace(releaseRoot))
            {
                reason = $"current release directory '{current.VersionDirectory}' does not identify an install root under 'versions'.";
                return UninstallOwnershipDecision.IdentityUnverified;
            }

            if (!InstallSecurityAndAclValidator.ArePathsEqual(releaseRoot, normalizedRoot))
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
            string? journalRoot = InstallSecurityAndAclValidator.TryDeriveInstallRootFromVersionDirectory(journal.TargetVersionDirectory);
            if (string.IsNullOrWhiteSpace(journalRoot))
            {
                reason = $"transaction journal target '{journal.TargetVersionDirectory}' does not identify an install root under 'versions'.";
                return UninstallOwnershipDecision.IdentityUnverified;
            }

            if (!InstallSecurityAndAclValidator.ArePathsEqual(journalRoot, normalizedRoot))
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
            string? regExe = ScmServiceRegistrationHelper.ExtractQuotedExecutablePath(persistedRegistration.QuotedBinaryCommandLine);
            if (regExe is not null &&
                InstallSecurityAndAclValidator.ArePathsEqual(
                    InstallSecurityAndAclValidator.TryDeriveInstallRootFromServiceExecutable(regExe),
                    InstallSecurityAndAclValidator.TrimFullPath(InstallRoot)))
            {
                candidates.Add(Path.GetDirectoryName(Path.GetFullPath(regExe)));
            }
        }

        if (liveStatus is not null)
        {
            string? liveExe = ScmServiceRegistrationHelper.ExtractQuotedExecutablePath(liveStatus.BinaryCommandLine);
            if (liveExe is not null &&
                InstallSecurityAndAclValidator.ArePathsEqual(
                    InstallSecurityAndAclValidator.TryDeriveInstallRootFromServiceExecutable(liveExe),
                    InstallSecurityAndAclValidator.TrimFullPath(InstallRoot)))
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
            fullCandidate = InstallSecurityAndAclValidator.TrimFullPath(candidatePath);
            root = InstallSecurityAndAclValidator.TrimFullPath(expectedRoot);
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
}
