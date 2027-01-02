using System.Buffers.Binary;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using NeonCat.SensorHost.Installer.Security;

namespace NeonCat.SensorHost.Installer.Transactions;

/// <summary>
/// Immutable directory layout derived from a normalized install root and whether live Windows SCM mode is active.
/// </summary>
internal sealed record InstallDirectoryLayout(
    string InstallRoot,
    string StagingRoot,
    string VersionsRoot,
    string StateRoot,
    string LogsRoot,
    bool IsRealScmAdapter)
{
    public static InstallDirectoryLayout FromInstallRoot(string installRoot, bool isRealScmAdapter)
    {
        string normalizedRoot = Path.GetFullPath(installRoot);
        string stateRoot = Path.Combine(normalizedRoot, "state");
        return new InstallDirectoryLayout(
            InstallRoot: normalizedRoot,
            StagingRoot: Path.Combine(normalizedRoot, "staging"),
            VersionsRoot: Path.Combine(normalizedRoot, "versions"),
            StateRoot: stateRoot,
            LogsRoot: Path.Combine(stateRoot, "Logs"),
            IsRealScmAdapter: isRealScmAdapter);
    }
}

/// <summary>
/// Stateless security, path-ownership, reparse-point, manifest-verification, and ACL validation helpers
/// for <see cref="InstallTransactionManager"/>.
/// </summary>
internal static class InstallSecurityAndAclValidator
{
    internal static void EnsureWorkingDirectories(InstallDirectoryLayout layout)
    {
        if (layout.IsRealScmAdapter)
        {
            ValidateLiveScmInstallRoot(layout);
        }

        Directory.CreateDirectory(layout.InstallRoot);
        if (layout.IsRealScmAdapter)
        {
            ApplyProtectedInstallRootAcl(layout.InstallRoot);
        }

        Directory.CreateDirectory(layout.StagingRoot);
        Directory.CreateDirectory(layout.VersionsRoot);
        Directory.CreateDirectory(layout.StateRoot);

        if (layout.IsRealScmAdapter)
        {
            Directory.CreateDirectory(layout.LogsRoot);
            ApplyProtectedServiceLogsAcl(layout.LogsRoot);
        }
    }

    internal static void ValidateLiveScmInstallRoot(InstallDirectoryLayout layout)
    {
        ValidateProgramFilesInstallRoot(layout.InstallRoot);
        ValidateExistingDirectoryAncestorsNoReparsePoint(layout.InstallRoot);
        foreach (string subDir in (string[])[layout.StagingRoot, layout.VersionsRoot, layout.StateRoot, layout.LogsRoot])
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

    internal static void ApplyProtectedInstallRootAcl(string installRoot)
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

    internal static void ApplyProtectedServiceLogsAcl(string logsRoot)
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

    internal static bool TryValidateRecoveryJournalOwnership(
        InstallDirectoryLayout layout,
        InstallTransactionRecord journal,
        out string error)
    {
        error = string.Empty;
        string normalizedRoot = TrimFullPath(layout.InstallRoot);
        string normalizedStagingRoot = TrimFullPath(layout.StagingRoot);
        string normalizedVersionsRoot = TrimFullPath(layout.VersionsRoot);
        string? stagingCandidate;
        if (!string.IsNullOrWhiteSpace(journal.StagingDirectory))
        {
            stagingCandidate = journal.StagingDirectory;
        }
        else if (!string.IsNullOrWhiteSpace(journal.TransactionId))
        {
            stagingCandidate = Path.Combine(layout.StagingRoot, journal.TransactionId);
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

        string expectedBackupPath = TrimFullPath(
            Path.Combine(normalizedInstallRoot, InstallTransactionManager.PersistedInstallerFileName + ".rollback.bak"));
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

    internal static void VerifyDirectoryMatchesManifest(string directory, IReadOnlyList<ManifestFileEntry> files)
    {
        List<(ManifestFileEntry Entry, string FullSourcePath, FileStream LockedStream)> lockedFiles =
            SignedManifestCrypto.OpenAndVerifyLockedInventory(directory, files);
        foreach ((_, _, FileStream s) in lockedFiles)
        {
            s.Dispose();
        }
    }

    internal static void AssertHashAndSize(ManifestFileEntry entry, long actualSize, byte[] actualHash)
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

    internal static string TrimFullPath(string path) =>
        Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));

    internal static bool ArePathsEqual(string? left, string? right)
    {
        if (string.IsNullOrWhiteSpace(left) || string.IsNullOrWhiteSpace(right))
        {
            return false;
        }

        string normLeft = Path.TrimEndingDirectorySeparator(Path.GetFullPath(left));
        string normRight = Path.TrimEndingDirectorySeparator(Path.GetFullPath(right));
        return string.Equals(normLeft, normRight, StringComparison.OrdinalIgnoreCase);
    }

    internal static bool IsPathInsideDirectory(string? candidateFilePath, string directoryPath)
    {
        if (string.IsNullOrWhiteSpace(candidateFilePath) || string.IsNullOrWhiteSpace(directoryPath))
        {
            return false;
        }

        string fullCandidate = Path.GetFullPath(candidateFilePath);
        string fullDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directoryPath)) + Path.DirectorySeparatorChar;
        return fullCandidate.StartsWith(fullDir, StringComparison.OrdinalIgnoreCase);
    }
}
