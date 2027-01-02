using System.Diagnostics;
using System.Text.Json;
using Xunit;

namespace NeonCat.SensorHost.Tests;

public sealed class ComplianceBundleTests
{
    [Fact]
    [Trait("Gate", "Critical")]
    [Trait("GateId", "sensorhost.compliance.bundle_and_sbom")]
    public void VerifyComplianceBundleScript_PassesAndMatchesAll12PawnIoModulesAndSbom()
    {
        string repoRoot = LocateRepoRoot();
        string scriptPath = Path.Combine(repoRoot, "compliance", "verify-compliance-bundle.ps1");
        Assert.True(File.Exists(scriptPath), $"Compliance verification script missing: {scriptPath}");

        string tempSbomPath = Path.Combine(Path.GetTempPath(), $"neoncat-sensorhost-sbom-{Guid.NewGuid():N}.json");
        try
        {
            ProcessStartInfo psi = new()
            {
                FileName = "pwsh",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("-NoProfile");
            psi.ArgumentList.Add("-File");
            psi.ArgumentList.Add(scriptPath);
            psi.ArgumentList.Add("-RepoRoot");
            psi.ArgumentList.Add(repoRoot);
            psi.ArgumentList.Add("-BuildOutputDir");
            psi.ArgumentList.Add(AppContext.BaseDirectory);
            psi.ArgumentList.Add("-OutputSbomPath");
            psi.ArgumentList.Add(tempSbomPath);

            using Process proc = Process.Start(psi)
                ?? throw new InvalidOperationException("Failed to launch pwsh for compliance verification.");
            string stdout = proc.StandardOutput.ReadToEnd();
            string stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit(30_000);

            Assert.True(proc.ExitCode == 0, $"verify-compliance-bundle.ps1 failed (exit={proc.ExitCode}):\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}");
            Assert.True(File.Exists(tempSbomPath), "Expected machine-readable SBOM JSON output.");

            using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(tempSbomPath));
            JsonElement root = doc.RootElement;
            Assert.True(root.GetProperty("verificationPassed").GetBoolean());
            JsonElement summary = root.GetProperty("summary");
            Assert.Equal(9, summary.GetProperty("verifiedRuntimeDllsCount").GetInt32());
            Assert.Equal(12, summary.GetProperty("verifiedPawnIoModulesCount").GetInt32());
            Assert.Equal(2, summary.GetProperty("verifiedEmbeddedDatasetsCount").GetInt32());
            Assert.Equal(0, summary.GetProperty("bundledKernelDriversCount").GetInt32());
            Assert.Equal(0, summary.GetProperty("failureCount").GetInt32());
            JsonElement optionalHelpers = root.GetProperty("optionalExternalHelpers");
            Assert.Equal(JsonValueKind.Array, optionalHelpers.ValueKind);
            Assert.Equal(0, optionalHelpers.GetArrayLength());
        }
        finally
        {
            if (File.Exists(tempSbomPath))
            {
                File.Delete(tempSbomPath);
            }
        }
    }

    private static string LocateRepoRoot()
    {
        DirectoryInfo? dir = new(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "compliance", "third-party-ledger.json")))
            {
                return dir.FullName;
            }
            dir = dir.Parent;
        }

        throw new DirectoryNotFoundException("Unable to locate NeonCat.SensorHost repository root containing compliance/third-party-ledger.json.");
    }
}
