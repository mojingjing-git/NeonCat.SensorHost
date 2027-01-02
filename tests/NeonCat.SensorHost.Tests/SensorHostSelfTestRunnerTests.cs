using System.Runtime.InteropServices;
using System.Text.Json;
using LibreHardwareMonitor.Hardware;
using NeonCat.SensorHost.Providers;
using NeonCat.SensorHost.SelfTest;
using Xunit;

namespace NeonCat.SensorHost.Tests;

public sealed class SensorHostSelfTestRunnerTests
{
    [Fact]
    public async Task ExecuteAsync_LiveDefaults_PassesBoundedAndSerializesWithSourceGenContext()
    {
        SensorHostSelfTestReport report = await SensorHostSelfTestRunner.ExecuteAsync(
            new SensorHostSelfTestOptions(
                HostVersion: "0.6.1",
                HardTimeoutMs: 15_000,
                RunId: "run-unit-selftest",
                BuildId: "build-unit-selftest"));

        Assert.True(report.OverallPass);
        Assert.True(report.Passed);
        Assert.Equal(SensorHostSelfTestRunner.ExpectedCheckNames.Length, report.TotalCount);
        Assert.Equal(SensorHostSelfTestRunner.ExpectedCheckNames.Length, report.PassedCount);
        Assert.Equal(0, report.FailedCount);
        Assert.Equal(report.PassedCount, report.ChecksPassed);
        Assert.Equal(report.TotalCount, report.ChecksTotal);
        Assert.True(report.DurationMs < 15_000, $"Self-test exceeded 15s bound ({report.DurationMs}ms).");

        string[] actualNames = report.Checks.Select(static c => c.Name).ToArray();
        Assert.Equal(SensorHostSelfTestRunner.ExpectedCheckNames, actualNames);

        SensorHostSelfTestCheck protocolCheck = report.Checks.Single(static c =>
            c.Name == SensorHostSelfTestRunner.CheckProtocolRoundTrip);
        Assert.True(protocolCheck.Passed);
        Assert.Equal(SensorHostCheckClassification.Verified, protocolCheck.Classification);

        foreach (SensorHostSelfTestCheck check in report.Checks)
        {
            Assert.True(check.Passed, $"Check '{check.Name}' failed: {check.Detail}");
            Assert.NotEqual(SensorHostCheckClassification.TrimOrRuntimeFault, check.Classification);
            Assert.NotEqual(SensorHostCheckClassification.Unverified, check.Classification);
        }

        // Verify full source-generated JSON serialization/deserialization without reflection.
        string json = JsonSerializer.Serialize(report, SensorHostCliJsonContext.Default.SensorHostSelfTestReport);
        SensorHostSelfTestReport? roundTripped = JsonSerializer.Deserialize(
            json,
            SensorHostCliJsonContext.Default.SensorHostSelfTestReport);

        Assert.NotNull(roundTripped);
        Assert.True(roundTripped!.OverallPass);
        Assert.True(roundTripped.Passed);
        Assert.Equal("run-unit-selftest", roundTripped.RunId);
        Assert.Equal("build-unit-selftest", roundTripped.BuildId);
        Assert.Equal(report.TotalCount, roundTripped.Checks.Count);
        Assert.Contains("\"classification\": \"Verified\"", json, StringComparison.Ordinal);
    }

    [Fact]
    public async Task LhmHardwareReader_OnRawPollException_ObservesRawTrimFaultBeforeFallback_AndFailsSelfTestClosed()
    {
        List<(string HardwareId, Exception Exception)> directObserved = [];
        FaultingHardwareNode faultingCpu = new(
            "Faulting CPU",
            "/cpu/0",
            HardwareType.Cpu,
            new MissingMethodException("Method not found: System.Void LibreHardwareMonitor.Hardware.Ring0.Stub()"));

        using (LibreHardwareMonitorReader directReader = new(
            sessionFactory: () => new FakeLhmSession([faultingCpu]),
            gpuPowerStateProbe: new FakeGpuPowerProbe()))
        {
            directReader.OnRawPollException = (hwId, ex) => directObserved.Add((hwId, ex));
            directReader.Open();

            LhmPollContext ctx = new(
                LhmHardwareSubsystems.Cpu,
                AllowWakeDiscreteGpu: false,
                EnableControllers: false,
                ControllerExclusion: new ControllerDeviceExclusion());
            _ = directReader.UpdateAndReadFiltered(ctx, 1_000);

            Assert.Single(directObserved);
            Assert.Equal("/cpu/0", directObserved[0].HardwareId);
            Assert.IsType<MissingMethodException>(directObserved[0].Exception);
            Assert.Equal(1, directReader.ConsecutiveUpdateFailureCount);
        }

        // Now verify SensorHostSelfTestRunner catches the exact pre-fallback fault and fails closed!
        SensorHostSelfTestReport report = await SensorHostSelfTestRunner.ExecuteAsync(
            new SensorHostSelfTestOptions(
                HostVersion: "0.6.1",
                HardTimeoutMs: 15_000,
                LhmReaderFactory: () => new LibreHardwareMonitorReader(
                    sessionFactory: () => new FakeLhmSession([faultingCpu]),
                    gpuPowerStateProbe: new FakeGpuPowerProbe()),
                WmiProbeOverride: static () => { },
                DiskInfoProbeOverride: static () => 1,
                HidSharpProbeOverride: static () => 1));

        Assert.False(report.OverallPass);
        Assert.False(report.Passed);
        Assert.Equal(1, report.FailedCount);

        SensorHostSelfTestCheck lhmCheck = report.Checks.Single(static c =>
            c.Name == SensorHostSelfTestRunner.CheckLhmHardwareReader);
        Assert.False(lhmCheck.Passed);
        Assert.Equal(SensorHostCheckClassification.TrimOrRuntimeFault, lhmCheck.Classification);
        Assert.NotNull(lhmCheck.ObservedFaults);
        Assert.Contains(lhmCheck.ObservedFaults!, static f => f.Contains("MissingMethodException", StringComparison.Ordinal));
    }

    [Fact]
    public void ClassifyException_StrictlySeparatesTrimRuntimeFaults_PrivilegeUnavailable_AndUnverified()
    {
        Assert.Equal(SensorHostCheckClassification.TrimOrRuntimeFault,
            SensorHostSelfTestRunner.ClassifyException(new MissingMethodException("trimmed")));
        Assert.Equal(SensorHostCheckClassification.TrimOrRuntimeFault,
            SensorHostSelfTestRunner.ClassifyException(new TypeLoadException("trimmed type")));
        Assert.Equal(SensorHostCheckClassification.TrimOrRuntimeFault,
            SensorHostSelfTestRunner.ClassifyException(new MissingFieldException("trimmed field")));
        Assert.Equal(SensorHostCheckClassification.TrimOrRuntimeFault,
            SensorHostSelfTestRunner.ClassifyException(new FileNotFoundException("missing assembly")));
        Assert.Equal(SensorHostCheckClassification.TrimOrRuntimeFault,
            SensorHostSelfTestRunner.ClassifyException(new InvalidCastException("com qi failed")));
        Assert.Equal(SensorHostCheckClassification.TrimOrRuntimeFault,
            SensorHostSelfTestRunner.ClassifyException(new BadImageFormatException("bad image")));
        Assert.Equal(SensorHostCheckClassification.TrimOrRuntimeFault,
            SensorHostSelfTestRunner.ClassifyException(new COMException("class not registered", unchecked((int)0x80040154))));
        Assert.Equal(SensorHostCheckClassification.TrimOrRuntimeFault,
            SensorHostSelfTestRunner.ClassifyException(new TypeInitializationException("Foo", new TypeLoadException("inner"))));

        Assert.Equal(SensorHostCheckClassification.HardwareOrPrivilegeUnavailable,
            SensorHostSelfTestRunner.ClassifyException(new UnauthorizedAccessException("access denied")));
        Assert.Equal(SensorHostCheckClassification.HardwareOrPrivilegeUnavailable,
            SensorHostSelfTestRunner.ClassifyException(new COMException("access denied", unchecked((int)0x80070005))));

        Assert.Equal(SensorHostCheckClassification.Unverified,
            SensorHostSelfTestRunner.ClassifyException(new InvalidOperationException("unexpected state")));
        Assert.Equal(SensorHostCheckClassification.Unverified,
            SensorHostSelfTestRunner.ClassifyException(new TimeoutException("timed out")));
    }

    [Fact]
    public async Task ExecuteAsync_FailsClosedOnWmiComMarshalingFault_AndUnverifiedProbeError()
    {
        SensorHostSelfTestReport comFaultReport = await SensorHostSelfTestRunner.ExecuteAsync(
            new SensorHostSelfTestOptions(
                HostVersion: "0.6.1",
                HardTimeoutMs: 15_000,
                LhmReaderFactory: static () => new LibreHardwareMonitorReader(
                    sessionFactory: static () => new FakeLhmSession([
                        new FakeLhmHardware("CPU", "/cpu/0", HardwareType.Cpu,
                            [new FakeLhmSensor("CPU Package", "/cpu/0/temperature/0", SensorType.Temperature, 48.0f)])
                    ]),
                    gpuPowerStateProbe: new FakeGpuPowerProbe()),
                WmiProbeOverride: static () => throw new COMException("COM marshaling failure", unchecked((int)0x80040154)),
                DiskInfoProbeOverride: static () => 1,
                HidSharpProbeOverride: static () => throw new InvalidOperationException("unexpected hid probe error")));

        Assert.False(comFaultReport.OverallPass);
        Assert.False(comFaultReport.Passed);

        SensorHostSelfTestCheck wmiCheck = comFaultReport.Checks.Single(static c =>
            c.Name == SensorHostSelfTestRunner.CheckWmiSystemManagement);
        Assert.False(wmiCheck.Passed);
        Assert.Equal(SensorHostCheckClassification.TrimOrRuntimeFault, wmiCheck.Classification);

        SensorHostSelfTestCheck hidCheck = comFaultReport.Checks.Single(static c =>
            c.Name == SensorHostSelfTestRunner.CheckHidSharp);
        Assert.False(hidCheck.Passed);
        Assert.Equal(SensorHostCheckClassification.Unverified, hidCheck.Classification);
    }

    [Fact]
    public async Task RunCliAsync_WritesSourceGenJsonReportFile_AndExitsZero()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"NeonCat.SensorHost.SelfTest.{Guid.NewGuid():N}");
        string reportPath = Path.Combine(tempDir, "sensorhost-selftest-report.json");
        try
        {
            int exitCode = await SensorHostSelfTestRunner.RunCliAsync(
                jsonOutput: true,
                reportPath: reportPath,
                runId: "run-cli-test",
                buildId: "build-cli-test",
                hostVersion: "0.6.1");

            Assert.Equal(0, exitCode);
            Assert.True(File.Exists(reportPath));

            string content = await File.ReadAllTextAsync(reportPath);
            SensorHostSelfTestReport? parsed = JsonSerializer.Deserialize(
                content,
                SensorHostCliJsonContext.Default.SensorHostSelfTestReport);

            Assert.NotNull(parsed);
            Assert.True(parsed!.OverallPass);
            Assert.True(parsed.Passed);
            Assert.Equal("run-cli-test", parsed.RunId);
            Assert.Equal("build-cli-test", parsed.BuildId);
            Assert.Equal(SensorHostSelfTestRunner.ExpectedCheckNames.Length, parsed.ChecksPassed);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    private sealed class FaultingHardwareNode(
        string name,
        string identifier,
        HardwareType hardwareType,
        Exception updateException) : IHardware
    {
        public event SensorEventHandler? SensorAdded { add { } remove { } }
        public event SensorEventHandler? SensorRemoved { add { } remove { } }

        public HardwareType HardwareType => hardwareType;
        public Identifier Identifier { get; } = new(identifier.Split('/', StringSplitOptions.RemoveEmptyEntries));
        public string Name { get; set; } = name;
        public IHardware? Parent => null;
        public IDictionary<string, string> Properties { get; } = new Dictionary<string, string>();
        public ISensor[] Sensors => Array.Empty<ISensor>();
        public IHardware[] SubHardware => Array.Empty<IHardware>();

        public string GetReport() => string.Empty;
        public void Update() => throw updateException;
        public void Accept(IVisitor visitor) => visitor.VisitHardware(this);
        public void Traverse(IVisitor visitor) => visitor.VisitHardware(this);
    }
}
