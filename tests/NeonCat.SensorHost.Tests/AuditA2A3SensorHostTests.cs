using System.IO.Pipes;
using Microsoft.Win32.SafeHandles;
using NeonCat.Protocol;
using NeonCat.SensorHost.Installer.Security;
using NeonCat.SensorHost.Installer.Transactions;
using NeonCat.SensorHost.Security;
using NeonCat.SensorHost.Server;
using Xunit;

namespace NeonCat.SensorHost.Tests;

public sealed class AuditA2A3SensorHostTests
{
    [Fact]
    public async Task PipeServer_ProcessRequestException_ReturnsInternalErrorAndAcceptLoopSurvives()
    {
        bool throwOnNextClockCall = false;
        long tick = 1000L;
        long FaultyClock()
        {
            if (Interlocked.Exchange(ref throwOnNextClockCall, false))
            {
                throw new InvalidOperationException("Simulated transient provider fault");
            }

            return Interlocked.Add(ref tick, 10L);
        }

        string pipeName = $"NeonCat.SensorHost.A2Test.{Guid.NewGuid():N}";
        var cfg = new SensorHostConfiguration
        {
            PipeName = pipeName,
            HostIdentityMode = "TestRestrictedHost",
            MaxPipeInstances = 1,
            RequireIdentificationSqos = false
        };
        await using var server = new HardenedSensorPipeServer(cfg, monotonicClockMs: FaultyClock);
        server.Start();

        // Session 1: arm fault right before sending Diagnostics -> receives INTERNAL_SERVER_ERROR
        {
            (SafePipeHandle? h1, int err1) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
            Assert.Equal(Win32PipeInterop.ErrorSuccess, err1);
            using var c1 = new NamedPipeClientStream(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h1!);

            Volatile.Write(ref throwOnNextClockCall, true);
            await LengthPrefixedFrameCodec.WriteFrameAsync(
                c1,
                new SensorPipeRequest(SensorProtocolConstants.ProtocolMajor, SensorProtocolConstants.ProtocolMinor, "req-fault", SensorPipeOperation.GetDiagnostics),
                SensorProtocolJsonContext.Default.SensorPipeRequest,
                CancellationToken.None);
            SensorPipeResponse? r1 = await LengthPrefixedFrameCodec.ReadFrameAsync(
                c1,
                SensorProtocolJsonContext.Default.SensorPipeResponse,
                CancellationToken.None);

            Assert.NotNull(r1);
            Assert.False(r1!.Ok);
            Assert.Equal("INTERNAL_SERVER_ERROR", r1.ErrorCode);
        }

        // Session 2: accept loop MUST still be alive and respond cleanly!
        {
            (SafePipeHandle? h2, int err2) = SecurePipeFactory.TryConnectHardenedClient(pipeName);
            Assert.Equal(Win32PipeInterop.ErrorSuccess, err2);
            using var c2 = new NamedPipeClientStream(PipeDirection.InOut, isAsync: true, isConnected: true, safePipeHandle: h2!);

            await LengthPrefixedFrameCodec.WriteFrameAsync(
                c2,
                new SensorPipeRequest(SensorProtocolConstants.ProtocolMajor, SensorProtocolConstants.ProtocolMinor, "req-ok", SensorPipeOperation.GetDiagnostics),
                SensorProtocolJsonContext.Default.SensorPipeRequest,
                CancellationToken.None);
            SensorPipeResponse? r2 = await LengthPrefixedFrameCodec.ReadFrameAsync(
                c2,
                SensorProtocolJsonContext.Default.SensorPipeResponse,
                CancellationToken.None);

            Assert.NotNull(r2);
            Assert.True(r2!.Ok);
        }

        Assert.True(server.UnhandledSessionErrors >= 1);
    }

    [Fact]
    public void WaitForServiceState_ReturnsFalseOnTimeoutWithObservedState_AndTrueWhenReached()
    {
        long fakeClock = 0;
        bool timedOut = WindowsScmServiceAdapter.WaitForServiceState(
            () => (true, 2u), // StartPending forever
            desiredState: Win32InstallerInterop.ServiceRunning,
            timeoutMs: 300,
            out uint observedTimeout,
            clockMs: () => fakeClock,
            sleep: ms => fakeClock += ms);

        Assert.False(timedOut);
        Assert.Equal(2u, observedTimeout);
        Assert.Equal("StartPending", WindowsScmServiceAdapter.FormatServiceState(observedTimeout));

        fakeClock = 0;
        int polls = 0;
        bool reached = WindowsScmServiceAdapter.WaitForServiceState(
            () =>
            {
                polls++;
                return (true, polls >= 2 ? Win32InstallerInterop.ServiceRunning : 2u);
            },
            desiredState: Win32InstallerInterop.ServiceRunning,
            timeoutMs: 500,
            out uint observedOk,
            clockMs: () => fakeClock,
            sleep: ms => fakeClock += ms);

        Assert.True(reached);
        Assert.Equal(Win32InstallerInterop.ServiceRunning, observedOk);
        Assert.Equal("Running", WindowsScmServiceAdapter.FormatServiceState(observedOk));
    }
}
