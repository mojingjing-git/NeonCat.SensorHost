using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using NeonCat.SensorHost.Security;
using NeonCat.SensorHost.Server;

namespace NeonCat.SensorHost.Hosting;

/// <summary>
/// Native Windows Service Control Manager (SCM) runner for --service execution mode.
/// </summary>
public static unsafe class WindowsServiceRunner
{
    public const string DefaultServiceName = "NeonCatSensorHost";

    private static SensorHostConfiguration? s_config;
    private static nint s_statusHandle;
    private static ManualResetEventSlim? s_stopSignal;
    private static string s_serviceName = DefaultServiceName;

    public static int RunService(SensorHostConfiguration config, string serviceName = DefaultServiceName)
    {
        s_config = config ?? throw new ArgumentNullException(nameof(config));
        s_serviceName = string.IsNullOrWhiteSpace(serviceName) ? DefaultServiceName : serviceName;

        nint namePtr = Marshal.StringToHGlobalUni(s_serviceName);
        try
        {
            Win32PipeInterop.ServiceTableEntry* table = stackalloc Win32PipeInterop.ServiceTableEntry[2];
            table[0] = new Win32PipeInterop.ServiceTableEntry
            {
                ServiceName = namePtr,
                ServiceProc = &ServiceMainCallback
            };
            table[1] = default;

            if (!Win32PipeInterop.StartServiceCtrlDispatcher(table))
            {
                int err = Marshal.GetLastPInvokeError();
                Console.Error.WriteLine($"StartServiceCtrlDispatcherW failed (Win32={err}). Use --console for interactive execution.");
                return err == 0 ? 1 : err;
            }

            return 0;
        }
        finally
        {
            Marshal.FreeHGlobal(namePtr);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static void ServiceMainCallback(uint argc, nint argv)
    {
        s_stopSignal = new ManualResetEventSlim(false);
        s_statusHandle = Win32PipeInterop.RegisterServiceCtrlHandlerEx(
            s_serviceName,
            &ServiceControlHandler,
            nint.Zero);

        if (s_statusHandle == nint.Zero)
        {
            s_stopSignal.Dispose();
            return;
        }

        ReportStatus(Win32PipeInterop.ServiceStartPending, win32ExitCode: 0, waitHintMs: 5000);

        HardenedSensorPipeServer? server = null;
        try
        {
            server = new HardenedSensorPipeServer(s_config!);
            server.Start();
            ReportStatus(Win32PipeInterop.ServiceRunning, win32ExitCode: 0, waitHintMs: 0);

            s_stopSignal.Wait();
            ReportStatus(Win32PipeInterop.ServiceStopPending, win32ExitCode: 0, waitHintMs: 5000);
        }
        catch
        {
            ReportStatus(Win32PipeInterop.ServiceStopped, win32ExitCode: 1, waitHintMs: 0);
            return;
        }
        finally
        {
            if (server is not null)
            {
                server.DisposeAsync().AsTask().GetAwaiter().GetResult();
            }
            s_stopSignal.Dispose();
            s_stopSignal = null;
        }

        ReportStatus(Win32PipeInterop.ServiceStopped, win32ExitCode: 0, waitHintMs: 0);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static uint ServiceControlHandler(uint control, uint eventType, nint eventData, nint context)
    {
        switch (control)
        {
            case Win32PipeInterop.ServiceControlStop:
            case Win32PipeInterop.ServiceControlShutdown:
                ReportStatus(Win32PipeInterop.ServiceStopPending, win32ExitCode: 0, waitHintMs: 5000);
                s_stopSignal?.Set();
                return Win32PipeInterop.ErrorSuccess;
            case Win32PipeInterop.ServiceControlInterrogate:
                return Win32PipeInterop.ErrorSuccess;
            default:
                return Win32PipeInterop.ErrorSuccess;
        }
    }

    private static void ReportStatus(uint currentState, uint win32ExitCode, uint waitHintMs)
    {
        if (s_statusHandle == nint.Zero)
        {
            return;
        }

        uint controlsAccepted = currentState == Win32PipeInterop.ServiceRunning
            ? Win32PipeInterop.ServiceAcceptStop | Win32PipeInterop.ServiceAcceptShutdown
            : 0u;

        Win32PipeInterop.ServiceStatus status = new()
        {
            ServiceType = Win32PipeInterop.ServiceWin32OwnProcess,
            CurrentState = currentState,
            ControlsAccepted = controlsAccepted,
            Win32ExitCode = win32ExitCode,
            ServiceSpecificExitCode = 0,
            CheckPoint = 0,
            WaitHint = waitHintMs
        };

        Win32PipeInterop.SetServiceStatus(s_statusHandle, ref status);
    }
}
