using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using NeonCat.SensorHost.Security;
using NeonCat.SensorHost.Server;

namespace NeonCat.SensorHost.Hosting;

/// <summary>
/// Debounced Windows SCM power-event coordinator handling suspend pause and delayed post-resume hardware rebuilds.
/// </summary>
internal sealed class ServicePowerEventCoordinator : IDisposable
{
    public const uint ServiceAcceptPowerEvent = 0x00000040;
    public const uint ServiceControlPowerEvent = 0x0000000D;
    public const uint PbtApmSuspend = 0x0004;
    public const uint PbtApmResumeSuspend = 0x0007;
    public const uint PbtApmResumeAutomatic = 0x0012;
    public const int DefaultResumeRebuildDelayMs = 3000;

    private readonly Action<long> _onSuspend;
    private readonly Action<long> _onResumeRebuild;
    private readonly int _resumeDelayMs;
    private readonly object _sync = new();

    private CancellationTokenSource? _pendingResumeCts;
    private readonly HashSet<Task> _inFlightTasks = [];
    private long _powerEpoch;
    private bool _desiredSuspended;
    private bool _disposed;

    public ServicePowerEventCoordinator(
        Action onSuspend,
        Action onResumeRebuild,
        int resumeDelayMs = DefaultResumeRebuildDelayMs)
        : this(
            _ => (onSuspend ?? throw new ArgumentNullException(nameof(onSuspend)))(),
            _ => (onResumeRebuild ?? throw new ArgumentNullException(nameof(onResumeRebuild)))(),
            resumeDelayMs)
    {
    }

    public ServicePowerEventCoordinator(
        Action<long> onSuspend,
        Action<long> onResumeRebuild,
        int resumeDelayMs = DefaultResumeRebuildDelayMs)
    {
        _onSuspend = onSuspend ?? throw new ArgumentNullException(nameof(onSuspend));
        _onResumeRebuild = onResumeRebuild ?? throw new ArgumentNullException(nameof(onResumeRebuild));
        _resumeDelayMs = Math.Max(0, resumeDelayMs);
    }

    public long CurrentPowerEpoch
    {
        get
        {
            lock (_sync)
            {
                return _powerEpoch;
            }
        }
    }

    public void HandlePowerEvent(uint eventType)
    {
        switch (eventType)
        {
            case PbtApmSuspend:
                OnSuspend();
                break;
            case PbtApmResumeAutomatic:
            case PbtApmResumeSuspend:
                ScheduleDebouncedResumeRebuild();
                break;
        }
    }

    private void OnSuspend()
    {
        CancellationTokenSource? toCancel;
        long suspendEpoch;
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            toCancel = _pendingResumeCts;
            _pendingResumeCts = null;
            suspendEpoch = ++_powerEpoch;
            _desiredSuspended = true;
        }

        CancelAndDispose(toCancel);

        Task? suspendTask = null;
        suspendTask = Task.Run(() =>
        {
            try
            {
                lock (_sync)
                {
                    if (_disposed || _powerEpoch != suspendEpoch || !_desiredSuspended)
                    {
                        return;
                    }
                }

                _onSuspend(suspendEpoch);
            }
            catch
            {
            }
            finally
            {
                if (suspendTask is not null)
                {
                    UntrackInFlightTask(suspendTask);
                }
            }
        });
        TrackInFlightTask(suspendTask);
    }

    private void ScheduleDebouncedResumeRebuild()
    {
        CancellationTokenSource? previous;
        CancellationTokenSource next;
        long resumeEpoch;
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            previous = _pendingResumeCts;
            next = new CancellationTokenSource();
            _pendingResumeCts = next;
            resumeEpoch = ++_powerEpoch;
            _desiredSuspended = false;
        }

        CancelAndDispose(previous);

        CancellationToken token = next.Token;
        Task? resumeTask = null;
        resumeTask = Task.Run(async () =>
        {
            try
            {
                if (_resumeDelayMs > 0)
                {
                    await Task.Delay(_resumeDelayMs, token).ConfigureAwait(false);
                }

                if (token.IsCancellationRequested)
                {
                    return;
                }

                lock (_sync)
                {
                    if (_disposed || !ReferenceEquals(_pendingResumeCts, next) || _powerEpoch != resumeEpoch || _desiredSuspended)
                    {
                        return;
                    }
                    _pendingResumeCts = null;
                }

                _onResumeRebuild(resumeEpoch);
            }
            catch (OperationCanceledException)
            {
            }
            catch
            {
            }
            finally
            {
                next.Dispose();
                if (resumeTask is not null)
                {
                    UntrackInFlightTask(resumeTask);
                }
            }
        });
        TrackInFlightTask(resumeTask);
    }

    private void TrackInFlightTask(Task task)
    {
        lock (_sync)
        {
            if (!_disposed && !task.IsCompleted)
            {
                _inFlightTasks.Add(task);
            }
        }
    }

    private void UntrackInFlightTask(Task task)
    {
        lock (_sync)
        {
            _inFlightTasks.Remove(task);
        }
    }

    private static void CancelAndDispose(CancellationTokenSource? cts)
    {
        if (cts is null)
        {
            return;
        }

        try
        {
            cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    public void Dispose()
    {
        CancellationTokenSource? toCancel;
        Task[] inFlightSnapshot;
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            toCancel = _pendingResumeCts;
            _pendingResumeCts = null;
            inFlightSnapshot = _inFlightTasks.ToArray();
        }

        CancelAndDispose(toCancel);
        if (inFlightSnapshot.Length > 0)
        {
            try
            {
                _ = Task.WhenAll(inFlightSnapshot).Wait(TimeSpan.FromSeconds(3));
            }
            catch
            {
            }
        }
    }
}

/// <summary>
/// Native Windows Service Control Manager (SCM) runner for --service execution mode.
/// Registers SERVICE_ACCEPT_POWEREVENT to pause hardware handles on suspend and safely rebuild after resume.
/// </summary>
public static unsafe class WindowsServiceRunner
{
    public const string DefaultServiceName = "NeonCatSensorHost";

    private static SensorHostConfiguration? s_config;
    private static nint s_statusHandle;
    private static ManualResetEventSlim? s_stopSignal;
    private static ServicePowerEventCoordinator? s_powerCoordinator;
    private static string s_serviceName = DefaultServiceName;

    internal static uint BuildAcceptedControls(uint currentState) =>
        currentState == Win32PipeInterop.ServiceRunning
            ? Win32PipeInterop.ServiceAcceptStop |
              Win32PipeInterop.ServiceAcceptShutdown |
              ServicePowerEventCoordinator.ServiceAcceptPowerEvent
            : 0u;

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
        var stopSignal = new ManualResetEventSlim(false);
        Volatile.Write(ref s_stopSignal, stopSignal);
        s_statusHandle = Win32PipeInterop.RegisterServiceCtrlHandlerEx(
            s_serviceName,
            &ServiceControlHandler,
            nint.Zero);

        if (s_statusHandle == nint.Zero)
        {
            Interlocked.Exchange(ref s_stopSignal, null)?.Dispose();
            return;
        }

        ReportStatus(Win32PipeInterop.ServiceStartPending, win32ExitCode: 0, waitHintMs: 5000);

        HardenedSensorPipeServer? server = null;
        bool runFailed = false;
        try
        {
            server = new HardenedSensorPipeServer(s_config!);
            s_powerCoordinator = new ServicePowerEventCoordinator(
                onSuspend: epoch => server.OnSystemPowerSuspend(epoch),
                onResumeRebuild: epoch => server.OnSystemPowerResumeRebuild(epoch),
                resumeDelayMs: ServicePowerEventCoordinator.DefaultResumeRebuildDelayMs);

            server.Start();
            ReportStatus(Win32PipeInterop.ServiceRunning, win32ExitCode: 0, waitHintMs: 0);

            stopSignal.Wait();
            ReportStatus(Win32PipeInterop.ServiceStopPending, win32ExitCode: 0, waitHintMs: 5000);
        }
        catch
        {
            runFailed = true;
        }
        finally
        {
            ServicePowerEventCoordinator? coordinator = Interlocked.Exchange(ref s_powerCoordinator, null);
            coordinator?.Dispose();

            if (server is not null)
            {
                server.DisposeAsync().AsTask().GetAwaiter().GetResult();
            }

            Interlocked.Exchange(ref s_stopSignal, null)?.Dispose();
        }

        ReportStatus(Win32PipeInterop.ServiceStopped, runFailed ? 1u : 0u, waitHintMs: 0);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static uint ServiceControlHandler(uint control, uint eventType, nint eventData, nint context)
    {
        try
        {
            switch (control)
            {
                case Win32PipeInterop.ServiceControlStop:
                case Win32PipeInterop.ServiceControlShutdown:
                    ReportStatus(Win32PipeInterop.ServiceStopPending, win32ExitCode: 0, waitHintMs: 5000);
                    Volatile.Read(ref s_stopSignal)?.Set();
                    return Win32PipeInterop.ErrorSuccess;

                case ServicePowerEventCoordinator.ServiceControlPowerEvent:
                    Volatile.Read(ref s_powerCoordinator)?.HandlePowerEvent(eventType);
                    return Win32PipeInterop.ErrorSuccess;

                case Win32PipeInterop.ServiceControlInterrogate:
                    return Win32PipeInterop.ErrorSuccess;

                default:
                    return Win32PipeInterop.ErrorCallNotImplemented;
            }
        }
        catch
        {
            return Win32PipeInterop.ErrorSuccess;
        }
    }

    private static void ReportStatus(uint currentState, uint win32ExitCode, uint waitHintMs)
    {
        if (s_statusHandle == nint.Zero)
        {
            return;
        }

        Win32PipeInterop.ServiceStatus status = new()
        {
            ServiceType = Win32PipeInterop.ServiceWin32OwnProcess,
            CurrentState = currentState,
            ControlsAccepted = BuildAcceptedControls(currentState),
            Win32ExitCode = win32ExitCode,
            ServiceSpecificExitCode = 0,
            CheckPoint = 0,
            WaitHint = waitHintMs
        };

        Win32PipeInterop.SetServiceStatus(s_statusHandle, ref status);
    }
}
