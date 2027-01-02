using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using NeonCat.SensorHost.Security;

namespace NeonCat.SensorHost.Providers;

public sealed unsafe partial class NativeEtwNetworkProvider
{
    internal void ProcessDecodedEventRecord(in EtwEventRecord record) =>
        ProcessDecodedEventRecord(sessionContext: null, in record);

    private void ProcessDecodedEventRecord(NetTraceSessionContext? sessionContext, in EtwEventRecord record)
    {
        if (sessionContext is not null && Volatile.Read(ref sessionContext.StopRequested) != 0)
        {
            return;
        }

        if (!NativeKernelNetworkEventDecoder.TryClassifyNetworkEvent(
                in record.EventHeader.ProviderId,
                record.EventHeader.EventDescriptor.Id,
                record.EventHeader.EventDescriptor.Task,
                record.EventHeader.EventDescriptor.Opcode,
                out bool isSend,
                out bool isCountableData,
                out bool isCopyOrRetransmit))
        {
            return;
        }

        if (isCopyOrRetransmit)
        {
            Interlocked.Increment(ref _copyOrRetransmitSkipped);
            return;
        }

        if (!isCountableData || record.UserData == nint.Zero || record.UserDataLength < 28)
        {
            return;
        }

        ReadOnlySpan<byte> payload = new((void*)record.UserData, record.UserDataLength);
        if (!NativeKernelNetworkEventDecoder.TryDecodePayloadSpan(
                payload, isSend, out uint sizeBytes, out ReadOnlySpan<byte> remoteAddr, out ReadOnlySpan<byte> localAddr))
        {
            return;
        }

        ProcessDecodedTraffic(isSend, sizeBytes, remoteAddr, localAddr, sessionContext);
    }

    internal void ProcessDecodedTraffic(
        bool isSend,
        uint sizeBytes,
        ReadOnlySpan<byte> remoteAddressNetworkOrder,
        ReadOnlySpan<byte> localAddressNetworkOrder) =>
        ProcessDecodedTraffic(isSend, sizeBytes, remoteAddressNetworkOrder, localAddressNetworkOrder, sessionContext: null);

    private void ProcessDecodedTraffic(
        bool isSend,
        uint sizeBytes,
        ReadOnlySpan<byte> remoteAddressNetworkOrder,
        ReadOnlySpan<byte> localAddressNetworkOrder,
        NetTraceSessionContext? sessionContext)
    {
        Interlocked.Increment(ref _eventsProcessed);

        if (sizeBytes == 0)
        {
            return;
        }

        ActiveSessionSnapshot? snap = Volatile.Read(ref _activeSnapshot);
        if (snap is null || !snap.Enabled || !snap.CaptureActive)
        {
            return;
        }

        if (sessionContext is not null && !ReferenceEquals(snap.Session, sessionContext))
        {
            return;
        }

        NetworkExclusionGenerationState? generation = snap.Generation;

        if (generation is null)
        {
            return;
        }

        Interlocked.Increment(ref generation.EventsProcessed);

        if (generation.CompiledRules.IsEmpty || !generation.CompiledRules.IsMatch(remoteAddressNetworkOrder))
        {
            return;
        }

        int bucketKey;
        if (generation.TargetInterfaceIndex.HasValue)
        {
            if (!_addressResolver.TryResolveInterfaceIndex(localAddressNetworkOrder, out int resolvedIf, out _))
            {
                Interlocked.Increment(ref _unattributedEvents);
                return;
            }

            if (resolvedIf != generation.TargetInterfaceIndex.Value)
            {
                return;
            }

            bucketKey = resolvedIf;
        }
        else
        {
            bucketKey = _addressResolver.TryResolveInterfaceIndex(localAddressNetworkOrder, out int resolvedIf, out _)
                ? resolvedIf
                : AggregateInterfaceKey;
        }

        // Write strictly into the captured generation's own buckets so late ETW events never pollute a newer generation.
        InterfaceDeltaBucket bucket = generation.Buckets.GetOrAdd(bucketKey, static _ => new InterfaceDeltaBucket());
        if (isSend)
        {
            Interlocked.Add(ref bucket.ExcludedTxBytes, sizeBytes);
        }
        else
        {
            Interlocked.Add(ref bucket.ExcludedRxBytes, sizeBytes);
        }
    }

    private bool TryStartCaptureLocked()
    {
        if (_customRunner is not null)
        {
            if (_customRunner.TryStart(EtwSessionName, OnCustomRunnerEvent, OnCustomRunnerEventsLost, out string stateCode, out string? errorDetail))
            {
                _captureActive = true;
                PublishActiveSnapshotLocked();
                _state = string.IsNullOrWhiteSpace(stateCode) ? "Running" : stateCode;
                _detail = errorDetail;
                Interlocked.Increment(ref _activationCount);
                return true;
            }

            _captureActive = false;
            PublishActiveSnapshotLocked();
            _state = string.IsNullOrWhiteSpace(stateCode) ? "Faulted" : stateCode;
            _detail = errorDetail;
            return false;
        }

        if (_drainingThread is not null)
        {
            if (_drainingThread.IsAlive)
            {
                _captureActive = false;
                PublishActiveSnapshotLocked();
                _state = "Faulted";
                _detail = "NATIVE_NET_ETW_SESSION_DRAINING";
                return false;
            }

            _drainingThread = null;
        }

        _etwController.CleanupOrphanSessions(SessionNamePrefix, ExtractPidFromSessionName());

        int propsSize = sizeof(Win32PipeInterop.EventTraceProperties);
        int nameBytes = (EtwSessionName.Length + 2) * 2;
        int totalSize = propsSize + nameBytes;
        nint propsBuf = Marshal.AllocHGlobal(totalSize);

        try
        {
            new Span<byte>((void*)propsBuf, totalSize).Clear();
            Win32PipeInterop.EventTraceProperties props = new()
            {
                Wnode = new Win32PipeInterop.WnodeHeader
                {
                    BufferSize = (uint)totalSize,
                    ClientContext = 1,
                    Flags = Win32PipeInterop.WnodeFlagTracedGuid
                },
                BufferSize = 64,
                MinimumBuffers = 8,
                MaximumBuffers = 32,
                LogFileMode = EventTraceRealTimeMode,
                FlushTimer = 1,
                LoggerNameOffset = (uint)propsSize
            };
            Marshal.StructureToPtr(props, propsBuf, fDeleteOld: false);

            uint startStatus = _traceApi.StartTrace(out ulong sessionHandle, EtwSessionName, propsBuf);
            if (startStatus == ErrorAlreadyExists)
            {
                _etwController.TryStopSession(EtwSessionName);
                new Span<byte>((void*)propsBuf, totalSize).Clear();
                Marshal.StructureToPtr(props, propsBuf, fDeleteOld: false);
                startStatus = _traceApi.StartTrace(out sessionHandle, EtwSessionName, propsBuf);
            }

            if (startStatus != Win32PipeInterop.ErrorSuccess)
            {
                _state = startStatus == Win32PipeInterop.ErrorAccessDenied ? "PermissionRequired" : "Faulted";
                _detail = startStatus == Win32PipeInterop.ErrorAccessDenied
                    ? "NATIVE_NET_ETW_PRIVILEGE_REQUIRED"
                    : $"NATIVE_NET_ETW_START_FAILED_{startStatus}";
                return false;
            }

            uint enableStatus = _traceApi.EnableProvider(
                sessionHandle,
                in MicrosoftWindowsKernelNetworkProviderGuid,
                EventControlCodeEnableProvider,
                TraceLevelVerbose,
                KernelNetworkKeywordIpv4AndIpv6);

            if (enableStatus != Win32PipeInterop.ErrorSuccess)
            {
                // Release the created ETW session immediately to prevent orphan sessions.
                _etwController.TryStopSession(EtwSessionName);
                _state = enableStatus == Win32PipeInterop.ErrorAccessDenied ? "PermissionRequired" : "Faulted";
                _detail = $"NATIVE_NET_ETW_ENABLE_FAILED_{enableStatus}";
                return false;
            }

            NetTraceSessionContext sessionCtx = new(this, EtwSessionName)
            {
                SessionHandle = sessionHandle
            };
            nint loggerNamePtr = Marshal.StringToHGlobalUni(EtwSessionName);
            GCHandle ctxHandle = GCHandle.Alloc(sessionCtx, GCHandleType.Normal);
            bool handedToThread = false;

            try
            {
                EtwEventTraceLogfileW logfile = default;
                logfile.LoggerName = loggerNamePtr;
                logfile.ProcessTraceMode = ProcessTraceModeRealTime | ProcessTraceModeEventRecord;
                logfile.BufferCallback = (nint)(delegate* unmanaged[Stdcall]<EtwEventTraceLogfileW*, uint>)&OnNativeBufferCallback;
                logfile.EventRecordCallback = (nint)(delegate* unmanaged[Stdcall]<EtwEventRecord*, void>)&OnNativeEventRecord;
                logfile.Context = GCHandle.ToIntPtr(ctxHandle);

                ulong consumerHandle = _traceApi.OpenTrace(ref logfile, out int openErr);
                if (consumerHandle == InvalidProcessTraceHandle)
                {
                    _etwController.TryStopSession(EtwSessionName);
                    _state = openErr == Win32PipeInterop.ErrorAccessDenied ? "PermissionRequired" : "Faulted";
                    _detail = $"NATIVE_NET_ETW_OPEN_FAILED_{openErr}";
                    return false;
                }

                sessionCtx.ConsumerHandle = consumerHandle;
                _activeSession = sessionCtx;
                EstablishEventsLostBaselineLocked(sessionCtx, _activeGeneration);
                _captureActive = true;
                PublishActiveSnapshotLocked();
                _state = "Running";
                _detail = null;

                ulong localConsumer = consumerHandle;
                nint localLoggerPtr = loggerNamePtr;
                Thread thread = new(() => RunProcessTraceLoop(sessionCtx, localConsumer, ctxHandle, localLoggerPtr))
                {
                    IsBackground = true,
                    Name = "NeonCat.NativeEtwNetwork"
                };
                sessionCtx.ProcessingThread = thread;
                thread.Start();
                handedToThread = true;
                Interlocked.Increment(ref _activationCount);
                return true;
            }
            finally
            {
                if (!handedToThread)
                {
                    if (ReferenceEquals(_activeSession, sessionCtx))
                    {
                        _activeSession = null;
                        _captureActive = false;
                        PublishActiveSnapshotLocked();
                    }
                    sessionCtx.ProcessingThread = null;
                    Volatile.Write(ref sessionCtx.StopRequested, 1);
                    CloseConsumerOnce(sessionCtx);
                    StopControllerSessionOnce(sessionCtx, isCurrentSession: true);
                    if (ctxHandle.IsAllocated)
                    {
                        ctxHandle.Free();
                    }
                    if (loggerNamePtr != nint.Zero)
                    {
                        Marshal.FreeHGlobal(loggerNamePtr);
                    }
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(propsBuf);
        }
    }

    private Thread? DetachCaptureLocked()
    {
        if (_customRunner is not null)
        {
            if (_captureActive || _customRunner.IsRunning)
            {
                _customRunner.Stop();
            }

            _captureActive = false;
            PublishActiveSnapshotLocked();
            return null;
        }

        NetTraceSessionContext? session = _activeSession;
        _activeSession = null;
        _captureActive = false;
        PublishActiveSnapshotLocked();

        if (session is null)
        {
            if (_drainingThread is { IsAlive: false })
            {
                _drainingThread = null;
            }

            return null;
        }

        Volatile.Write(ref session.StopRequested, 1);
        StopControllerSessionOnce(session, isCurrentSession: true);
        CloseConsumerOnce(session);

        Thread? thread = session.ProcessingThread;
        session.ProcessingThread = null;
        if (thread is not null && thread != Thread.CurrentThread && thread.IsAlive)
        {
            _drainingThread = thread;
            return thread;
        }

        if (_drainingThread is { IsAlive: false })
        {
            _drainingThread = null;
        }

        return null;
    }

    private void RunProcessTraceLoop(
        NetTraceSessionContext sessionCtx,
        ulong consumerHandle,
        GCHandle ctxHandle,
        nint loggerNamePtr)
    {
        try
        {
            _ = _traceApi.ProcessTrace(consumerHandle);
        }
        catch
        {
        }
        finally
        {
            bool wasCurrent;
            lock (_sync)
            {
                wasCurrent = ReferenceEquals(_activeSession, sessionCtx);
                if (wasCurrent)
                {
                    AccumulateNativeEventsLostLocked(sessionCtx, _activeGeneration);
                    _activeSession = null;
                    _captureActive = false;
                    PublishActiveSnapshotLocked();
                }

                if (ReferenceEquals(_drainingThread, Thread.CurrentThread))
                {
                    _drainingThread = null;
                }
            }

            StopControllerSessionOnce(sessionCtx, isCurrentSession: wasCurrent);
            CloseConsumerOnce(sessionCtx);

            if (ctxHandle.IsAllocated)
            {
                ctxHandle.Free();
            }

            if (loggerNamePtr != nint.Zero)
            {
                Marshal.FreeHGlobal(loggerNamePtr);
            }
        }
    }

    private void CloseConsumerOnce(NetTraceSessionContext session)
    {
        ulong consumer = Interlocked.Exchange(ref session.ConsumerHandle, InvalidProcessTraceHandle);
        if (consumer != InvalidProcessTraceHandle)
        {
            _ = _traceApi.CloseTrace(consumer);
        }
    }

    private void StopControllerSessionOnce(NetTraceSessionContext session, bool isCurrentSession)
    {
        if (Interlocked.Exchange(ref session.ControllerStopped, 1) != 0)
        {
            return;
        }

        if (_stopSessionByHandle is not null)
        {
            _ = _stopSessionByHandle(session.SessionHandle, session.SessionName);
        }
        else if (ReferenceEquals(_traceApi, Win32NativeNetTraceApi.Instance) && session.SessionHandle != 0)
        {
            _ = EtwSessionHelpers.StopNativeSessionByHandle(session.SessionHandle);
        }
        else if (isCurrentSession)
        {
            _ = _etwController.TryStopSession(session.SessionName);
        }
    }

    private (bool Ok, uint EventsLost) QuerySessionEventsLost(NetTraceSessionContext session)
    {
        if (Volatile.Read(ref session.StopRequested) != 0 ||
            Volatile.Read(ref session.ControllerStopped) != 0 ||
            !ReferenceEquals(_activeSession, session))
        {
            return (false, 0u);
        }

        if (_queryEventsLost is not null)
        {
            return _queryEventsLost(session.SessionHandle, session.SessionName);
        }

        if (!ReferenceEquals(_traceApi, Win32NativeNetTraceApi.Instance) || session.SessionHandle == 0)
        {
            return (false, 0u);
        }

        return EtwSessionHelpers.QueryEventsLost(session.SessionHandle, session.SessionName);
    }

    private void EstablishEventsLostBaselineLocked(NetTraceSessionContext session, NetworkExclusionGenerationState? generation)
    {
        if (generation is null || !ReferenceEquals(_activeSession, session) || !ReferenceEquals(_activeGeneration, generation))
        {
            return;
        }

        (bool ok, uint currentLost) = QuerySessionEventsLost(session);
        session.HasQueriedEventsLostBaseline = ok;
        session.LastQueriedEventsLost = ok ? currentLost : 0u;
    }

    private void AccumulateNativeEventsLostLocked(NetTraceSessionContext? session, NetworkExclusionGenerationState? generation)
    {
        if (session is null || !ReferenceEquals(_activeSession, session))
        {
            return;
        }

        if (generation is not null && !ReferenceEquals(_activeGeneration, generation))
        {
            return;
        }

        (bool ok, uint currentLost) = QuerySessionEventsLost(session);
        if (!ok || !ReferenceEquals(_activeSession, session) || (generation is not null && !ReferenceEquals(_activeGeneration, generation)))
        {
            return;
        }

        if (!session.HasQueriedEventsLostBaseline)
        {
            session.HasQueriedEventsLostBaseline = true;
            session.LastQueriedEventsLost = currentLost;
            if (currentLost > 0)
            {
                Interlocked.Add(ref _eventsLost, currentLost);
                if (generation is not null)
                {
                    Interlocked.Add(ref generation.EventsLost, currentLost);
                }
            }
            return;
        }

        long delta = currentLost >= session.LastQueriedEventsLost
            ? currentLost - session.LastQueriedEventsLost
            : 0L;
        session.LastQueriedEventsLost = currentLost;

        if (delta > 0)
        {
            Interlocked.Add(ref _eventsLost, delta);
            if (generation is not null)
            {
                Interlocked.Add(ref generation.EventsLost, delta);
            }
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static void OnNativeEventRecord(EtwEventRecord* eventRecord)
    {
        if (eventRecord is null || eventRecord->UserContext == nint.Zero)
        {
            return;
        }

        try
        {
            GCHandle handle = GCHandle.FromIntPtr(eventRecord->UserContext);
            if (handle.IsAllocated && handle.Target is NetTraceSessionContext ctx &&
                Volatile.Read(ref ctx.StopRequested) == 0)
            {
                ctx.Owner.ProcessDecodedEventRecord(ctx, in *eventRecord);
            }
        }
        catch
        {
            // Never allow managed exceptions to cross native ETW callback boundaries.
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static uint OnNativeBufferCallback(EtwEventTraceLogfileW* logfile)
    {
        if (logfile is null || logfile->Context == nint.Zero)
        {
            return 0u;
        }

        try
        {
            GCHandle handle = GCHandle.FromIntPtr(logfile->Context);
            if (handle.IsAllocated && handle.Target is NetTraceSessionContext ctx)
            {
                return Volatile.Read(ref ctx.StopRequested) != 0 ? 0u : 1u;
            }
        }
        catch
        {
        }

        return 0u;
    }

    private sealed class NetTraceSessionContext(NativeEtwNetworkProvider owner, string sessionName)
    {
        public NativeEtwNetworkProvider Owner { get; } = owner;
        public string SessionName { get; } = sessionName;
        public int StopRequested;
        public int ControllerStopped;
        public ulong SessionHandle;
        public ulong ConsumerHandle = InvalidProcessTraceHandle;
        public Thread? ProcessingThread;
        public bool HasQueriedEventsLostBaseline;
        public uint LastQueriedEventsLost;
    }
}
