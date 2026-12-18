namespace NeonCat.SensorHost.Server;

/// <summary>
/// Deterministic idle zero-poll sleep state machine.
/// Enters idle sleep once active subscribers remain 0 for at least IdleThresholdMs (default 15,000 ms),
/// notifying providers to suspend polling, and wakes immediately when a subscriber arrives.
/// </summary>
public sealed class IdleSleepController
{
    public const long DefaultIdleThresholdMs = 15_000;

    private readonly long _idleThresholdMs;
    private readonly Func<long> _monotonicClockMs;
    private readonly object _sync = new();

    private int _activeSubscribers;
    private long _lastActiveTimestampMs;
    private bool _isIdleSleeping;
    private int _sleepTransitionCount;
    private int _wakeTransitionCount;

    public IdleSleepController(
        long idleThresholdMs = DefaultIdleThresholdMs,
        Func<long>? monotonicClockMs = null)
    {
        if (idleThresholdMs < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(idleThresholdMs));
        }

        _idleThresholdMs = idleThresholdMs;
        _monotonicClockMs = monotonicClockMs ?? (() => Environment.TickCount64);
        _lastActiveTimestampMs = _monotonicClockMs();
        _isIdleSleeping = false;
    }

    public long IdleThresholdMs => _idleThresholdMs;

    public int ActiveSubscribers
    {
        get
        {
            lock (_sync)
            {
                return _activeSubscribers;
            }
        }
    }

    public bool IsIdleSleeping
    {
        get
        {
            lock (_sync)
            {
                return _isIdleSleeping;
            }
        }
    }

    public int SleepTransitionCount => Volatile.Read(ref _sleepTransitionCount);
    public int WakeTransitionCount => Volatile.Read(ref _wakeTransitionCount);

    /// <summary>
    /// Registers an active subscriber and wakes from idle sleep immediately if sleeping.
    /// Returns true if this call woke the host from idle sleep.
    /// </summary>
    public bool OnSubscriberAdded()
    {
        lock (_sync)
        {
            _activeSubscribers++;
            _lastActiveTimestampMs = _monotonicClockMs();
            if (_isIdleSleeping)
            {
                _isIdleSleeping = false;
                Interlocked.Increment(ref _wakeTransitionCount);
                return true;
            }

            return false;
        }
    }

    /// <summary>
    /// Removes an active subscriber and anchors the idle countdown when count reaches zero.
    /// </summary>
    public void OnSubscriberRemoved()
    {
        lock (_sync)
        {
            if (_activeSubscribers > 0)
            {
                _activeSubscribers--;
            }

            if (_activeSubscribers == 0)
            {
                _lastActiveTimestampMs = _monotonicClockMs();
            }
        }
    }

    /// <summary>
    /// Evaluates elapsed idle time. Returns true on the edge transition into idle sleep.
    /// </summary>
    public bool EvaluateIdleTransition()
    {
        lock (_sync)
        {
            if (_activeSubscribers > 0 || _isIdleSleeping)
            {
                return false;
            }

            long elapsedMs = _monotonicClockMs() - _lastActiveTimestampMs;
            if (elapsedMs >= _idleThresholdMs)
            {
                _isIdleSleeping = true;
                Interlocked.Increment(ref _sleepTransitionCount);
                return true;
            }

            return false;
        }
    }

    public bool ShouldPollNow()
    {
        lock (_sync)
        {
            return _activeSubscribers > 0 && !_isIdleSleeping;
        }
    }
}
