using Microsoft.Win32.SafeHandles;
using NeonCat.Contracts;
using NeonCat.Protocol;
using NeonCat.SensorHost.Security;

namespace NeonCat.SensorHost.Server;

public sealed partial class HardenedSensorPipeServer
{
    private (bool Allowed, string? RejectErrorCode, ClientPipeIdentity? Identity) VerifyClientIdentityAndIsolation(
        SafePipeHandle serverPipeHandle,
        long sessionId)
    {
        ClientPipeIdentity identity;
        try
        {
            identity = SecurePipeFactory.InspectConnectedClient(serverPipeHandle);
        }
        catch
        {
            Interlocked.Increment(ref _clientIsolationRejections);
            return (false, "CLIENT_IDENTITY_INSPECTION_FAILED", null);
        }

        // Enforce SQOS anti-impersonation (SecurityAnonymous=0 or SecurityIdentification=1)
        if (_config.RequireIdentificationSqos &&
            identity.TokenImpersonationLevel > Win32PipeInterop.SecurityImpersonationLevelIdentification)
        {
            Interlocked.Increment(ref _sqosRejections);
            return (false, "CLIENT_SQOS_IMPERSONATION_REJECTED", null);
        }

        // Enforce Client SID isolation if configured
        if (_allowedClientSidStrings is not null &&
            !_allowedClientSidStrings.Contains(identity.ClientUserSid))
        {
            Interlocked.Increment(ref _clientIsolationRejections);
            return (false, "CLIENT_SID_NOT_AUTHORIZED", null);
        }

        // Enforce Client Session isolation if configured
        if (_config.AllowedClientSessionId.HasValue &&
            identity.ClientSessionId != _config.AllowedClientSessionId.Value)
        {
            Interlocked.Increment(ref _clientIsolationRejections);
            return (false, "CLIENT_SESSION_NOT_AUTHORIZED", null);
        }

        if (_config.EnforceInteractiveClientSession && identity.ClientSessionId == 0)
        {
            Interlocked.Increment(ref _clientIsolationRejections);
            return (false, "CLIENT_NON_INTERACTIVE_SESSION_REJECTED", null);
        }

        lock (_auditLock)
        {
            int activeForPid = _activePidSessionCounts.TryGetValue(identity.ClientProcessId, out int curCount) ? curCount : 0;
            if (activeForPid >= MaxConcurrentSessionsPerClientPid)
            {
                Interlocked.Increment(ref _clientIsolationRejections);
                return (false, "CLIENT_PID_SESSION_LIMIT_EXCEEDED", null);
            }

            _activePidSessionCounts[identity.ClientProcessId] = activeForPid + 1;
            while (_observedClients.Count >= MaxObservedClients)
            {
                _observedClients.Dequeue();
            }
            _observedClients.Enqueue(identity);
        }

        lock (_policyLock)
        {
            RegisterPolicySessionLocked(sessionId, identity.ClientUserSid);
        }

        return (true, null, identity);
    }

    internal string? ActivePolicyOwnerSid
    {
        get
        {
            lock (_policyLock)
            {
                return _activePolicyOwnerSid;
            }
        }
    }

    internal void RegisterPolicySessionForTest(long sessionId, string clientUserSid)
    {
        lock (_policyLock)
        {
            RegisterPolicySessionLocked(sessionId, clientUserSid);
        }
    }

    internal void ReleasePolicySessionForTest(long sessionId, string clientUserSid)
    {
        lock (_policyLock)
        {
            ReleasePolicySessionLocked(sessionId, clientUserSid);
        }
    }

    private void RegisterPolicySessionLocked(long sessionId, string clientUserSid)
    {
        _activeSessionPolicies[sessionId] = new ActiveSessionPolicyState(clientUserSid);
        _activePolicyOwnerSid ??= clientUserSid;
    }

    private void ReleaseTrackedClientSession(long sessionId, ClientPipeIdentity identity)
    {
        lock (_auditLock)
        {
            if (_activePidSessionCounts.TryGetValue(identity.ClientProcessId, out int cur))
            {
                if (cur <= 1)
                {
                    _activePidSessionCounts.Remove(identity.ClientProcessId);
                }
                else
                {
                    _activePidSessionCounts[identity.ClientProcessId] = cur - 1;
                }
            }
        }

        lock (_policyLock)
        {
            ReleasePolicySessionLocked(sessionId, identity.ClientUserSid);
        }
    }

    private void ReleasePolicySessionLocked(long sessionId, string clientUserSid)
    {
        _activeSessionPolicies.Remove(sessionId);
        if (_activeSessionPolicies.Count == 0)
        {
            _activePolicyOwnerSid = null;
            return;
        }

        if (!string.Equals(_activePolicyOwnerSid, clientUserSid, StringComparison.Ordinal))
        {
            return;
        }

        ActiveSessionPolicyState? bestCandidate = null;
        foreach (ActiveSessionPolicyState remaining in _activeSessionPolicies.Values)
        {
            if (string.Equals(remaining.ClientUserSid, clientUserSid, StringComparison.Ordinal))
            {
                // Same owner SID still has another active session; retain ownership.
                return;
            }

            if (remaining.LastPolicy is not null &&
                (bestCandidate is null || remaining.SubmitOrder > bestCandidate.SubmitOrder))
            {
                bestCandidate = remaining;
            }
        }

        if (bestCandidate is not null && bestCandidate.LastPolicy is not null)
        {
            _activePolicyOwnerSid = bestCandidate.ClientUserSid;
            if (IsCapabilityAuthorized(SensorCapabilityKind.AdvancedHardwareSensors) &&
                _lhmProvider.ApplyProbePolicy(bestCandidate.LastPolicy))
            {
                Interlocked.Increment(ref _policyGeneration);
            }
        }
        else
        {
            _activePolicyOwnerSid = null;
        }
    }

    internal void ApplyProbePolicyUnified(SensorProbePolicyDto? policy, string? clientSid = null, long sessionId = 0)
    {
        if (policy is null || !IsCapabilityAuthorized(SensorCapabilityKind.AdvancedHardwareSensors))
        {
            return;
        }

        lock (_policyLock)
        {
            if (sessionId != 0 &&
                _activeSessionPolicies.TryGetValue(sessionId, out ActiveSessionPolicyState? sessionState))
            {
                sessionState.LastPolicy = policy;
                sessionState.SubmitOrder = ++_policySubmitOrder;
            }

            if (!string.IsNullOrEmpty(clientSid))
            {
                if (!string.IsNullOrEmpty(_activePolicyOwnerSid) &&
                    !string.Equals(_activePolicyOwnerSid, clientSid, StringComparison.Ordinal))
                {
                    return;
                }

                _activePolicyOwnerSid ??= clientSid;
            }

            if (_lhmProvider.ApplyProbePolicy(policy))
            {
                Interlocked.Increment(ref _policyGeneration);
            }
        }
    }

    private bool IsCapabilityAuthorized(SensorCapabilityKind kind)
    {
        if (kind == SensorCapabilityKind.GameFpsEtw)
        {
            return _authorizedCapabilities.Contains(kind) && _fpsProvider.EtwFpsAuthorized;
        }

        if (kind == SensorCapabilityKind.NetworkTrafficEtw)
        {
            return _authorizedCapabilities.Contains(kind) && _networkExclusionProvider.IsAuthorized;
        }

        return _authorizedCapabilities.Contains(kind);
    }

    private sealed class ActiveSessionPolicyState(string clientUserSid)
    {
        public string ClientUserSid { get; } = clientUserSid;
        public SensorProbePolicyDto? LastPolicy { get; set; }
        public long SubmitOrder { get; set; }
    }
}
