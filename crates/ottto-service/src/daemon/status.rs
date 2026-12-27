//! Daemon status assembly and the account binding a status shows.
//! Combines current state with relay and local source evidence.
//! Called by LocalDaemon status queries and the local control API.

use crate::active_sessions;
use crate::current_rfc3339_timestamp;
use crate::otlp_relay;
use crate::push_local_health_event;
use crate::refresh_canonical_local_health_with_started_at;
use crate::snapshot_sync;
use crate::snapshots;
use crate::DaemonState;
use crate::LocalApiError;
use crate::LocalDaemon;
use ottto_core::default_support_dir;
use ottto_core::empty_status;
use ottto_protocol::DaemonRuntimeState;
use ottto_protocol::DaemonStatus;
use ottto_protocol::LocalAccountBinding;
use ottto_protocol::LocalAccountState;
use ottto_protocol::LocalHealthAccountState;
use ottto_protocol::LocalHealthAuthority;
use ottto_protocol::LocalHealthEventV1;
use ottto_protocol::MachineIdentity;
use ottto_protocol::SourceState;
use ottto_protocol::StableMessage;

impl LocalDaemon {
    pub fn status(&self, token: &str) -> Result<DaemonStatus, LocalApiError> {
        self.control_token.authorize(token)?;
        self.status_for_authorized_client()
    }

    pub fn status_for_trusted_client(&self) -> Result<DaemonStatus, LocalApiError> {
        self.status_for_authorized_client()
    }

    /// Keeps the poisoned-state refusal of the local authorization step.
    pub(crate) fn require_usable_state(&self) -> Result<(), LocalApiError> {
        self.state().map(drop)
    }

    /// Allocation-free account identity fence for suspended snapshot scans.
    pub(crate) fn snapshot_scan_account_witness(&self) -> Result<[u8; 32], LocalApiError> {
        use sha2::{Digest, Sha256};
        let state = self.state()?;
        let mut digest = Sha256::new();
        digest.update(b"ottto:snapshot-scan-account:v1\0");
        digest.update(match state.account.state {
            ottto_protocol::LocalAccountState::NotConnected => b"not_connected".as_slice(),
            ottto_protocol::LocalAccountState::ClaimPending => b"claim_pending".as_slice(),
            ottto_protocol::LocalAccountState::ReattachRequired => b"reattach_required".as_slice(),
            ottto_protocol::LocalAccountState::Connected => b"connected".as_slice(),
            ottto_protocol::LocalAccountState::ResetRequired => b"reset_required".as_slice(),
            ottto_protocol::LocalAccountState::Error => b"error".as_slice(),
        });
        for value in [
            state.account.user.as_ref().map(|u| u.id.as_str()),
            state.account.organization.as_ref().map(|o| o.id.as_str()),
            state.account.connected_at.as_deref(),
        ] {
            digest.update([0]);
            if let Some(value) = value {
                digest.update(value.as_bytes());
            }
        }
        Ok(digest.finalize().into())
    }

    pub fn account_for_trusted_client(&self) -> Result<LocalAccountBinding, LocalApiError> {
        Ok(self.status_for_authorized_client()?.account)
    }

    /// This machine's identity, for the local loopback `/whoami` probe. Exposes
    /// only non-sensitive identity (callers must not leak `hardware_uuid`).
    pub fn machine_for_trusted_client(&self) -> Result<MachineIdentity, LocalApiError> {
        let state = self.state()?;
        Ok(state.machine.clone())
    }

    pub(crate) fn status_for_authorized_client(&self) -> Result<DaemonStatus, LocalApiError> {
        // Response-only finding: never alter saved relay/account state or
        // perform settings I/O while holding the daemon state lock.
        let relay = self.state()?.relay.clone();
        let observed = otlp_relay::approved_endpoint_mismatch(&relay);
        let status = {
            let mut state = self.state()?;
            observe_scan_index_health_changes(&mut state);
            // Pair the relay finding with the same captured state and canonical
            // projection as the ScanIndex collection transition events.
            let finding =
                self.relay_mismatch
                    .observe(otlp_relay::listener_failure(&state.relay).or_else(|| {
                        observed
                            .filter(|_| state.relay == relay && state.relay.last_error.is_none())
                    }));
            status_from_state_with_relay_finding(&mut state, finding)
        };
        Ok(status)
    }
}

fn observe_scan_index_health_changes(state: &mut DaemonState) {
    use snapshots::{scan_index_health as health, SnapshotSource};
    // One atomic capture: a concurrent load cannot change the state belonging
    // to these counters. Projection below reads only the resulting events.
    let observations = health::observations();
    for (reason_index, observations) in observations.iter().enumerate() {
        let reason = health::REASONS[reason_index];
        for source in SnapshotSource::CLAUDE_FIRST {
            let (since, transitions) = &observations[source.slot()];
            let prior = state.scan_index_health_revisions[reason_index][source.slot()];
            if prior == *transitions {
                continue;
            }
            // Transitions alternate: only the newest of each polarity can
            // survive retention. Skip older materializations, but advance the
            // captured high-water mark below even after a long polling gap.
            let first = prior.saturating_add(1).max(transitions.saturating_sub(1));
            for transition in first..=*transitions {
                let blocked = since.is_some() ^ ((*transitions - transition) % 2 != 0);
                push_local_health_event(
                    state,
                    "ScanIndexCollectionChanged",
                    "scan_index_collection_changed",
                    LocalHealthAuthority::Runtime,
                    serde_json::json!({
                        "source": source.api_slug(), "reason": reason.code(),
                        "blocked_sources": u8::from(blocked), "transitions": transition,
                    }),
                );
                if transition == *transitions {
                    if let Some(since) = since {
                        state
                            .local_health_events
                            .last_mut()
                            .expect("just pushed event")
                            .observed_at = since.clone();
                    }
                }
            }
            state.scan_index_health_revisions[reason_index][source.slot()] = *transitions;
        }
    }
}

pub(crate) fn projected_scan_index_refusal(
    events: &[LocalHealthEventV1],
    source: snapshots::SnapshotSource,
) -> Option<(snapshots::scan_index_health::Reason, &str)> {
    snapshots::scan_index_health::REASONS
        .into_iter()
        .find_map(|reason| {
            events
                .iter()
                .rev()
                .find(|event| {
                    event.event_type == "ScanIndexCollectionChanged"
                        && event.payload["source"] == source.api_slug()
                        && event.payload["reason"] == reason.code()
                })
                .filter(|event| event.payload["blocked_sources"] == 1)
                .map(|event| (reason, event.observed_at.as_str()))
        })
}

pub(crate) fn status_from_state_with_relay_finding(
    state: &mut DaemonState,
    relay_finding: Option<StableMessage>,
) -> DaemonStatus {
    let mut status = empty_status(state.machine.clone(), current_rfc3339_timestamp());
    status.account = state.account.clone();
    // Legacy builds could start a second browser claim over a fully bound
    // account. Keep that internal claim available for recovery, but never let
    // its overlay hide the locally completed identity from `account --json` or
    // Companion status. A genuine first claim has no bound user/connection and
    // remains `claim_pending`.
    if status.account.state == LocalAccountState::ClaimPending
        && status.account.user.is_some()
        && state.connection.is_some()
    {
        status.account.state = LocalAccountState::Connected;
        status.account.message = Some(StableMessage {
            code: "connected".to_string(),
            text: "This Mac is connected to Ottto.".to_string(),
        });
    }
    status.daemon = if !state.running {
        DaemonRuntimeState::Unavailable
    } else if state.repair_locked {
        DaemonRuntimeState::RepairLocked
    } else {
        DaemonRuntimeState::Running
    };
    status.relay = state.relay.clone();
    if status.relay.last_error.is_none() {
        status.relay.last_error = relay_finding.clone();
    }
    status.sources = state.sources.clone();
    let mut sending_sources = Vec::new();
    for health in &mut status.sources {
        crate::source_health::withhold_limits(health);
        let source = snapshot_sync::snapshot_source_of_kind(&health.source);
        health.active_session_reconciliation =
            active_sessions::read_active_session_reconciliation(&default_support_dir(), source);
        // Read here only; row builders leave it false, so no row goes stale.
        let marker = snapshot_sync::source_marker(&default_support_dir(), source);
        health.source_paused = marker.as_deref().is_some_and(|value| value != "reconnect");
        let applicable = state
            .registered_source_grants
            .iter()
            .any(|slug| slug == source.api_slug())
            && marker.is_none()
            && health.state != SourceState::NotFound
            && state.reconciliation_enabled(&health.source) != Some(false);
        let collecting = applicable && state.tracking_confirmation.policy_allows(&health.source);
        health.tracking_confirmation = state
            .tracking_confirmation
            .project(&health.source, applicable);
        health.collection =
            snapshot_sync::collection_health(source, collecting, &status.generated_at);
        sending_sources.extend(collecting.then_some(source));
    }
    status.all_sent_at = snapshot_sync::all_sent_at(&sending_sources);
    status.local_health_events = state.local_health_events.clone();
    status.command_ledger = state.command_ledger.clone();
    refresh_canonical_local_health_with_started_at(
        &mut status,
        &state.started_at,
        &mut state.blocker_first_seen,
        relay_finding
            .as_ref()
            .is_some_and(|finding| finding.code == "relay_listener_failed"),
    );
    status
}

pub(crate) const ACCOUNT_RECONNECT_REQUIRED_MESSAGE_CODE: &str = "reconnect_required";

/// The account answer a client should show for `status`: a copy of the saved
/// binding that stops claiming `connected` while canonical health says Ottto
/// rejected this Mac's credentials. Identity stays. The saved binding is never
/// changed and nothing here is persisted, so internal account gates keep
/// reading the saved state and a status without the rejection shows the saved
/// answer again. Other binding states (a pending claim, reattach, reset) are
/// already not connected and are returned unchanged.
pub fn effective_account_binding(status: &DaemonStatus) -> LocalAccountBinding {
    let mut account = status.account.clone();
    let canonical_reconnect = status
        .canonical_health
        .as_ref()
        .is_some_and(|health| health.account.state == LocalHealthAccountState::ReconnectRequired);
    if account.state == LocalAccountState::Connected && canonical_reconnect {
        account.state = LocalAccountState::Error;
        account.message = Some(StableMessage {
            code: ACCOUNT_RECONNECT_REQUIRED_MESSAGE_CODE.to_string(),
            text: "Ottto no longer accepts this Mac's sign-in. Sign in to Ottto again to reconnect it."
                .to_string(),
        });
    }
    account
}
