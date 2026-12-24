//! Collector status and agent status payloads and their validation.

use super::{AgentStatusSnapshot, SnapshotSourceManifest};
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// What a collector-status submission IS, declared by the collector instead of
/// inferred by the backend from the payload's shape.
///
/// The backend used to answer "is this a liveness beat?" by looking at the
/// wire: `last_scan_finished_at is None` and no error/retry/failure fields. That
/// inference is a shape coincidence, not a statement of intent, and it silently
/// re-classifies a receipt the moment the collector's liveness shape changes.
/// This enum makes the collector say what it means, and the two variants are
/// produced at exactly two construction sites — one per meaning — never
/// computed from the fields being sent.
///
/// `Deserialize` is not wire-inbound: nothing ever parses a report kind off a
/// response. It exists because the terminal status journal writes
/// the exact `SnapshotStatusRequest` it is about to POST to disk and reads it
/// back, so every field of that struct — this one included — must survive the
/// round trip rather than being silently dropped from the replayed receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotStatusReportKind {
    /// A liveness beat. It asserts only "this collector is alive"; every
    /// scan-result field it carries is either absent or evidence the backend
    /// has already accepted. It may never disclose something new.
    Checkin,
    /// A scan-result report: a completed traversal, a scan or upload failure, a
    /// changed loss census, a cap-hit change, or an enabled/disabled
    /// transition.
    ScanStatus,
}

/// Activity-hint token under which the backend admits `census_residue` as a
/// collector error code and declares the residue counters beside it. Compared
/// exactly; a different version, `null`, or an absent field keeps the legacy
/// receipt shape.
pub const CENSUS_RESIDUE_STATUS_CONTRACT: &str = "census_residue_status:v1";

/// Collector error code for a complete census whose disclosed losses exactly match
/// its settled non-progressing losses. The receipt carries `last_success_at` and
/// zero consecutive failures. Emitted only under `CENSUS_RESIDUE_STATUS_CONTRACT`.
pub const CENSUS_RESIDUE_ERROR_CODE: &str = "census_residue";

/// Content-free cause recorded in a census status payload.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CensusBlockCause {
    UnreadableEvents,
    DisappearedFiles,
    CarryAdmission,
    StateLoader,
    /// Retained for decoding and re-encoding historical status payloads.
    TransportReservation,
    OwnershipIncomplete,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotStatusRequest {
    pub schema_version: u16,
    pub source: String,
    pub machine_id: String,
    /// Declared submission kind. Additive and optional on the wire contract:
    /// a backend that predates it ignores the field (its status model is
    /// forward-tolerant), and one that reads it gets the collector's own
    /// classification instead of a shape guess.
    pub report_kind: SnapshotStatusReportKind,
    pub enabled: bool,
    pub disabled_reason: Option<String>,
    pub last_scan_started_at: Option<String>,
    pub last_scan_finished_at: Option<String>,
    pub last_success_at: Option<String>,
    pub last_error_code: Option<String>,
    pub last_error_message: Option<String>,
    pub last_uploaded_count: u64,
    pub last_scanned_session_count: u64,
    pub last_scanned_file_count: u64,
    pub last_zero_snapshot_confirmed_count: u64,
    pub last_zero_snapshot_usage_evidence_count: u64,
    pub last_dropped_usage_record_count: u64,
    pub last_ownership_incomplete_file_count: u64,
    pub last_snapshot_unproven_terminal_count: u64,
    pub last_snapshot_superseded_terminal_count: u64,
    pub last_backfill_window_days: u64,
    /// First census end minus the fixed first-read window; terminal status only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_read_cutoff: Option<String>,
    /// First census end minus the highest completed first-read recency tier;
    /// terminal status only, absent before the first tier and after the import.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier_ready_cutoff: Option<String>,
    pub last_backfill_file_limit: u64,
    pub last_discovered_file_count: u64,
    pub last_skipped_file_count_due_to_limit: u64,
    pub last_scan_cap_hit: bool,
    /// Sessions the local semantic fuse classified as no-ops and therefore did
    /// not upload. Without it, "the collector suppressed 718 unchanged
    /// sessions" and "the collector did nothing" are the same receipt.
    pub last_semantic_noop_count: u64,
    /// Whether the last traversal saw the whole corpus. Present only on a scan
    /// result; ABSENT on a liveness beat.
    ///
    /// The distinction is load-bearing on the wire, not a style choice. The
    /// backend merges a check-in's census into what it already retained, and
    /// completeness has no arithmetic identity the way a counter's zero does:
    /// it resolves an omitted value by RETAINING the accepted one and an
    /// explicitly declared `false` by LOWERING it, because only a real census
    /// can assert incompleteness. A beat has run no census, so a hardcoded
    /// `false` here would be a measurement it never took — and would retract a
    /// complete census on every heartbeat. Omission is the honest wire shape,
    /// so this is an `Option` that a beat leaves `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_census_complete: Option<bool>,
    pub last_symlink_rejected_count: u64,
    pub last_unreadable_path_count: u64,
    pub last_oversized_file_count: u64,
    pub last_disappeared_file_count: u64,
    pub last_malformed_json_line_count: u64,
    pub last_invalid_utf8_line_count: u64,
    pub last_over_line_cap_count: u64,
    pub last_recognized_usage_drop_count: u64,
    /// The daemon's own SETTLED, non-progressing share of each public loss
    /// counter above (`ScanTraversalCounts::terminal_*`): the part of the loss
    /// it proved a later traversal of the same bytes cannot change. Each is a
    /// DECOMPOSITION of the public counter it is named after, never an addend
    /// beside it, so `terminal <= public` always holds and a completed census
    /// may legitimately carry a nonzero value. A backend can therefore prove
    /// class by class, by equality, that every loss a receipt discloses is
    /// exactly the loss the daemon settled — instead of taking an opaque error
    /// code on faith. Additive: a backend that predates them ignores them.
    /// `#[serde(default)]` so a body that predates them still deserializes.
    #[serde(default)]
    pub last_terminal_ownership_incomplete_file_count: u64,
    #[serde(default)]
    pub last_terminal_zero_snapshot_usage_evidence_count: u64,
    #[serde(default)]
    pub last_terminal_recognized_usage_drop_count: u64,
    #[serde(default)]
    pub last_terminal_dropped_usage_record_count: u64,
    #[serde(default)]
    pub last_terminal_over_line_cap_count: u64,
    /// True when this receipt's census completed with disclosed loss and every
    /// nonzero loss class equals its terminal counterpart above: the residue
    /// was settled as non-progressing this generation. False on a clean census
    /// (nothing to settle), on an incomplete one, and whenever a retryable
    /// problem or an unsettled class remains. Sent regardless of whether the
    /// backend admits `census_residue`, so the disclosure is journaled even
    /// while the error code still reads `parse_error`.
    #[serde(default)]
    pub last_census_residue_settled: bool,
    /// Cardinalities of the local residue witness, COUNTS ONLY. The witness
    /// itself holds local filesystem index keys; they never reach the wire.
    #[serde(default)]
    pub last_census_residue_index_key_count: u64,
    #[serde(default)]
    pub last_census_residue_archived_rollout_count: u64,
    /// Census-member queue plus carry replay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_census_pending_file_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_census_block_cause: Option<CensusBlockCause>,
    pub consecutive_failures: u64,
    pub next_retry_at: Option<String>,
    pub collector_version: Option<String>,
    pub parser_version: Option<String>,
    /// `{source, entity_count, rolling_hash}` over this source's scan index, as
    /// of the most recent completed scan on this machine. On a terminal status,
    /// absence explicitly withdraws prior agreement; on a nonterminal check-in,
    /// absence is liveness-only/unknown. Never fabricated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest: Option<SnapshotSourceManifest>,
    /// Local control-plane health, carried only by
    /// check-ins; every other body leaves it `None`, which omits the key, so
    /// their wire shape is unchanged. Additive: the backend's status model is
    /// forward-tolerant, and `default` keeps journals written before the field
    /// reloading.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_plane: Option<crate::control_plane_health::ControlPlaneHealth>,
}

impl SnapshotStatusRequest {
    /// Name the first field that makes a `checkin` declaration false, if any.
    ///
    /// This is NOT a classifier: it never decides what a receipt is. It only
    /// falsifies a claim the collector already made. A liveness beat says "I
    /// have nothing new"; if the payload beside that claim discloses a scan
    /// result the backend has not accepted yet, the claim is a lie and the
    /// receipt must not travel.
    ///
    /// The exhaustive destructure is the point: a new wire field cannot be
    /// added without deciding, at compile time, whether a liveness beat is
    /// allowed to carry it.
    fn checkin_contradicting_evidence(&self) -> Option<&'static str> {
        let Self {
            schema_version: _,
            source: _,
            machine_id: _,
            report_kind: _,
            enabled,
            disabled_reason,
            // The one clock a beat may legitimately carry. It declares an
            // in-progress traversal — a cycle-start marker — which is a
            // liveness statement, not a result.
            last_scan_started_at: _,
            last_scan_finished_at,
            last_success_at,
            last_error_code,
            last_error_message,
            last_uploaded_count,
            last_scanned_session_count,
            last_scanned_file_count,
            last_zero_snapshot_confirmed_count,
            last_zero_snapshot_usage_evidence_count,
            last_dropped_usage_record_count,
            last_ownership_incomplete_file_count,
            last_snapshot_unproven_terminal_count,
            last_snapshot_superseded_terminal_count,
            // Server-negotiated policy width, not scan evidence: the beat
            // reports back the hint the server just gave it.
            last_backfill_window_days: _,
            first_read_cutoff,
            tier_ready_cutoff,
            last_backfill_file_limit,
            last_discovered_file_count,
            last_skipped_file_count_due_to_limit,
            last_scan_cap_hit,
            last_semantic_noop_count,
            last_census_complete,
            last_symlink_rejected_count,
            last_unreadable_path_count,
            last_oversized_file_count,
            last_disappeared_file_count,
            last_malformed_json_line_count,
            last_invalid_utf8_line_count,
            last_over_line_cap_count,
            last_recognized_usage_drop_count,
            last_terminal_ownership_incomplete_file_count,
            last_terminal_zero_snapshot_usage_evidence_count,
            last_terminal_recognized_usage_drop_count,
            last_terminal_dropped_usage_record_count,
            last_terminal_over_line_cap_count,
            last_census_residue_settled,
            last_census_residue_index_key_count,
            last_census_residue_archived_rollout_count,
            last_census_pending_file_count,
            last_census_block_cause,
            consecutive_failures,
            next_retry_at,
            // Build identity, unrelated to any scan.
            collector_version: _,
            parser_version: _,
            // A cached witness from the last COMPLETED terminal report — the
            // backend has already accepted it. Repeating it discloses nothing
            // new, and a beat that says "alive" while the entity sets disagree
            // is exactly what the manifest exists to expose.
            manifest: _,
            // Daemon process health, not scan evidence: a beat is exactly the
            // cadence it is meant to travel on.
            control_plane: _,
        } = self;
        // A collector reporting itself disabled is making a durable state
        // report, which is the opposite of a liveness beat. The backend
        // rejects `checkin` + disabled outright; never build one.
        if !*enabled {
            return Some("enabled=false");
        }
        if disabled_reason.is_some() {
            return Some("disabled_reason");
        }
        if last_scan_finished_at.is_some() {
            return Some("last_scan_finished_at");
        }
        if last_success_at.is_some() {
            return Some("last_success_at");
        }
        if last_error_code.is_some() {
            return Some("last_error_code");
        }
        if last_error_message.is_some() {
            return Some("last_error_message");
        }
        if first_read_cutoff.is_some() {
            return Some("first_read_cutoff");
        }
        if tier_ready_cutoff.is_some() {
            return Some("tier_ready_cutoff");
        }
        if last_census_pending_file_count.is_some() {
            return Some("last_census_pending_file_count");
        }
        if last_census_block_cause.is_some() {
            return Some("last_census_block_cause");
        }
        if next_retry_at.is_some() {
            return Some("next_retry_at");
        }
        if *last_scan_cap_hit {
            return Some("last_scan_cap_hit");
        }
        // Completeness is a claim only a real census can make — in EITHER
        // direction. `true` asserts a complete census; an explicit `false`
        // asserts an incomplete one, which the backend reads as a fresh
        // disclosure and uses to lower a retained `true`. A beat has taken no
        // census, so the only honest wire shape is absence. This mirrors the
        // backend's own `model_fields_set` rule: present means declared.
        if last_census_complete.is_some() {
            return Some("last_census_complete");
        }
        // Settled residue is a census verdict; only a scan result can claim it.
        if *last_census_residue_settled {
            return Some("last_census_residue_settled");
        }
        for (name, value) in [
            ("last_uploaded_count", *last_uploaded_count),
            ("last_scanned_session_count", *last_scanned_session_count),
            ("last_scanned_file_count", *last_scanned_file_count),
            (
                "last_zero_snapshot_confirmed_count",
                *last_zero_snapshot_confirmed_count,
            ),
            (
                "last_zero_snapshot_usage_evidence_count",
                *last_zero_snapshot_usage_evidence_count,
            ),
            (
                "last_dropped_usage_record_count",
                *last_dropped_usage_record_count,
            ),
            (
                "last_ownership_incomplete_file_count",
                *last_ownership_incomplete_file_count,
            ),
            (
                "last_snapshot_unproven_terminal_count",
                *last_snapshot_unproven_terminal_count,
            ),
            (
                "last_snapshot_superseded_terminal_count",
                *last_snapshot_superseded_terminal_count,
            ),
            ("last_backfill_file_limit", *last_backfill_file_limit),
            ("last_discovered_file_count", *last_discovered_file_count),
            (
                "last_skipped_file_count_due_to_limit",
                *last_skipped_file_count_due_to_limit,
            ),
            ("last_semantic_noop_count", *last_semantic_noop_count),
            ("last_symlink_rejected_count", *last_symlink_rejected_count),
            ("last_unreadable_path_count", *last_unreadable_path_count),
            ("last_oversized_file_count", *last_oversized_file_count),
            ("last_disappeared_file_count", *last_disappeared_file_count),
            (
                "last_malformed_json_line_count",
                *last_malformed_json_line_count,
            ),
            (
                "last_invalid_utf8_line_count",
                *last_invalid_utf8_line_count,
            ),
            ("last_over_line_cap_count", *last_over_line_cap_count),
            (
                "last_recognized_usage_drop_count",
                *last_recognized_usage_drop_count,
            ),
            (
                "last_terminal_ownership_incomplete_file_count",
                *last_terminal_ownership_incomplete_file_count,
            ),
            (
                "last_terminal_zero_snapshot_usage_evidence_count",
                *last_terminal_zero_snapshot_usage_evidence_count,
            ),
            (
                "last_terminal_recognized_usage_drop_count",
                *last_terminal_recognized_usage_drop_count,
            ),
            (
                "last_terminal_dropped_usage_record_count",
                *last_terminal_dropped_usage_record_count,
            ),
            (
                "last_terminal_over_line_cap_count",
                *last_terminal_over_line_cap_count,
            ),
            (
                "last_census_residue_index_key_count",
                *last_census_residue_index_key_count,
            ),
            (
                "last_census_residue_archived_rollout_count",
                *last_census_residue_archived_rollout_count,
            ),
            ("consecutive_failures", *consecutive_failures),
        ] {
            if value != 0 {
                return Some(name);
            }
        }
        None
    }

    /// Refuse to send a receipt whose declared kind its own payload falsifies.
    ///
    /// Placed on the single egress so no future caller can route around it.
    pub fn validate_declared_report_kind(&self) -> Result<()> {
        if self.report_kind != SnapshotStatusReportKind::Checkin {
            return Ok(());
        }
        match self.checkin_contradicting_evidence() {
            None => Ok(()),
            Some(field) => Err(anyhow!(
                "collector status declared report_kind=checkin while disclosing new scan evidence: {field}"
            )),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SnapshotStatusResponse {
    pub accepted: bool,
    pub source: String,
    pub machine_id: String,
    pub disabled: bool,
    pub disabled_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentStatusSnapshotUploadRequest {
    pub machine_id: String,
    pub snapshots: Vec<AgentStatusSnapshot>,
}

// Missing org is unknown; only an explicitly uploaded empty component can
// admit personal-account display metadata from the response.
pub(super) fn uploaded_nickname_identity_matches(
    pair: &ottto_protocol::AccountNicknamePairV1,
    account: &Option<String>,
    organization: &Option<String>,
) -> bool {
    pair.account_identifier_hash.is_some()
        && pair.organization_identifier_hash.is_some()
        && &pair.account_identifier_hash == account
        && &pair.organization_identifier_hash == organization
}

#[derive(Debug, Clone, Deserialize)]
pub struct AgentStatusSnapshotUploadResponse {
    /// Optional display metadata: absent/malformed must never fail ingest.
    #[serde(default, deserialize_with = "decode_account_nicknames")]
    pub account_nicknames: Option<Vec<ottto_protocol::AccountNicknameV1>>,
    pub accepted: u64,
    pub machine_id: String,
    pub sources: Vec<String>,
    /// What the server left out of the rows it accepted. Any shape parses: it is
    /// only logged and must never fail an accepted upload.
    #[serde(default)]
    pub source_plan_diagnostics: Value,
    /// AI-generated machine icon the web shows, echoed back by the backend so the
    /// daemon can surface it on `status.machine.icon_url`. Absent on older
    /// backends (serde default → None).
    #[serde(default)]
    pub machine_icon_url: Option<String>,
    #[serde(default)]
    pub machine_icon_version: Option<i64>,
}

fn decode_account_nicknames<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Vec<ottto_protocol::AccountNicknameV1>>, D::Error> {
    let value = Value::deserialize(deserializer)?;
    Ok(value.as_array().map(|values| {
        values
            .iter()
            .filter(|value| value.get("nickname").is_some())
            .filter_map(|value| serde_json::from_value(value.clone()).ok())
            .collect()
    }))
}
