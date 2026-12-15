//! Counts and display-only diagnostics recorded on the active source pass.

use serde::Serialize;

#[derive(Default, Serialize)]
pub(crate) struct PassOutcomes {
    pub(crate) selected: u64,
    #[serde(skip_serializing_if = "super::is_zero")]
    pub(crate) t3_no_map: u64,
    #[serde(skip_serializing_if = "super::is_zero")]
    pub(crate) t3_deadline: u64,
    #[serde(skip_serializing_if = "super::is_zero")]
    pub(crate) t3_omitted: u64,
    #[serde(skip_serializing_if = "super::is_zero")]
    pub(crate) t3_incomplete: u64,
    #[serde(skip_serializing_if = "super::is_zero")]
    pub(crate) t3_opening_person: u64,
    #[serde(skip_serializing_if = "super::is_zero")]
    pub(crate) t3_opening_agent: u64,
    #[serde(skip_serializing_if = "super::is_zero")]
    pub(crate) t3_opening_schedule: u64,
    #[serde(skip_serializing_if = "super::is_zero")]
    pub(crate) t3_opening_app: u64,

    pub(crate) accepted: u64,
    pub(crate) counted_positions_trimmed_items: u64,
    #[serde(skip_serializing_if = "super::is_zero")]
    pub(crate) mcp_rows_trimmed_items: u64,
    #[serde(skip_serializing_if = "super::is_zero")]
    pub(crate) mcp_roster_saturated: u64,
    #[serde(skip_serializing_if = "super::is_zero")]
    pub(crate) codex_mcp_full_tokens_unavailable: u64,
    #[serde(skip_serializing_if = "super::is_zero")]
    pub(crate) codex_mcp_full_tokens_reconciled: u64,
    /// Accepted within the meter band but not equal to the meter.
    #[serde(skip_serializing_if = "super::is_zero")]
    pub(crate) codex_mcp_full_tokens_banded: u64,
    #[serde(skip_serializing_if = "super::is_zero")]
    pub(crate) codex_mcp_full_tokens_drift: u64,
    #[serde(skip_serializing_if = "super::is_zero")]
    pub(crate) codex_mcp_full_tokens_binding_mismatch: u64,
    /// Distinct measured request-1 servers beyond the local 256-server roster.
    #[serde(skip_serializing_if = "super::is_zero")]
    pub(crate) mcp_request_one_servers_over_limit: u64,
    /// Sessions suppressed as a no-op whose roster differs from its stored
    /// fact, and the oldest such session's activity age.
    #[serde(skip_serializing_if = "super::is_zero")]
    pub(crate) mcp_roster_noop_sessions: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) mcp_roster_unsent_oldest_secs: Option<u64>,
    pub(crate) index_saved: u64,
    pub(crate) progress_committed: u64,
    pub(crate) progress_unchanged: u64,
    pub(crate) progress_not_published: u64,
    /// The paced request this finish made: a page reason (`existing`) or the
    /// first-import AC arm (`bootstrap_runnable`), its first-import flag and
    /// the power state it saw. All zero when no request was made.
    pub(crate) paced_request_existing: u64,
    pub(crate) paced_request_bootstrap_runnable: u64,
    pub(crate) paced_first_import: u64,
    pub(crate) paced_power_allowed: u64,
    pub(crate) paced_power_battery: u64,
    /// The first-read recency tier gating this pass, and the older Claude
    /// paths it selected via a family pull and via a `DISCLOSED` folder pull.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) first_read_tier_days: Option<u64>,
    #[serde(skip_serializing_if = "super::is_zero")]
    pub(crate) tier_pulled_family: u64,
    #[serde(skip_serializing_if = "super::is_zero")]
    pub(crate) tier_pulled_folder: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) stored_proof: Option<super::stored_proof::Counts>,
}
thread_local! {
    // Rotation owns a source from prepare through finish on the same thread.
    pub(super) static PASS_OUTCOMES: std::cell::RefCell<Option<PassOutcomes>> = const { std::cell::RefCell::new(None) };
}
pub(crate) fn pass_outcomes(record: impl FnOnce(&mut PassOutcomes)) {
    PASS_OUTCOMES.with_borrow_mut(|outcomes| {
        if let Some(outcomes) = outcomes {
            record(outcomes);
        }
    });
}
