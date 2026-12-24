//! What the server accepts in one agent status upload.
//!
//! The server refuses the whole upload when one list is too long, so every row
//! is cut to these limits where it leaves this Mac, for every app, and rows
//! past the request limit go in a further request. Each limit names the
//! server's schema field it follows: a lower number here drops entries the
//! server would take, a higher one stops the upload.

use super::{AgentStatusSnapshot, SnapshotSource};

/// `AgentStatusSnapshotsRequest.snapshots`.
pub(crate) const STATUS_ROWS_PER_REQUEST_MAX: usize = 10;
/// `AgentStatusSnapshot.quota_windows`.
pub(crate) const STATUS_QUOTA_WINDOWS_MAX: usize = 20;
/// `AgentStatusSnapshot.credit_balances`.
pub(crate) const STATUS_CREDIT_BALANCES_MAX: usize = 20;
/// `AgentStatusSnapshot.capabilities`.
pub(crate) const STATUS_CAPABILITIES_MAX: usize = 50;
/// `AgentStatusSnapshot.plan_observations`.
pub(crate) const STATUS_PLAN_OBSERVATIONS_MAX: usize = 20;
/// `AgentStatusSnapshot.diagnostics`.
pub(crate) const STATUS_DIAGNOSTICS_MAX: usize = 50;

/// One list of one row that was too long. Fixed words and counts only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct StatusListCut {
    source: SnapshotSource,
    field: &'static str,
    kept: usize,
    left_out: usize,
}

impl std::fmt::Display for StatusListCut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "agent status cut to server limits: {}: field={}, kept={}, left_out={}",
            self.source.api_slug(),
            self.field,
            self.kept,
            self.left_out
        )
    }
}

/// Cut each list of `row` to its limit and say what was left out. The first
/// entries stay: collectors put what matters most first. For plan observations
/// that is the row's own account, then one for each Claude Desktop account,
/// then the sessions found in several Desktop folders, newest first.
pub(super) fn cut_to_server_limits(row: &mut AgentStatusSnapshot) -> Vec<StatusListCut> {
    fn cut<T>(list: &mut Vec<T>, limit: usize) -> usize {
        let left_out = list.len().saturating_sub(limit);
        list.truncate(limit);
        left_out
    }
    let source = super::snapshot_source_of_kind(&row.source);
    [
        (
            "quota_windows",
            STATUS_QUOTA_WINDOWS_MAX,
            cut(&mut row.quota_windows, STATUS_QUOTA_WINDOWS_MAX),
        ),
        (
            "credit_balances",
            STATUS_CREDIT_BALANCES_MAX,
            cut(&mut row.credit_balances, STATUS_CREDIT_BALANCES_MAX),
        ),
        (
            "capabilities",
            STATUS_CAPABILITIES_MAX,
            cut(&mut row.capabilities, STATUS_CAPABILITIES_MAX),
        ),
        (
            "plan_observations",
            STATUS_PLAN_OBSERVATIONS_MAX,
            cut(&mut row.plan_observations, STATUS_PLAN_OBSERVATIONS_MAX),
        ),
        (
            "diagnostics",
            STATUS_DIAGNOSTICS_MAX,
            cut(&mut row.diagnostics, STATUS_DIAGNOSTICS_MAX),
        ),
    ]
    .into_iter()
    .filter(|(_, _, left_out)| *left_out > 0)
    .map(|(field, kept, left_out)| StatusListCut {
        source,
        field,
        kept,
        left_out,
    })
    .collect()
}
