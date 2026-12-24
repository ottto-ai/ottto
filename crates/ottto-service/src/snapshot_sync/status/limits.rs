//! What the server accepts in one agent status upload.
//!
//! The server refuses the whole upload when one list is too long or the body
//! too large, so every row is cut to its limits where it leaves this Mac, for
//! every app, and rows past one request go in the next. Each limit names the
//! server's rule it follows: a lower number here leaves out entries the server
//! would take, a higher one stops the upload.

use super::snapshot_source_of_kind;
use super::{AgentStatusSnapshot, AgentStatusSnapshotUploadRequest};
use crate::snapshots::SnapshotSource;
use ottto_protocol::{AgentAccountStatus, AgentStatusPlanObservation};
use std::collections::BTreeSet;

/// `AgentStatusSnapshotsRequest.snapshots`.
const STATUS_ROWS_PER_REQUEST_MAX: usize = 10;
/// Rows share a request up to here, well inside the route's limit.
const STATUS_REQUEST_BYTES_MAX: usize = 768 * 1024;
/// The route takes a body of at most 1 MiB, measured after it is unpacked.
const STATUS_ROUTE_BYTES_MAX: usize = 1024 * 1024;
/// `AgentStatusSnapshot.quota_windows`.
const STATUS_QUOTA_WINDOWS_MAX: usize = 20;
/// `AgentStatusSnapshot.credit_balances`.
const STATUS_CREDIT_BALANCES_MAX: usize = 20;
/// `AgentStatusSnapshot.capabilities`.
const STATUS_CAPABILITIES_MAX: usize = 50;
/// `AgentStatusSnapshot.plan_observations`
/// (`AGENT_STATUS_PLAN_OBSERVATIONS_MAX`).
const STATUS_PLAN_OBSERVATIONS_MAX: usize = 100;
/// `MAX_SOURCE_PLAN_MEMBERS`: the identities one row may name, its own account
/// included. Past it the server leaves out the row's whole plan part.
const STATUS_PLAN_IDENTITIES_MAX: usize = 21;
/// `AgentStatusSnapshot.diagnostics`.
const STATUS_DIAGNOSTICS_MAX: usize = 50;

/// What was left out of one row. Fixed words and counts only; `row` is its
/// place, from 1, among the app's rows of this round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::snapshot_sync) struct StatusCut {
    source: SnapshotSource,
    row: usize,
    field: &'static str,
    kept: usize,
    left_out: usize,
}

impl std::fmt::Display for StatusCut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "agent status cut to server limits: {}: row={}, field={}, kept={}, left_out={}",
            self.source.api_slug(),
            self.row,
            self.field,
            self.kept,
            self.left_out
        )
    }
}

/// Cut each list of the row at `row` to its limit and say what was left out.
/// The first entries stay, in the collector's order; plan readings follow
/// [`cut_plan_readings`].
pub(super) fn cut_to_server_limits(row: usize, status: &mut AgentStatusSnapshot) -> Vec<StatusCut> {
    fn cut<T>(list: &mut Vec<T>, limit: usize) -> (usize, usize) {
        let left_out = list.len().saturating_sub(limit);
        list.truncate(limit);
        (list.len(), left_out)
    }
    let source = snapshot_source_of_kind(&status.source);
    let (identities, readings) =
        cut_plan_readings(status.account.as_ref(), &mut status.plan_observations);
    [
        (
            "quota_windows",
            cut(&mut status.quota_windows, STATUS_QUOTA_WINDOWS_MAX),
        ),
        (
            "credit_balances",
            cut(&mut status.credit_balances, STATUS_CREDIT_BALANCES_MAX),
        ),
        (
            "capabilities",
            cut(&mut status.capabilities, STATUS_CAPABILITIES_MAX),
        ),
        ("plan_identities", identities),
        ("plan_observations", readings),
        (
            "diagnostics",
            cut(&mut status.diagnostics, STATUS_DIAGNOSTICS_MAX),
        ),
    ]
    .into_iter()
    .filter(|(_, (_, left_out))| *left_out > 0)
    .map(|(field, (kept, left_out))| StatusCut {
        source,
        row,
        field,
        kept,
        left_out,
    })
    .collect()
}

/// What the server tells plan identities apart by
/// (`SOURCE_PLAN_PROFILE_IDENTITY_FIELDS`): plan, account, workspace and
/// credential. It hashes a raw id that has no hash. `None` has no account,
/// workspace or credential: the server never joins such a reading to another,
/// so each one counts by itself.
type PlanIdentity = Option<[String; 5]>;

fn plan_identity(
    plan: [&Option<String>; 2],
    account: [&Option<String>; 2],
    organization: [&Option<String>; 2],
    credential: &Option<String>,
    provider: &Option<String>,
) -> PlanIdentity {
    let word = |value: &Option<String>| {
        value
            .clone()
            .filter(|word| !word.trim().is_empty())
            .unwrap_or_default()
    };
    let id = |[hash, raw]: [&Option<String>; 2]| match (word(hash), word(raw)) {
        (hash, _) if !hash.is_empty() => hash,
        (_, raw) if !raw.is_empty() => format!("{}:{raw}", word(provider)),
        _ => String::new(),
    };
    let strong = [id(account), id(organization), word(credential)];
    if strong.iter().all(String::is_empty) {
        return None;
    }
    let [account, organization, credential] = strong;
    Some([
        word(plan[0]),
        word(plan[1]),
        account,
        organization,
        credential,
    ])
}

fn account_identity(account: &AgentAccountStatus) -> PlanIdentity {
    plan_identity(
        [&account.subscription_product, &account.plan_type],
        [&account.account_identifier_hash, &account.account_id],
        [
            &account.organization_identifier_hash,
            &account.organization_id,
        ],
        &account.credential_fingerprint_hash,
        &account.provider,
    )
}

fn reading_identity(reading: &AgentStatusPlanObservation) -> PlanIdentity {
    plan_identity(
        [&reading.subscription_product, &reading.plan_type],
        [&reading.account_identifier_hash, &reading.account_id],
        [
            &reading.organization_identifier_hash,
            &reading.organization_id,
        ],
        &reading.credential_fingerprint_hash,
        if reading.billing_provider.is_some() {
            &reading.billing_provider
        } else {
            &reading.provider
        },
    )
}

/// Cut the plan readings to both limits and give kept and left out identities,
/// then readings. The row's own account always counts as one identity. Whole
/// identities stay or go: the current ones first, then in the collector's
/// order. Of the rest, one reading of each identity stays before a second one
/// of any, so what is left out first is the oldest session of a login that is
/// still named. The order of what stays does not change.
fn cut_plan_readings(
    account: Option<&AgentAccountStatus>,
    readings: &mut Vec<AgentStatusPlanObservation>,
) -> ((usize, usize), (usize, usize)) {
    let own = account.map(account_identity);
    let mut order = (0..readings.len()).collect::<Vec<_>>();
    order.sort_by_key(|&index| readings[index].is_current != Some(true));
    let mut named = own.iter().flatten().cloned().collect::<BTreeSet<_>>();
    let mut identities = usize::from(own.is_some());
    let mut refused = BTreeSet::new();
    let mut left_out_identities = 0;
    let (mut first, mut further) = (Vec::new(), Vec::new());
    for index in order {
        let identity = reading_identity(&readings[index]);
        if let Some(identity) = &identity {
            if refused.contains(identity) {
                continue;
            }
            if named.contains(identity) {
                further.push(index);
                continue;
            }
        }
        if identities == STATUS_PLAN_IDENTITIES_MAX {
            left_out_identities += 1;
            refused.extend(identity);
            continue;
        }
        identities += 1;
        named.extend(identity);
        first.push(index);
    }
    further.sort_unstable();
    let kept = first
        .into_iter()
        .chain(further)
        .take(STATUS_PLAN_OBSERVATIONS_MAX)
        .collect::<BTreeSet<_>>();
    let before = readings.len();
    let mut index = 0;
    readings.retain(|_| {
        index += 1;
        kept.contains(&(index - 1))
    });
    (
        (identities, left_out_identities),
        (readings.len(), before - readings.len()),
    )
}

fn json_bytes(value: &impl serde::Serialize) -> usize {
    serde_json::to_vec(value).map_or(0, |body| body.len())
}

/// The rows of each request: at most [`STATUS_ROWS_PER_REQUEST_MAX`] and
/// [`STATUS_REQUEST_BYTES_MAX`], in order. A larger row goes alone, and one the
/// route would refuse is left out and named: it would hold up the rows after it.
pub(super) fn split_into_requests(
    machine_id: &str,
    rows: Vec<AgentStatusSnapshot>,
) -> (Vec<Vec<AgentStatusSnapshot>>, Vec<StatusCut>) {
    let (mut requests, mut left_out) = (Vec::<Vec<AgentStatusSnapshot>>::new(), Vec::new());
    let without_rows = AgentStatusSnapshotUploadRequest {
        machine_id: machine_id.to_string(),
        snapshots: Vec::new(),
    };
    let around_rows = json_bytes(&without_rows);
    let mut size = 0;
    for (index, row) in rows.into_iter().enumerate() {
        let bytes = json_bytes(&row);
        if around_rows + bytes > STATUS_ROUTE_BYTES_MAX {
            left_out.push(StatusCut {
                source: snapshot_source_of_kind(&row.source),
                row: index + 1,
                field: "row_bytes",
                kept: 0,
                left_out: 1,
            });
            continue;
        }
        match requests.last_mut() {
            Some(request)
                if request.len() < STATUS_ROWS_PER_REQUEST_MAX
                    && size + 1 + bytes <= STATUS_REQUEST_BYTES_MAX =>
            {
                size += 1 + bytes;
                request.push(row);
            }
            _ => {
                size = around_rows + bytes;
                requests.push(vec![row]);
            }
        }
    }
    (requests, left_out)
}

/// What the server says it left out of an accepted upload: how many entries,
/// and their code when it is one this Mac knows. Never the server's own text.
/// The entries name the app only, so a login cannot be told.
pub(super) fn shortened_by_the_server(
    source: SnapshotSource,
    diagnostics: &serde_json::Value,
) -> Option<String> {
    const PLAN_LEFT_OUT: &str = "source_plan_capacity_refused";
    let entries = diagnostics
        .as_array()
        .filter(|entries| !entries.is_empty())?;
    let known = entries.iter().all(|entry| entry["code"] == PLAN_LEFT_OUT);
    Some(format!(
        "agent status shortened by the server: {}: entries={}, code={}",
        source.api_slug(),
        entries.len(),
        if known { PLAN_LEFT_OUT } else { "other" }
    ))
}

#[cfg(test)]
mod tests;
