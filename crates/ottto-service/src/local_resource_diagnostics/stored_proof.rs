//! Observe decisions affected by a stored Claude witness or stored or witness-derived authority quarantine.
//! The placements bit includes witness changes to placement or read scope.
//! Holds measure decisions and held state, not a decision count.

use std::sync::atomic::{AtomicU8, Ordering::Relaxed};

use ottto_protocol::{
    AgentDiagnosticSeverity, AgentStatusDiagnostic, AgentStatusSnapshot, SourceKind,
};
use serde::Serialize;

#[derive(Default, Serialize)]
pub(super) struct Counts {
    placements: u64,
    scope_roots: u64,
    holds: u64,
    witness_families: Option<u64>,
}

const COVERAGE: u8 = 1;
const PLACEMENTS_SEEN: u8 = 2;
const HOLDS_SEEN: u8 = 4;
super::process_static!(fn with_seen: AtomicU8 = AtomicU8::new(0));

fn record(flags: u8, update: impl FnOnce(&mut Counts)) {
    super::pass_outcomes(|pass| {
        update(pass.stored_proof.get_or_insert_with(Counts::default));
    });
    with_seen(|seen| seen.fetch_or(flags, Relaxed));
}

fn add(count: usize, flag: u8, field: fn(&mut Counts) -> &mut u64) {
    if count > 0 {
        record(flag, |counts| {
            let total = field(counts);
            *total = total.saturating_add(count as u64);
        });
    }
}

pub(crate) fn placement() {
    add(1, PLACEMENTS_SEEN, |c| &mut c.placements);
}

pub(crate) fn scope_roots(count: usize) {
    add(count, PLACEMENTS_SEEN, |c| &mut c.scope_roots);
}

pub(crate) fn holds(count: usize) {
    add(count, HOLDS_SEEN, |c| &mut c.holds);
}

pub(crate) fn census(held: u64, witness_families: usize) {
    record(COVERAGE | if held > 0 { HOLDS_SEEN } else { 0 }, |c| {
        c.holds = c.holds.saturating_add(held);
        c.witness_families = Some(witness_families as u64);
    });
}

pub(crate) fn append_to_claude_rows(rows: &mut [AgentStatusSnapshot]) {
    let flags = with_seen(|seen| seen.load(Relaxed));
    if flags & COVERAGE == 0 {
        return;
    }
    for row in rows
        .iter_mut()
        .filter(|row| row.source == SourceKind::ClaudeCode)
    {
        row.diagnostics.push(AgentStatusDiagnostic::source(
            "stored_proof_seen",
            AgentDiagnosticSeverity::Info,
            format!(
                "coverage=1 placements={} holds={}",
                u8::from(flags & PLACEMENTS_SEEN != 0),
                u8::from(flags & HOLDS_SEEN != 0)
            ),
        ));
    }
}

#[cfg(test)]
pub(crate) mod tests;
