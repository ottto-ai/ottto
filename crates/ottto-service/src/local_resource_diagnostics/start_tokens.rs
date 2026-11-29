//! Session-start token counters: Codex prelude facts staged, sealed starts by
//! outcome, Full re-derivations, size sheds and the start-token meter. Each
//! flush writes the nonzero ones as `codex` records (`docs/diagnostics.md`).

use super::traversal_point;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

// Codex prelude facts staged since the last flush: version 1, version 2.
process_static!(fn with_codex_start_fact: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2]);

/// One staged Codex prelude fact; `sealed` is version 2, a start a later
/// build counted. A rollback below the first build that reads version 2
/// would hold those files, so this sizes that set.
pub(crate) fn codex_start_fact(sealed: bool) {
    with_codex_start_fact(|counts| {
        let _ =
            counts[usize::from(sealed)].try_update(Relaxed, Relaxed, |n| Some(n.saturating_add(1)));
    });
}

// Full reads of a start restored from a version 1 fact since the last
// flush: the breakdown kept, the breakdown removed.
process_static!(fn with_codex_start_restored_v1: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2]);

/// One Full re-derivation of a version-1-restored start: whether today's
/// breakdown was kept (`true`) or removed.
pub(crate) fn codex_start_restored_v1_full_rederived(kept: bool) {
    with_codex_start_restored_v1(|counts| {
        let _ =
            counts[usize::from(!kept)].try_update(Relaxed, Relaxed, |n| Some(n.saturating_add(1)));
    });
}

// Full reads of a start this build sealed before, since the last flush: same
// outcome, a different outcome for the same opening, the stored group re-sent
// after a meter failure, a different opening.
process_static!(fn with_codex_start_rederived: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4]);
const CODEX_START_REDERIVED_KEYS: [&str; 4] = ["same", "differs", "meter_reused", "new_generation"];

pub(crate) fn codex_start_rederived(kind: usize) {
    with_codex_start_rederived(|counts| {
        let _ = counts[kind].try_update(Relaxed, Relaxed, |n| Some(n.saturating_add(1)));
    });
}

// Codex starts sealed since the last flush, by outcome: a token group, then
// each `start_tokens_unavailable` reason by id (1..=9).
process_static!(fn with_codex_start_sealed: [AtomicU64; 10] = [const { AtomicU64::new(0) }; 10]);
const CODEX_START_SEALED_KEYS: [&str; 10] = [
    "group",
    "not_fresh_start",
    "counted_before_update",
    "request1_unproven",
    "meter_unavailable",
    "provider_not_supported",
    "originator_gated",
    "model_not_supported",
    "system_mismatch",
    "input_not_supported",
];

/// One sealed start: 0 a group, else the reason id.
pub(crate) fn codex_start_sealed(outcome: usize) {
    with_codex_start_sealed(|counts| {
        let _ = counts[outcome.min(9)].try_update(Relaxed, Relaxed, |n| Some(n.saturating_add(1)));
    });
}

// Start-token meter since the last flush: builds, build microseconds, drops,
// held milliseconds, build failures, count failures, panics, out of scope,
// lent at a boundary.
process_static!(fn with_start_token_meter: [AtomicU64; 10] = [const { AtomicU64::new(0) }; 10]);
const START_TOKEN_METER_KEYS: [&str; 10] = [
    "builds",
    "build_us",
    "drops",
    "held_ms",
    "build_failed",
    "count_failed",
    "panicked",
    "out_of_scope",
    "lent_at_boundary",
    "alive_at_boundary",
];

fn start_token_meter_add(index: usize, by: u64) {
    with_start_token_meter(|counts| {
        let _ = counts[index].try_update(Relaxed, Relaxed, |n| Some(n.saturating_add(by)));
    });
}

// Bodies whose session-start token group or reason was shed at the item
// size preflight, since the last flush.
process_static!(fn with_codex_start_tokens_shed: AtomicU64 = AtomicU64::new(0));

pub(crate) fn codex_start_tokens_shed(bodies: u64) {
    with_codex_start_tokens_shed(|count| {
        let _ = count.try_update(Relaxed, Relaxed, |n| Some(n.saturating_add(bodies)));
    });
}

/// One meter built on a scan page, and how long the build took.
pub(crate) fn start_token_meter_built(took: std::time::Duration) {
    start_token_meter_add(0, 1);
    start_token_meter_add(1, u64::try_from(took.as_micros()).unwrap_or(u64::MAX));
}

/// One meter dropped, and how long it was held.
pub(crate) fn start_token_meter_dropped(held: std::time::Duration) {
    start_token_meter_add(2, 1);
    start_token_meter_add(3, u64::try_from(held.as_millis()).unwrap_or(u64::MAX));
}

pub(crate) fn start_token_meter_event(event: crate::start_token_meter::MeterEvent) {
    use crate::start_token_meter::MeterEvent;
    start_token_meter_add(
        match event {
            MeterEvent::BuildFailed => 4,
            MeterEvent::CountFailed => 5,
            MeterEvent::Panicked => 6,
            MeterEvent::OutOfScope => 7,
            MeterEvent::LentAtBoundary => 8,
            MeterEvent::AliveAtBoundary => 9,
        },
        1,
    );
}

#[cfg(test)]
pub(crate) fn start_token_meter_counts_for_test() -> [u64; 10] {
    with_start_token_meter(|counts| std::array::from_fn(|i| counts[i].load(Relaxed)))
}

/// Writes the nonzero counters since the last flush and resets them.
pub(super) fn flush() {
    let facts: [u64; 2] =
        with_codex_start_fact(|counts| std::array::from_fn(|i| counts[i].swap(0, Relaxed)));
    if facts != [0, 0] {
        traversal_point(
            "codex_start_fact",
            "codex",
            &BTreeMap::from([("v1", facts[0]), ("v2", facts[1])]),
        );
    }
    let rederived: [u64; 2] =
        with_codex_start_restored_v1(|counts| std::array::from_fn(|i| counts[i].swap(0, Relaxed)));
    if rederived != [0, 0] {
        traversal_point(
            "codex_start_restored_v1_full_rederived",
            "codex",
            &BTreeMap::from([("kept", rederived[0]), ("removed", rederived[1])]),
        );
    }
    let rederived: [u64; 4] =
        with_codex_start_rederived(|counts| std::array::from_fn(|i| counts[i].swap(0, Relaxed)));
    if rederived != [0; 4] {
        let counts: BTreeMap<&str, u64> = CODEX_START_REDERIVED_KEYS
            .into_iter()
            .zip(rederived)
            .filter(|(_, count)| *count != 0)
            .collect();
        traversal_point("codex_start_rederived", "codex", &counts);
    }
    let sealed: [u64; 10] =
        with_codex_start_sealed(|counts| std::array::from_fn(|i| counts[i].swap(0, Relaxed)));
    if sealed != [0; 10] {
        let counts: BTreeMap<&str, u64> = CODEX_START_SEALED_KEYS
            .into_iter()
            .zip(sealed)
            .filter(|(_, count)| *count != 0)
            .collect();
        traversal_point("codex_start_sealed", "codex", &counts);
    }
    let meter: [u64; 10] =
        with_start_token_meter(|counts| std::array::from_fn(|i| counts[i].swap(0, Relaxed)));
    let high_water = crate::start_token_meter::take_high_water() as u64;
    let shed = with_codex_start_tokens_shed(|count| count.swap(0, Relaxed));
    if shed != 0 {
        traversal_point(
            "codex_start_tokens_shed",
            "codex",
            &BTreeMap::from([("bodies", shed)]),
        );
    }
    if meter != [0; 10] || high_water != 0 {
        let mut counts: BTreeMap<&str, u64> = START_TOKEN_METER_KEYS
            .into_iter()
            .zip(meter)
            .filter(|(_, count)| *count != 0)
            .collect();
        if high_water != 0 {
            counts.insert("alive_high_water", high_water);
        }
        traversal_point("start_token_meter", "codex", &counts);
    }
}
