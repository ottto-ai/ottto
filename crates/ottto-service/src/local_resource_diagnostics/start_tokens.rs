//! Session-start token counters: Codex prelude facts staged, sealed starts by
//! outcome, Full re-derivations, size sheds and the start-token meter. Each
//! flush writes the nonzero ones as `codex` records (`docs/diagnostics.md`).

use super::traversal_point;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

// Codex prelude facts staged since the last flush: version 1, version 2.
process_static!(fn with_facts: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2]);

/// One staged Codex prelude fact; `sealed` is version 2, a start a later
/// build counted. A rollback below the first build that reads version 2
/// would hold those files, so this sizes that set.
pub(crate) fn codex_start_fact(sealed: bool) {
    with_facts(|counts| saturating_add(&counts[usize::from(sealed)], 1));
}

// Full reads of a start restored from a version 1 fact since the last
// flush: the breakdown kept, the breakdown removed.
process_static!(fn with_restored_v1: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2]);

/// One Full re-derivation of a version-1-restored start: whether today's
/// breakdown was kept (`true`) or removed.
pub(crate) fn codex_start_restored_v1_full_rederived(kept: bool) {
    with_restored_v1(|counts| saturating_add(&counts[usize::from(!kept)], 1));
}

// Full reads of a start this build sealed before, since the last flush: same
// outcome, a different outcome for the same opening, the stored group re-sent
// after a meter failure, a different opening.
process_static!(fn with_rederived: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4]);
const REDERIVED_KEYS: [&str; 4] = ["same", "differs", "meter_reused", "new_generation"];

pub(crate) fn codex_start_rederived(kind: usize) {
    with_rederived(|counts| saturating_add(&counts[kind], 1));
}

// Codex starts sealed since the last flush, by outcome: a token group, then
// each `start_tokens_unavailable` reason by id (1..=9).
process_static!(fn with_sealed: [AtomicU64; 10] = [const { AtomicU64::new(0) }; 10]);
const SEALED_KEYS: [&str; 10] = [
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
    with_sealed(|counts| saturating_add(&counts[outcome.min(9)], 1));
}

// Start-token meter since the last flush: builds, build microseconds, drops,
// held milliseconds, build failures, count failures, panics, out of scope,
// lent at a boundary.
process_static!(fn with_meter: [AtomicU64; 10] = [const { AtomicU64::new(0) }; 10]);
const METER_KEYS: [&str; 11] = [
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
    "alive_high_water",
];

fn saturating_add(count: &AtomicU64, by: u64) {
    let _ = count.try_update(Relaxed, Relaxed, |n| Some(n.saturating_add(by)));
}

fn start_token_meter_add(index: usize, by: u64) {
    with_meter(|counts| saturating_add(&counts[index], by));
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
    with_meter(|counts| std::array::from_fn(|i| counts[i].load(Relaxed)))
}

fn take_counts<const N: usize>(counts: &[AtomicU64; N]) -> [u64; N] {
    std::array::from_fn(|i| counts[i].swap(0, Relaxed))
}

fn emit<const N: usize>(stage: &'static str, keys: [&str; N], counts: [u64; N], keep_zero: bool) {
    if counts == [0; N] {
        return;
    }
    let payload: BTreeMap<_, _> = keys
        .into_iter()
        .zip(counts)
        .filter(|(_, count)| keep_zero || *count != 0)
        .collect();
    traversal_point(stage, "codex", &payload);
}

/// Writes the nonzero counters since the last flush and resets them.
pub(super) fn flush() {
    let facts = with_facts(take_counts);
    emit("codex_start_fact", ["v1", "v2"], facts, true);
    let restored = with_restored_v1(take_counts);
    let stage = "codex_start_restored_v1_full_rederived";
    emit(stage, ["kept", "removed"], restored, true);
    let rederived = with_rederived(take_counts);
    emit("codex_start_rederived", REDERIVED_KEYS, rederived, false);
    let sealed = with_sealed(take_counts);
    emit("codex_start_sealed", SEALED_KEYS, sealed, false);
    let meter = with_meter(take_counts);
    let high_water = crate::start_token_meter::take_high_water() as u64;
    // The high-water gauge follows the ten drained counters in the payload.
    let counts = std::array::from_fn(|i| meter.get(i).copied().unwrap_or(high_water));
    emit("start_token_meter", METER_KEYS, counts, false);
}
