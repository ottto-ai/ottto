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
// outcome, a different outcome for the same opening, a meter failure on the
// same opening, a different opening.
process_static!(fn with_rederived: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4]);
const REDERIVED_KEYS: [&str; 4] = [
    "same",
    "differs",
    "meter_failed_same_proof",
    "new_generation",
];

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
// lent at a boundary, alive at a boundary, pieces over the merge bound,
// merge scratch the allocator refused, texts over the whole-text bound.
process_static!(fn with_meter: [AtomicU64; 13] = [const { AtomicU64::new(0) }; 13]);
const METER_KEYS: [&str; 15] = [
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
    "piece_over_bound",
    "alloc_failed",
    "text_over_bound",
    "alive_high_water",
    "longest_piece_bytes",
];

// The longest pre-tokenizer piece a count saw since the last flush, in bytes
// (a refused piece included): how close real starts come to the merge bound.
process_static!(fn with_longest_piece: AtomicU64 = AtomicU64::new(0));

/// One count's longest piece, in bytes.
pub(crate) fn start_token_meter_longest_piece(bytes: usize) {
    with_longest_piece(|longest| {
        longest.fetch_max(u64::try_from(bytes).unwrap_or(u64::MAX), Relaxed);
    });
}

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
            MeterEvent::PieceOverBound => 10,
            MeterEvent::AllocFailed => 11,
            MeterEvent::TextOverBound => 12,
        },
        1,
    );
}

#[cfg(test)]
pub(crate) fn start_token_meter_counts_for_test() -> [u64; 13] {
    with_meter(|counts| std::array::from_fn(|i| counts[i].load(Relaxed)))
}

#[cfg(test)]
pub(crate) fn start_token_meter_longest_piece_for_test() -> u64 {
    with_longest_piece(|longest| longest.load(Relaxed))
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

/// One locked worker pass per process. Sum builds by UTC date across workers.
pub(crate) fn report_composition_meter(at: &str, source: &str) {
    crate::start_token_meter::assert_no_meter("composition pass end");
    let [builds, us, drops, held, failed, overflow, panics, outside, lent, alive, over, alloc, long] =
        with_meter(take_counts);
    let peak = crate::start_token_meter::take_high_water();
    let ms = us as f64 / 1000.0;
    eprintln!(
        "context_composition_meter at={at} source={source} builds={builds} build_ms={ms:.3} drops={drops} build_failed={failed} alive_high_water={peak} lent_at_boundary={lent} alive_at_boundary={alive} held_ms={held} count_failed={overflow} panicked={panics} out_of_scope={outside} piece_over_bound={over} alloc_failed={alloc} text_over_bound={long}"
    );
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
    let longest_piece = with_longest_piece(|longest| longest.swap(0, Relaxed));
    let mut counts = [0; 15];
    counts[..13].copy_from_slice(&meter);
    counts[13] = high_water;
    counts[14] = longest_piece;
    emit("start_token_meter", METER_KEYS, counts, false);
}

#[cfg(test)]
mod tests {
    /// The longest piece alone emits a `start_token_meter` record, and the
    /// flush resets it.
    #[test]
    fn the_longest_piece_alone_is_flushed_once() {
        let ((), records) = crate::local_resource_diagnostics::capture(|| {
            super::start_token_meter_longest_piece(42);
            super::flush();
            super::flush();
        });
        let meter: Vec<_> = records
            .iter()
            .filter(|record| record["stage"] == "start_token_meter")
            .collect();
        assert_eq!(meter.len(), 1, "{records:?}");
        assert_eq!(
            meter[0]["counts"],
            serde_json::json!({ "longest_piece_bytes": 42 })
        );
    }
}
