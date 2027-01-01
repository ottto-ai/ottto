//! Context sizes around each compaction, for the snapshot upload and the
//! local Sessions list.
//!
//! `SnapshotCompactionEvent` rides `SnapshotItem.compaction_events`, one entry
//! per entry of `compaction_timestamps` with `at` byte-identical to it. Sizes
//! are prompt sizes in the same measure as first/peak/last (Codex: inclusive
//! `input_tokens`), never billed tokens. `before` is the last owned non-zero
//! request before the compaction; `after` is the first counted non-zero
//! request after it and stays absent until one is seen.
//!
//! The list is additive evidence only. It is deliberately outside the
//! `context_posture` component, the content hash and the body witness, so it
//! never re-mints session identity and needs no parser or scan identity bump.
//!
//! Codex builds its list at finish from sizes noted during the parse. Claude
//! Code builds it only in the ownership fold (`claude_compaction_events`),
//! from the same owned boundaries and requests as the session's
//! first/peak/last, so a copied request is never a size.
//!
//! Counted request positions ride the same paths: a counted request is one of
//! the session's own requests with a size above 0 (Claude: with a request id;
//! Codex: admitted). `request_index` is how many came before a compaction, so
//! its `before` is counted request number `request_index`;
//! `context_request_count` is the session total, and the opening block's
//! `request_10/20/50_context_tokens` are the sizes at those positions. All are
//! absent when not proven, and stay outside every digest like the sizes.

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use serde::Serialize;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use crate::snapshots::{
    ClaudeCompactionKind, ClaudeCompactionObservation, ClaudeTranscriptUsageOccurrence,
    MAX_COMPACTION_TIMESTAMPS,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SnapshotCompactionEvent {
    pub at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<u64>,
    /// Counted requests before this compaction, at least 1. Absent before
    /// the first one and wherever `before` is not proven to be the last one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_index: Option<u64>,
    /// Closed Claude Code values: `auto`, `manual`, `idle` or `manual_after_break`.
    /// `idle` means Claude Code reused a summary written while the user was away.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trigger: Option<String>,
}

crate::heap_layout_bound::fields!(SnapshotCompactionEvent; at, before, after, request_index, trigger);

/// The counted requests of one transcript so far and the sizes at counted
/// positions 10, 20 and 50. `None` beside it means unknown, never zero: a
/// count only exists when the whole owned prefix was counted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(in crate::snapshots) struct CountedRequests {
    count: u64,
    /// Codex: the posture's last size is the last counted request's, so a
    /// marker's `before` is counted request number `count`.
    pub(in crate::snapshots) aligned: bool,
    request_10: Option<NonZeroU64>,
    request_20: Option<NonZeroU64>,
    request_50: Option<NonZeroU64>,
}
crate::durable_tail_codec::durable_struct!(CountedRequests {
    N count: u64,
    N aligned: bool,
    N request_10: Option<NonZeroU64>,
    N request_20: Option<NonZeroU64>,
    N request_50: Option<NonZeroU64>,
});
crate::heap_layout_bound::no_heap!(true; CountedRequests { count, aligned, request_10, request_20, request_50 });

impl CountedRequests {
    /// One counted request of `context_tokens`; a zero size is not one. An
    /// exhausted count becomes unknown.
    pub(in crate::snapshots) fn note(counted: &mut Option<Self>, context_tokens: u64) {
        let (Some(curve), Some(size)) = (counted.as_mut(), NonZeroU64::new(context_tokens)) else {
            return;
        };
        let Some(count) = curve.count.checked_add(1) else {
            *counted = None;
            return;
        };
        curve.count = count;
        match count {
            10 => curve.request_10 = Some(size),
            20 => curve.request_20 = Some(size),
            50 => curve.request_50 = Some(size),
            _ => {}
        }
    }

    pub(in crate::snapshots) fn count(&self) -> u64 {
        self.count
    }

    /// The index a marker noted now takes: the count, when aligned and not 0.
    pub(in crate::snapshots) fn marker_index(&self) -> Option<NonZeroU64> {
        NonZeroU64::new(self.count).filter(|_| self.aligned)
    }

    /// Sizes at counted positions 10, 20 and 50; unreached ones are `None`.
    pub(in crate::snapshots) fn sizes(&self) -> [Option<u64>; 3] {
        [self.request_10, self.request_20, self.request_50].map(|size| size.map(NonZeroU64::get))
    }
}

/// The opening's sizes at counted positions 10, 20 and 50, each borrowed
/// with `$borrow` (`&` or `&mut`).
macro_rules! counted_start_sizes {
    ($start:expr; $($borrow:tt)+) => {
        [
            $($borrow)+ $start.counted_request_10_context_tokens,
            $($borrow)+ $start.counted_request_20_context_tokens,
            $($borrow)+ $start.counted_request_50_context_tokens,
        ]
    };
}

/// Display fields shed together: active time, the request count, each event's
/// index and the opening's sizes, each borrowed with `$borrow` (`&` or
/// `&mut`, with the matching `iter`/`as_deref` accessors). The one list both
/// the presence check and the clear walk.
macro_rules! counted_request_leaves {
    ($item:expr; $iter:ident, $as_deref:ident; $($borrow:tt)+) => {
        std::iter::once($($borrow)+ $item.context_request_count)
            .chain(std::iter::once($($borrow)+ $item.active_seconds))
            .chain(
                $item
                    .compaction_events
                    .$iter()
                    .map(|event| $($borrow)+ event.request_index),
            )
            .chain(
                $item
                    .session_start
                    .$as_deref()
                    .into_iter()
                    .flat_map(|start| counted_start_sizes!(start; $($borrow)+)),
            )
    };
}

/// Drop every counted request position from `item`: display data outside
/// every digest, cleared wherever a body meets a size ceiling or composes
/// more than one request axis. Returns whether anything was present.
pub(crate) fn clear_counted_request_positions(item: &mut crate::snapshots::SnapshotItem) -> bool {
    counted_request_leaves!(item; iter_mut, as_deref_mut; &mut)
        .fold(false, |present, leaf| leaf.take().is_some() | present)
}

/// Whether `item` carries any counted request position.
pub(crate) fn has_counted_request_positions(item: &crate::snapshots::SnapshotItem) -> bool {
    counted_request_leaves!(item; iter, as_deref; &).any(Option::is_some)
}

/// Drop only the opening's sizes at counted positions.
pub(in crate::snapshots) fn clear_counted_start_sizes(
    start: &mut crate::snapshots::SnapshotSessionStart,
) {
    for size in counted_start_sizes!(start; &mut) {
        *size = None;
    }
}

/// The same set and order `bounded_compaction_timestamps` yields for the
/// events' `at` values: sorted by `at`, one event per distinct `at` (the first
/// in parse order wins), newest `MAX_COMPACTION_TIMESTAMPS` kept.
pub(crate) fn bounded_compaction_events(
    mut events: Vec<SnapshotCompactionEvent>,
) -> Vec<SnapshotCompactionEvent> {
    // Stable sort, so equal timestamps keep parse order for the dedup below.
    events.sort_by(|left, right| left.at.cmp(&right.at));
    events.dedup_by(|later, earlier| later.at == earlier.at);
    if events.len() > MAX_COMPACTION_TIMESTAMPS {
        events.split_off(events.len() - MAX_COMPACTION_TIMESTAMPS)
    } else {
        events
    }
}

/// A `/compact` at least an hour after the latest reply re-reads the whole
/// conversation because the one-hour prompt cache has expired.
const CLAUDE_COMPACTION_BREAK_SECONDS: i64 = 60 * 60;

/// Trigger observed on a Claude Code `compact_boundary`. A precomputed
/// summary maps to `Idle`; otherwise unknown markers stay `None`. Never uploaded
/// except where the upload contract already carries it (the closed string
/// from `wire`); persisted only in the local durable-tail store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::snapshots) enum ClaudeCompactionTrigger {
    Auto,
    Manual,
    Idle,
}
crate::durable_tail_codec::durable_enum!(ClaudeCompactionTrigger {
    0 => Auto,
    1 => Manual,
    2 => Idle,
});

impl ClaudeCompactionTrigger {
    pub(in crate::snapshots) fn from_marker(value: Option<&str>) -> Option<Self> {
        match value? {
            "auto" => Some(Self::Auto),
            "manual" => Some(Self::Manual),
            "idle" => Some(Self::Idle),
            _ => None,
        }
    }

    fn wire(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Manual => "manual",
            Self::Idle => "idle",
        }
    }
}

crate::heap_layout_bound::no_heap!(true; ClaudeCompactionTrigger);

/// Sizes and trigger for exactly the events `claude_compaction_summary`
/// lists for the same `owned_observations`: every boundary plus every legacy
/// summary the pairing step leaves unpaired, each with a timestamp, bounded like
/// `bounded_compaction_timestamps`, so `at` matches `compaction_timestamps`
/// entry for entry. `own_requests` are the owned requests behind the item's
/// first/peak/last, in any order; only requests with a request id have one.
/// - `before`: prompt size of the last owned request with a request id before
///   the compaction. Responses without a request id are skipped, so this can
///   come from an earlier request than the true last one (usually smaller).
///   NULL when there is none. Exactly: the owned non-zero request with the
///   largest sequence below the boundary's `response_count_before`.
/// - `after`: prompt size of the first owned request with a request id after
///   the compaction. Responses without a request id are skipped, so this can
///   come from a later request (usually larger). NULL until seen. Exactly:
///   the owned non-zero request with the smallest sequence at or above it.
///
/// `paired` is `paired_claude_legacy_compactions(owned_observations)`, the
/// set the summary already built, so the fold pairs once. One pass over the
/// observations and one over the requests; everything this builds is bounded
/// by the (at most 64) events, never by the marker or request count, and an
/// item without an owned boundary does no request work. Called only by the
/// fold's posture writers through `set_claude_compaction_scalars`, never by
/// `finish()`. Also returns how many of these events sit next to an id-less
/// response (local counters only), and the count of non-zero `own_requests`.
/// `request_index` is that count below the event's cut, absent when 0.
pub(in crate::snapshots) fn claude_compaction_events<'a>(
    owned_observations: &[ClaudeCompactionObservation],
    paired: &BTreeSet<usize>,
    own_requests: impl Iterator<Item = &'a ClaudeTranscriptUsageOccurrence>,
) -> (Vec<SnapshotCompactionEvent>, ClaudeIdLessNeighbours, u64) {
    let mut candidates = NewestDistinctAt::default();
    for (index, observation) in owned_observations.iter().enumerate() {
        if observation.kind == ClaudeCompactionKind::CurrentBoundary || !paired.contains(&index) {
            if let Some(at) = observation.timestamp.as_deref() {
                candidates.note(at, observation);
            }
        }
    }
    let candidates = candidates.entries;
    if candidates.is_empty() {
        let counted = own_requests
            .filter(|request| request.effective_input_context > 0)
            .count() as u64;
        return (Vec::new(), ClaudeIdLessNeighbours::default(), counted);
    }
    let mut id_less = ClaudeIdLessNeighbours::default();
    let mut last_manual_cut = 0;
    for (_, observation) in &candidates {
        id_less.before += u64::from(observation.id_less_before);
        id_less.after += u64::from(observation.id_less_after);
        if observation.trigger == Some(ClaudeCompactionTrigger::Manual) {
            last_manual_cut = last_manual_cut.max(observation.response_count_before);
        }
    }

    // Cut points between requests, ascending. Gap `g` holds the requests with
    // `cuts[g - 1] <= sequence < cuts[g]`; gap 0 is before the first cut.
    let mut cuts = candidates
        .iter()
        .map(|(_, observation)| observation.response_count_before)
        .collect::<Vec<_>>();
    cuts.sort_unstable();
    cuts.dedup();
    debug_assert!(candidates.len() <= MAX_COMPACTION_TIMESTAMPS);
    debug_assert!(cuts.len() <= MAX_COMPACTION_TIMESTAMPS);
    let mut gaps = vec![ClaudeRequestGap::default(); cuts.len() + 1];
    for request in own_requests {
        if request.effective_input_context == 0 {
            continue;
        }
        let gap = &mut gaps[cuts.partition_point(|cut| *cut <= request.sequence)];
        gap.counted += 1;
        if request.sequence < last_manual_cut {
            gap.latest_at = gap
                .latest_at
                .max(request.timestamp.as_deref().and_then(parse_rfc3339));
        }
        if !matches!(gap.last, Some((sequence, _)) if sequence >= request.sequence) {
            gap.last = Some((request.sequence, request.effective_input_context));
        }
        if !matches!(gap.first, Some((sequence, _)) if sequence <= request.sequence) {
            gap.first = Some((request.sequence, request.effective_input_context));
        }
    }
    // before[k]: the last request by sequence, count and max timestamp through
    // gap k; after[k]: the first request by sequence in gap k + 1 or later.
    let mut before = Vec::with_capacity(cuts.len());
    let (mut latest, mut counted, mut latest_at) = (None, 0_u64, None);
    for gap in &gaps[..cuts.len()] {
        latest = gap.last.or(latest);
        counted += gap.counted;
        latest_at = latest_at.max(gap.latest_at);
        before.push((latest, counted, latest_at));
    }
    let total = counted + gaps[cuts.len()].counted;
    let mut after = vec![None; cuts.len()];
    let mut earliest = None;
    for (index, gap) in gaps.iter().enumerate().skip(1).rev() {
        earliest = gap.first.or(earliest);
        after[index - 1] = earliest;
    }

    let events = candidates
        .into_iter()
        .map(|(at, observation)| {
            let cut = cuts.partition_point(|cut| *cut < observation.response_count_before);
            let (before, counted, latest_at) = before[cut];
            SnapshotCompactionEvent {
                at: at.to_string(),
                before: before.map(|(_, context)| context),
                after: after[cut].map(|(_, context)| context),
                request_index: (counted > 0).then_some(counted),
                trigger: claude_wire_trigger(observation.trigger, latest_at, at).map(str::to_owned),
            }
        })
        .collect();
    (events, id_less, total)
}

/// Shipped Claude compactions whose response just before (or just after) had
/// no request id. That response is never a size, so `before` came from an
/// earlier request (or `after` from a later one). Local log counters only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(in crate::snapshots) struct ClaudeIdLessNeighbours {
    pub(in crate::snapshots) before: u64,
    pub(in crate::snapshots) after: u64,
}

/// The newest `MAX_COMPACTION_TIMESTAMPS` distinct `at` values seen so far,
/// sorted by the string order of `bounded_compaction_timestamps`, each with
/// the first entry in input order that carried it. Equal to collecting every
/// entry, stable-sorting by `at`, deduplicating and keeping the newest,
/// but length and capacity never pass that limit: once full, the cutoff (the oldest
/// kept `at`) only rises, so a rejected or evicted `at` can never come back
/// and a kept one has been kept since its first entry. The 5a Codex sizes use
/// the same rule.
#[derive(Debug)]
struct NewestDistinctAt<'a, T> {
    entries: Vec<(&'a str, T)>,
}

impl<T> Default for NewestDistinctAt<'_, T> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
        }
    }
}

impl<'a, T> NewestDistinctAt<'a, T> {
    fn note(&mut self, at: &'a str, value: T) {
        let Err(mut index) = self.entries.binary_search_by(|(kept, _)| (*kept).cmp(at)) else {
            return;
        };
        if self.entries.len() == MAX_COMPACTION_TIMESTAMPS {
            if index == 0 {
                return;
            }
            self.entries.remove(0);
            index -= 1;
        }
        if self.entries.len() == self.entries.capacity() {
            let target = (self.entries.capacity() * 2).clamp(4, MAX_COMPACTION_TIMESTAMPS);
            self.entries.reserve_exact(target - self.entries.len());
        }
        self.entries.insert(index, (at, value));
    }
}

/// Counted owned requests in one gap: the first and last by sequence, the
/// count, and the latest timestamp for the break rule.
#[derive(Debug, Clone, Copy, Default)]
struct ClaudeRequestGap {
    last: Option<(u64, u64)>,
    first: Option<(u64, u64)>,
    counted: u64,
    latest_at: Option<OffsetDateTime>,
}

fn claude_wire_trigger(
    trigger: Option<ClaudeCompactionTrigger>,
    last_request_at: Option<OffsetDateTime>,
    at: &str,
) -> Option<&'static str> {
    match trigger? {
        ClaudeCompactionTrigger::Manual if follows_break(last_request_at, at) => {
            Some("manual_after_break")
        }
        trigger => Some(trigger.wire()),
    }
}

fn parse_rfc3339(value: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(value, &Rfc3339).ok()
}

fn follows_break(last_request_at: Option<OffsetDateTime>, compaction_at: &str) -> bool {
    last_request_at
        .zip(parse_rfc3339(compaction_at))
        .is_some_and(|(last, compaction)| {
            (compaction - last).whole_seconds() >= CLAUDE_COMPACTION_BREAK_SECONDS
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CodexCompactionSize {
    before: Option<NonZeroU64>,
    after: Option<NonZeroU64>,
    /// Stored in the Codex trailer (revision 2), never in these entry bytes.
    request_index: Option<NonZeroU64>,
}
crate::durable_tail_codec::durable_struct!(CodexCompactionSize {
    N before: Option<NonZeroU64>,
    N after: Option<NonZeroU64>,
    I request_index: Option<NonZeroU64>,
});

/// Sizes for the newest distinct Codex marker timestamps, sorted by the same
/// string order as `bounded_compaction_timestamps`. Pruned during parsing:
/// both length and vector capacity stay at most `MAX_COMPACTION_TIMESTAMPS`.
/// The existing count and timestamp accumulator are independent and unchanged.
#[derive(Debug, Clone, Default)]
pub(in crate::snapshots) struct CodexCompactionSizes {
    entries: Vec<(String, CodexCompactionSize)>,
    pending_after: bool,
}
crate::durable_tail_codec::durable_struct!(CodexCompactionSizes {
    N entries: Vec<(String, CodexCompactionSize)>,
    N pending_after: bool,
});

impl CodexCompactionSizes {
    /// Keep the first marker at each timestamp. Once a timestamp falls below
    /// the cutoff of the newest kept ones it can never return: that cutoff only increases.
    pub(in crate::snapshots) fn note_marker(
        &mut self,
        at: &str,
        before: Option<u64>,
        request_index: Option<NonZeroU64>,
    ) {
        let Err(mut index) = self
            .entries
            .binary_search_by(|(timestamp, _)| timestamp.as_str().cmp(at))
        else {
            return;
        };
        if self.entries.len() == MAX_COMPACTION_TIMESTAMPS {
            if index == 0 {
                return;
            }
            self.entries.remove(0);
            index -= 1;
        }
        if self.entries.len() == self.entries.capacity() {
            // Cloning retained state can leave an odd capacity. Plain Vec
            // growth could then overshoot the cap even though length cannot.
            let target = (self.entries.capacity() * 2).clamp(4, MAX_COMPACTION_TIMESTAMPS);
            self.entries.reserve_exact(target - self.entries.len());
        }
        self.entries.insert(
            index,
            (
                at.to_owned(),
                CodexCompactionSize {
                    before: before.and_then(NonZeroU64::new),
                    after: None,
                    request_index,
                },
            ),
        );
        self.pending_after = true;
    }

    /// Every retained marker still waiting takes the next counted non-zero
    /// request. Timestamp order need not be parse order, so check every entry
    /// (at most `MAX_COMPACTION_TIMESTAMPS`), only when a marker has been admitted since the last fill.
    pub(in crate::snapshots) fn note_counted_request(&mut self, context_tokens: u64) {
        if !self.pending_after {
            return;
        }
        let Some(context_tokens) = NonZeroU64::new(context_tokens) else {
            return;
        };
        for (_, entry) in &mut self.entries {
            entry.after.get_or_insert(context_tokens);
        }
        self.pending_after = false;
    }

    /// Already sorted, distinct and bounded: allocate only the surviving
    /// events, moving their keys rather than cloning the timestamp accumulator.
    pub(in crate::snapshots) fn into_events(self) -> Vec<SnapshotCompactionEvent> {
        self.entries
            .into_iter()
            .map(|(at, size)| SnapshotCompactionEvent {
                at,
                before: size.before.map(NonZeroU64::get),
                after: size.after.map(NonZeroU64::get),
                request_index: size.request_index.map(NonZeroU64::get),
                trigger: None,
            })
            .collect()
    }

    /// Each kept marker's request index, in entry order (the Codex trailer).
    pub(in crate::snapshots) fn request_indices(&self) -> Vec<Option<NonZeroU64>> {
        self.entries
            .iter()
            .map(|(_, size)| size.request_index)
            .collect()
    }

    /// Restore `request_indices` output; another length is corrupt.
    pub(in crate::snapshots) fn restore_request_indices(
        &mut self,
        indices: Vec<Option<NonZeroU64>>,
    ) -> Result<(), crate::durable_tail_codec::Corrupt> {
        if indices.len() != self.entries.len() {
            return Err(crate::durable_tail_codec::Corrupt);
        }
        for ((_, size), index) in self.entries.iter_mut().zip(indices) {
            size.request_index = index;
        }
        Ok(())
    }

    /// A saved state can hold more entries than this version keeps: drop the
    /// oldest. Call it after `restore_request_indices`, which needs them all.
    pub(in crate::snapshots) fn keep_newest(&mut self) {
        let excess = self.entries.len().saturating_sub(MAX_COMPACTION_TIMESTAMPS);
        if excess > 0 {
            self.entries = self.entries.split_off(excess);
        }
    }

    /// A state with one full entry per timestamp, of any length.
    #[cfg(test)]
    pub(in crate::snapshots) fn of_any_length_for_test(at: &[String]) -> Self {
        let size = |index: usize| NonZeroU64::new(index as u64 + 1);
        Self {
            entries: at
                .iter()
                .enumerate()
                .map(|(index, at)| {
                    let size = CodexCompactionSize {
                        before: size(1_000 + index),
                        after: size(index),
                        request_index: size(index),
                    };
                    (at.clone(), size)
                })
                .collect(),
            pending_after: false,
        }
    }
}

impl crate::heap_layout_bound::HeapLayoutBound for CodexCompactionSizes {
    const STABLE_HEAP: bool = true;
    fn heap_bound(&self, c: &mut crate::heap_layout_bound::Counter) -> Option<()> {
        c.add(
            self.entries
                .capacity()
                .checked_mul(std::mem::size_of::<(String, CodexCompactionSize)>())?,
        )?;
        for (at, _) in &self.entries {
            c.add(at.capacity())?;
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshots::{
        bounded_compaction_timestamps, claude_compaction_summary,
        local_context_points::{LocalContextPoints, LOCAL_CONTEXT_POINT_ORDER_WINDOW},
        paired_claude_legacy_compactions,
    };
    use std::collections::BTreeMap;

    fn at(index: usize) -> String {
        format!("2026-10-21T10:{:02}:{:02}Z", index / 60, index % 60)
    }

    /// Collect every candidate, stable-sort by `at`, dedup and keep the newest
    /// ones. Scan the counted requests directly for each event's latest time.
    fn round_two_claude_compaction_events<'a>(
        owned_observations: &[ClaudeCompactionObservation],
        own_requests: impl Iterator<Item = &'a ClaudeTranscriptUsageOccurrence>,
    ) -> (Vec<SnapshotCompactionEvent>, ClaudeIdLessNeighbours) {
        let paired = paired_claude_legacy_compactions(owned_observations);
        let mut candidates = owned_observations
            .iter()
            .enumerate()
            .filter(|(index, observation)| {
                observation.kind == ClaudeCompactionKind::CurrentBoundary || !paired.contains(index)
            })
            .filter_map(|(_, observation)| Some((observation.timestamp.as_deref()?, observation)))
            .collect::<Vec<_>>();
        if candidates.is_empty() {
            return (Vec::new(), ClaudeIdLessNeighbours::default());
        }
        candidates.sort_by(|left, right| left.0.cmp(right.0));
        candidates.dedup_by(|later, earlier| later.0 == earlier.0);
        if candidates.len() > MAX_COMPACTION_TIMESTAMPS {
            candidates = candidates.split_off(candidates.len() - MAX_COMPACTION_TIMESTAMPS);
        }
        let mut id_less = ClaudeIdLessNeighbours::default();
        for (_, observation) in &candidates {
            id_less.before += u64::from(observation.id_less_before);
            id_less.after += u64::from(observation.id_less_after);
        }
        let cuts = candidates
            .iter()
            .map(|(_, observation)| observation.response_count_before)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let own_counted_requests = own_requests
            .filter(|request| request.effective_input_context > 0)
            .collect::<Vec<_>>();
        let mut gaps = vec![ClaudeRequestGap::default(); cuts.len() + 1];
        for request in &own_counted_requests {
            let gap = &mut gaps[cuts.partition_point(|cut| *cut <= request.sequence)];
            if !matches!(gap.last, Some((sequence, _)) if sequence >= request.sequence) {
                gap.last = Some((request.sequence, request.effective_input_context));
            }
            if !matches!(gap.first, Some((sequence, _)) if sequence <= request.sequence) {
                gap.first = Some((request.sequence, request.effective_input_context));
            }
        }
        let mut before = Vec::new();
        let mut latest = None;
        for gap in &gaps[..cuts.len()] {
            latest = gap.last.or(latest);
            before.push(latest);
        }
        let mut after = vec![None; cuts.len()];
        let mut earliest = None;
        for (index, gap) in gaps.iter().enumerate().skip(1).rev() {
            earliest = gap.first.or(earliest);
            after[index - 1] = earliest;
        }
        let events = candidates
            .into_iter()
            .map(|(at, observation)| {
                let cut = cuts.partition_point(|cut| *cut < observation.response_count_before);
                let latest_at = own_counted_requests
                    .iter()
                    .filter(|request| request.sequence < observation.response_count_before)
                    .filter_map(|request| request.timestamp.as_deref().and_then(parse_rfc3339))
                    .max();
                SnapshotCompactionEvent {
                    at: at.to_string(),
                    before: before[cut].map(|(_, context)| context),
                    after: after[cut].map(|(_, context)| context),
                    request_index: None,
                    trigger: claude_wire_trigger(observation.trigger, latest_at, at)
                        .map(str::to_owned),
                }
            })
            .collect();
        (events, id_less)
    }

    fn claude_at(seconds: i64) -> String {
        OffsetDateTime::from_unix_timestamp(1_792_576_800 + seconds)
            .unwrap()
            .format(&Rfc3339)
            .unwrap()
    }

    /// [behaviour] Bounded selection agrees with the full oracle, including trigger labels.
    #[test]
    fn claude_streaming_selection_matches_round_two_on_a_long_stream() {
        // 5,000 owned markers in parse order: boundaries at out-of-order
        // times with many duplicates (2,003 distinct values), legacy
        // summaries paired by link, by time, or left as their own event, and
        // some without a timestamp. 20,000 requests in a request-id map, so
        // map order is not request order: every 5th is copied (not own),
        // every 11th has size zero, every 13th is id-less (absent), and a
        // few have no usable timestamp.
        let mut observations = Vec::new();
        for index in 0..5_000_u64 {
            let at = (index % 97 != 0).then(|| claude_at((index * 7_919 % 2_003) as i64 * 15));
            let boundary = ClaudeCompactionObservation {
                kind: ClaudeCompactionKind::CurrentBoundary,
                timestamp: at.clone(),
                pre_tokens: Some(100_000 + index),
                post_tokens: None,
                cumulative_dropped_tokens: None,
                duration_ms: None,
                response_count_before: index * 4,
                pair_key: Some(index),
                has_parent_link: true,
                trigger: [
                    Some(ClaudeCompactionTrigger::Auto),
                    Some(ClaudeCompactionTrigger::Manual),
                    Some(ClaudeCompactionTrigger::Idle),
                    None,
                ][(index % 4) as usize],
                id_less_before: index % 6 == 0,
                id_less_after: index % 10 == 0,
            };
            observations.push(boundary.clone());
            if index % 9 == 0 {
                // Linked legacy summary (paired away), or every 27th an
                // unlinked one 1 s later (paired by time), or every 45th one
                // with a foreign parent (its own event).
                let mut legacy = boundary;
                legacy.kind = ClaudeCompactionKind::LegacySummary;
                legacy.trigger = None;
                if index % 45 == 0 {
                    legacy.pair_key = None;
                    legacy.timestamp = Some(claude_at(28_000 + index as i64 / 2));
                } else if index % 27 == 0 {
                    legacy.pair_key = None;
                    legacy.has_parent_link = false;
                    legacy.timestamp =
                        at.map(|_| claude_at((index * 7_919 % 2_003) as i64 * 15 + 1));
                }
                observations.push(legacy);
            }
        }
        let observations = observations.into_iter().take(5_000).collect::<Vec<_>>();
        let mut occurrences = BTreeMap::new();
        for sequence in 0..20_000_u64 {
            if sequence % 13 == 0 {
                continue;
            }
            let timestamp =
                (sequence % 1_009 != 0).then(|| claude_at(15_000 + sequence as i64 * 3 / 2));
            occurrences.insert(
                format!(
                    "req_{:08x}",
                    sequence.wrapping_mul(2_654_435_761) % (1 << 32)
                ),
                ClaudeTranscriptUsageOccurrence {
                    sequence,
                    telemetry_attached: false,
                    usage: Default::default(),
                    model: None,
                    selector: Default::default(),
                    reasoning_effort: None,
                    timestamp,
                    event_clock_complete: true,
                    effective_input_context: if sequence % 11 == 0 {
                        0
                    } else {
                        10_000 + sequence * 7 % 190_000
                    },
                    advisor: Vec::new(),
                },
            );
        }
        fn is_own(occurrence: &ClaudeTranscriptUsageOccurrence) -> bool {
            occurrence.sequence % 5 != 0
        }
        assert!(occurrences
            .values()
            .zip(occurrences.values().skip(1))
            .any(|(left, right)| left.sequence > right.sequence));

        // The streaming selection never passes the limit.
        let paired = paired_claude_legacy_compactions(&observations);
        let mut selection = NewestDistinctAt::default();
        for (index, observation) in observations.iter().enumerate() {
            if observation.kind == ClaudeCompactionKind::CurrentBoundary || !paired.contains(&index)
            {
                if let Some(at) = observation.timestamp.as_deref() {
                    selection.note(at, index);
                    assert!(selection.entries.len() <= MAX_COMPACTION_TIMESTAMPS);
                    assert!(selection.entries.capacity() <= MAX_COMPACTION_TIMESTAMPS);
                }
            }
        }
        assert_eq!(selection.entries.len(), MAX_COMPACTION_TIMESTAMPS);

        let own = || occurrences.values().filter(|occurrence| is_own(occurrence));
        let (mut events, id_less, counted) =
            claude_compaction_events(&observations, &paired, own());
        // The oracle predates request indices: each event that has a `before`
        // has an index within the counted total, and only those do.
        let total = own()
            .filter(|occurrence| occurrence.effective_input_context > 0)
            .count() as u64;
        assert_eq!(counted, total);
        for event in &mut events {
            let index = event.request_index.take();
            assert_eq!(index.is_some(), event.before.is_some());
            assert!(index.is_none_or(|index| index <= total));
        }
        let streamed = (events, id_less);
        let oracle = round_two_claude_compaction_events(&observations, own());
        assert_eq!(streamed, oracle);
        let (events, _) = &streamed;
        assert_eq!(events.len(), MAX_COMPACTION_TIMESTAMPS);
        assert_eq!(
            events
                .iter()
                .map(|event| event.at.clone())
                .collect::<Vec<_>>(),
            claude_compaction_summary(&observations).1
        );
        assert!(events.iter().any(|event| event.before.is_some()));
        assert!(events.iter().any(|event| event.after.is_some()));
        assert!(events.iter().any(|event| event.trigger.is_none()));
        for trigger in ["auto", "manual", "manual_after_break"] {
            assert!(events
                .iter()
                .any(|event| event.trigger.as_deref() == Some(trigger)));
        }

        // Points: the reference collected the own requests, sorted them by
        // sequence and pushed them in that order, which is exactly the
        // in-order path (a plain push loop, checked against `push` in
        // `local_context_points`). The map is not in request order, so the
        // bounded path runs several windows.
        assert!(occurrences.len() > 4 * LOCAL_CONTEXT_POINT_ORDER_WINDOW);
        let mut ordered = own().collect::<Vec<_>>();
        ordered.sort_by_key(|occurrence| occurrence.sequence);
        let round_two =
            LocalContextPoints::from_ordered_requests(ordered.iter().copied(), |occurrence| {
                Some((
                    occurrence.timestamp.as_deref(),
                    occurrence.effective_input_context,
                ))
            });
        fn point(occurrence: &ClaudeTranscriptUsageOccurrence) -> Option<(Option<&str>, u64)> {
            is_own(occurrence).then_some((
                occurrence.timestamp.as_deref(),
                occurrence.effective_input_context,
            ))
        }
        let from_map = LocalContextPoints::from_requests_by_sequence(
            occurrences.values(),
            |occurrence| occurrence.sequence,
            point,
        )
        .expect("within the work budget");
        assert!(!from_map.is_empty());
        assert!(from_map.len() <= 64);
        assert_eq!(from_map, round_two);
        // The strict fold passes a slice already in sequence order.
        let mut sorted = occurrences.values().cloned().collect::<Vec<_>>();
        sorted.sort_by_key(|occurrence| occurrence.sequence);
        let from_slice = LocalContextPoints::from_ordered_requests(sorted.iter(), point);
        assert_eq!(from_slice, round_two);
    }

    #[test]
    fn codex_size_entry_is_twenty_four_bytes() {
        assert_eq!(std::mem::size_of::<CodexCompactionSize>(), 24);
    }

    #[test]
    fn markers_without_a_request_between_share_one_after() {
        let mut sizes = CodexCompactionSizes::default();
        sizes.note_counted_request(10);
        sizes.note_marker(&at(1), Some(240_000), None);
        sizes.note_marker(&at(2), Some(240_000), None);
        sizes.note_counted_request(0);
        sizes.note_counted_request(59_000);
        sizes.note_counted_request(61_000);
        sizes.note_marker(&at(3), Some(61_000), None);
        sizes.note_marker(&at(4), None, None);
        let events = sizes.into_events();
        let pairs = events
            .iter()
            .map(|event| (event.before, event.after))
            .collect::<Vec<_>>();
        assert_eq!(
            pairs,
            [
                (Some(240_000), Some(59_000)),
                (Some(240_000), Some(59_000)),
                (Some(61_000), None),
                (None, None),
            ]
        );
        assert!(events.iter().all(|event| event.trigger.is_none()));
    }

    #[test]
    fn bounded_events_match_bounded_timestamps() {
        // The old finish-time algorithm is the oracle: keep every marker,
        // fill the waiting parse-order suffix, then stable-sort/dedup/truncate.
        // Most of these 10,000 markers are duplicates and out of order; the
        // final new key intentionally stays pending at end of input.
        let mut old_events: Vec<SnapshotCompactionEvent> = Vec::new();
        let mut timestamps = Vec::new();
        let mut sizes = CodexCompactionSizes::default();
        let mut tail: Option<CodexCompactionSizes> = None;
        for index in 0..10_000 {
            let timestamp = at(if index == 9_999 {
                300
            } else {
                index * 37 % 257
            });
            let before = (index % 13 != 0).then_some(1_000 + index as u64);
            timestamps.push(timestamp.clone());
            old_events.push(SnapshotCompactionEvent {
                at: timestamp.clone(),
                before,
                after: None,
                request_index: None,
                trigger: None,
            });
            sizes.note_marker(&timestamp, before, None);
            if let Some(tail) = tail.as_mut() {
                tail.note_marker(&timestamp, before, None);
            }
            // Zero requests leave pending markers alone; the first positive
            // request fills them, later requests must never overwrite it.
            let request = if index % 17 == 0 {
                Some(50_000 + index as u64)
            } else if index % 7 == 0 {
                Some(0)
            } else {
                None
            };
            if let Some(request) = request {
                sizes.note_counted_request(request);
                if let Some(tail) = tail.as_mut() {
                    tail.note_counted_request(request);
                }
                if request > 0 {
                    for event in old_events.iter_mut().rev() {
                        if event.after.is_some() {
                            break;
                        }
                        event.after = Some(request);
                    }
                }
            }
            // Resume while some entries are pending, with clone capacity 33
            // rather than a power of two. Continue through eviction and dedup.
            if index == 32 {
                tail = Some(sizes.clone());
            }
            for state in std::iter::once(&sizes).chain(tail.iter()) {
                assert!(state.entries.len() <= MAX_COMPACTION_TIMESTAMPS);
                assert!(state.entries.capacity() <= MAX_COMPACTION_TIMESTAMPS);
                assert!(state.entries.windows(2).all(|pair| pair[0].0 < pair[1].0));
            }
        }
        let events = sizes.into_events();
        assert_eq!(events, tail.unwrap().into_events());
        assert_eq!(events, bounded_compaction_events(old_events));
        assert_eq!(events.len(), MAX_COMPACTION_TIMESTAMPS);
        assert_eq!(
            events
                .iter()
                .map(|event| event.at.clone())
                .collect::<Vec<_>>(),
            bounded_compaction_timestamps(timestamps)
        );
        assert_eq!(events.last().unwrap().at, at(300));
        assert_eq!(events.last().unwrap().after, None);
    }

    /// [behaviour] The wire event carries known triggers and omits missing fields.
    #[test]
    fn event_wire_omits_unknown_sizes_and_trigger() {
        for (trigger, expected) in [
            (None, r#"{"at":"2026-10-21T10:00:01Z","before":240000}"#),
            (
                Some("manual_after_break"),
                r#"{"at":"2026-10-21T10:00:01Z","before":240000,"trigger":"manual_after_break"}"#,
            ),
        ] {
            let event = SnapshotCompactionEvent {
                at: at(1),
                before: Some(240_000),
                after: None,
                request_index: None,
                trigger: trigger.map(str::to_owned),
            };
            assert_eq!(serde_json::to_string(&event).unwrap(), expected);
        }
    }
}
