//! The start-token meter: exact o200k_base token counts (tiktoken
//! `encode_ordinary` semantics) for Codex starts and context splits.
//!
//! The rank table is generated at build time (`build/o200k_table.rs`) and
//! linked as static bytes, read in place: no vocabulary is parsed or copied
//! at runtime. Its token bytes are stored XORed with a key of their arena
//! offset (`arena_key`), and the meter compares through that transform in
//! place, never decoding the vocabulary into a buffer. A lent meter holds only the compiled o200k
//! pre-tokenizer pattern and its caches.
//!
//! Lifetime (the memory decision for this meter): the scan page owner holds
//! one [`MeterSlot`] and lends it for each step ([`Lend`]); the meter is
//! built lazily inside a lend on the first count, at most once per page, and
//! dropped when the page completes, before any save, upload or wait.
//! The main process holds at most two meters (scan lane and continuation).
//! The locked composition worker holds at most one, built only for owned
//! Codex text with window counting on. Its synchronous read drops the lend
//! before save, upload, wait or return, including on cut, error and unwind.
//! Each meter has a 48 MiB build peak and a 40 MiB held limit. A meter
//! is never stored in shared caches, cursors, Tail heads or facts, or any
//! stored row: it is not `Clone` and appears in no heap-bound field list.
//!
//! Failure is token-only: a build failure, a pattern error, a panic or a
//! count with no lend gives `None`, and the caller sends
//! `start_tokens_unavailable = meter_unavailable`. Nothing else in the parse
//! changes. Composition uses the original length on failure.

mod table_format;

use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::ops::Range;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Instant;
#[cfg(test)]
use table_format::{le_u32, O200K_PATTERN};
use table_format::{Table, O200K_PATTERN_LINEAR};
// The table's fixed 64-bit FNV-1a, shared by every stored hash.
pub(crate) use table_format::{fnv1a_extend, hash as fnv1a, FNV1A_BASIS};

/// The longest pre-tokenizer piece the meter merges: 1 MiB, whose merge
/// scratch is about 28 MiB. A longer piece fails the count closed
/// (`meter_unavailable`) before anything is allocated for it.
const MAX_PIECE_BYTES: usize = 1024 * 1024;

/// Why a count gave no tokens; each has its own `start_token_meter` counter,
/// and every one seals the start `meter_unavailable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CountFailure {
    /// The total overflowed (`count_failed`).
    Overflow,
    /// A piece over [`MAX_PIECE_BYTES`] (`piece_over_bound`).
    PieceOverBound,
    /// The merge scratch could not be reserved (`alloc_failed`).
    AllocFailed,
}

/// An empty `Vec` with room for exactly `n`, or `None` when the allocator
/// refuses it (never an abort).
fn try_vec<T>(n: usize) -> Option<Vec<T>> {
    let mut vec = Vec::new();
    vec.try_reserve_exact(n).ok()?;
    Some(vec)
}

/// The wire method these counts follow.
pub(crate) const METHOD: &str = "o200k_base_v1";

static TABLE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/o200k_table.bin"));

impl Table<'_> {
    /// Tokens of one pre-tokenized piece: byte-pair merges by lowest rank,
    /// leftmost first (tiktoken's merge order), with a heap so long pieces
    /// stay O(n log n). Every single byte is a token in o200k. `None` when
    /// the merge scratch cannot be reserved: the count fails closed.
    fn piece_tokens(&self, piece: &[u8]) -> Option<u64> {
        let n = piece.len();
        if n <= 1 || self.rank(piece).is_some() {
            return Some(n.min(1) as u64);
        }
        self.merge(piece).map(|(parts, _)| parts)
    }

    /// [`Self::piece_tokens`], also lending each token's byte range in the
    /// piece to `token`, in order. No scratch beyond the merge's own.
    fn piece_tokens_with(&self, piece: &[u8], mut token: impl FnMut(Range<usize>)) -> Option<u64> {
        let n = piece.len();
        if n <= 1 || self.rank(piece).is_some() {
            if n > 0 {
                token(0..n);
            }
            return Some(n.min(1) as u64);
        }
        let (parts, next) = self.merge(piece)?;
        // Part 0 is never merged away; each live part ends where the next starts.
        let mut at = 0;
        while at < n {
            let end = next[at] as usize;
            token(at..end);
            at = end;
        }
        Some(parts)
    }

    /// The byte-pair merge of a piece of two or more bytes that is not
    /// itself a token: its token count and the final `next` links.
    fn merge(&self, piece: &[u8]) -> Option<(u64, Vec<u32>)> {
        let n = piece.len();
        // Part `i` starts at byte `i` and runs to `next[i]`; `n` ends the list.
        let end = n as u32;
        let mut next: Vec<u32> = try_vec(n)?;
        next.extend(1..=end);
        let mut prev: Vec<u32> = try_vec(n)?;
        prev.extend((0..end).map(|i| i.wrapping_sub(1)));
        // The rank of merging part `i` with its successor, as last pushed;
        // `DEAD` once the part was merged into its predecessor.
        const DEAD: u32 = u32::MAX - 1;
        let mut pair: Vec<u32> = try_vec(n)?;
        pair.resize(n, u32::MAX);
        // Each merge pushes at most two pairs for one pop: sized so the heap
        // never grows (and never reallocates) during a count.
        let mut heap = BinaryHeap::new();
        heap.try_reserve_exact(2 * n).ok()?;
        let pair_rank = |next: &[u32], i: usize| -> u32 {
            let j = next[i] as usize;
            if j >= n {
                return u32::MAX;
            }
            let k = next[j] as usize;
            self.rank(&piece[i..k]).unwrap_or(u32::MAX)
        };
        for (i, slot) in pair.iter_mut().enumerate().take(n - 1) {
            let rank = pair_rank(&next, i);
            *slot = rank;
            if rank != u32::MAX {
                heap.push(Reverse((rank, i as u32)));
            }
        }
        let mut parts = n as u64;
        while let Some(Reverse((rank, i))) = heap.pop() {
            let i = i as usize;
            if pair[i] != rank {
                continue;
            }
            let j = next[i] as usize;
            next[i] = next[j];
            pair[j] = DEAD;
            if (next[i] as usize) < n {
                prev[next[i] as usize] = i as u32;
            }
            parts -= 1;
            let rank = pair_rank(&next, i);
            pair[i] = rank;
            if rank != u32::MAX {
                heap.push(Reverse((rank, i as u32)));
            }
            let p = prev[i];
            if p != u32::MAX {
                let p = p as usize;
                let rank = pair_rank(&next, p);
                pair[p] = rank;
                if rank != u32::MAX {
                    heap.push(Reverse((rank, p as u32)));
                }
            }
        }
        Some((parts, next))
    }
}

/// One built meter. Not `Clone`: there is never a second copy.
pub(crate) struct Meter {
    table: Table<'static>,
    pattern: regex::Regex,
}

impl Meter {
    fn build() -> Option<Self> {
        let table = Table::open(TABLE)?;
        let pattern = regex::Regex::new(O200K_PATTERN_LINEAR).ok()?;
        Some(Self { table, pattern })
    }

    /// `encode_ordinary(text).len()`, linear in the text. Fails when a
    /// piece (after the lookahead is restored) is over [`MAX_PIECE_BYTES`],
    /// checked before any merge scratch is reserved for it (the pattern still
    /// scans it), when a piece's scratch cannot be reserved, or when the
    /// count overflows. Reports the longest piece it saw either way.
    ///
    /// Each of `spans` (ascending, disjoint byte ranges of `text`) gets, in
    /// the same slot of `within`, the tokens whose bytes lie wholly inside
    /// it. Only a piece that crosses a span's edge is split into its tokens.
    fn count(
        &mut self,
        text: &str,
        spans: &[Range<usize>],
        within: &mut [u64],
    ) -> Result<u64, CountFailure> {
        let mut longest = 0;
        let counted = self.count_pieces(text, spans, within, &mut longest);
        crate::local_resource_diagnostics::start_token_meter_longest_piece(longest);
        counted
    }

    fn count_pieces(
        &mut self,
        text: &str,
        spans: &[Range<usize>],
        within: &mut [u64],
        longest: &mut usize,
    ) -> Result<u64, CountFailure> {
        let mut total: u64 = 0;
        let mut at = 0;
        // The first span that does not end before the current piece.
        let mut first = 0;
        while let Some(found) = self.pattern.find_at(text, at) {
            let piece = lookahead_piece(text, found.start(), found.end());
            *longest = (*longest).max(piece.len());
            // A piece's merge scratch is about 28 bytes per byte: a piece over
            // the bound is not counted (`meter_unavailable`) and gets no merge
            // scratch.
            if piece.len() > MAX_PIECE_BYTES {
                return Err(CountFailure::PieceOverBound);
            }
            while spans.get(first).is_some_and(|span| span.end <= piece.start) {
                first += 1;
            }
            let bytes = &text.as_bytes()[piece.clone()];
            let tokens = match spans.get(first) {
                // The piece touches a span without lying inside it: credit
                // each of its tokens to the span that wholly holds it.
                Some(span)
                    if span.start < piece.end
                        && (piece.start < span.start || span.end < piece.end) =>
                {
                    let mut slot = first;
                    self.table
                        .piece_tokens_with(bytes, |token| {
                            let token = piece.start + token.start..piece.start + token.end;
                            while spans.get(slot).is_some_and(|span| span.end <= token.start) {
                                slot += 1;
                            }
                            if spans.get(slot).is_some_and(|span| {
                                span.start <= token.start && token.end <= span.end
                            }) {
                                within[slot] = within[slot].saturating_add(1);
                            }
                        })
                        .ok_or(CountFailure::AllocFailed)?
                }
                // Wholly inside the span, or outside every span.
                next_span => {
                    let tokens = self
                        .table
                        .piece_tokens(bytes)
                        .ok_or(CountFailure::AllocFailed)?;
                    if next_span.is_some_and(|span| span.start <= piece.start) {
                        within[first] = within[first].saturating_add(tokens);
                    }
                    tokens
                }
            };
            total = total.checked_add(tokens).ok_or(CountFailure::Overflow)?;
            at = piece.end;
        }
        Ok(total)
    }
}

/// The o200k piece at `start..end` of the linear pattern's match, with the
/// lookahead alternative restored: a whitespace-only match (it came from
/// `\s+`: one ending in a line break came from `\s*[\r\n]+`) followed by
/// more text keeps all but its last character when it has two or more.
fn lookahead_piece(text: &str, start: usize, end: usize) -> std::ops::Range<usize> {
    let matched = &text[start..end];
    if end < text.len()
        && matched.chars().all(char::is_whitespace)
        && !matched.ends_with(['\r', '\n'])
    {
        if let Some((last, _)) = matched.char_indices().last().filter(|(at, _)| *at > 0) {
            return start..start + last;
        }
    }
    start..end
}

#[derive(Default)]
enum SlotState {
    #[default]
    Unbuilt,
    Built(Box<Meter>, Instant),
    /// A build failed on this page: no retry until the page ends.
    Failed,
}

/// Rebuilds a page may make after caught panics, before its meter fails.
const MAX_REBUILDS: u8 = 4;

/// The page owner's meter slot. Empty at rest; a built meter lives only
/// while its page runs.
#[derive(Default)]
pub(crate) struct MeterSlot {
    state: SlotState,
    rebuilds: u8,
}

impl MeterSlot {
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        matches!(self.state, SlotState::Unbuilt)
    }
}

impl Drop for MeterSlot {
    fn drop(&mut self) {
        if let SlotState::Built(_, built) = std::mem::take(&mut self.state) {
            with_built(|built| built[0].fetch_sub(1, Relaxed));
            crate::local_resource_diagnostics::start_token_meter_dropped(built.elapsed());
        }
    }
}

thread_local! {
    /// The slot lent to the step running on this thread, if any.
    static LENT: RefCell<Option<MeterSlot>> = const { RefCell::new(None) };
    /// A composition pass's slot between its file reads (see [`PassMeter`]).
    static PARKED: RefCell<Option<MeterSlot>> = const { RefCell::new(None) };
}

/// One composition meter for a whole pass: each file read borrows the parked
/// slot and parks it again, so the pattern compiles and warms up once per
/// pass, not per read. Dropping this drops the meter.
pub(crate) struct PassMeter(());

impl PassMeter {
    pub(crate) fn open() -> Self {
        let previous = PARKED.replace(Some(MeterSlot::default()));
        debug_assert!(previous.is_none(), "composition passes do not nest");
        Self(())
    }
}

impl Drop for PassMeter {
    fn drop(&mut self) {
        drop(PARKED.take());
    }
}

/// Built meters alive in the process (a parked page can move threads, so
/// this is process-wide), and the most seen at once. Report-only: the lane
/// and continuation can each hold one in the main process. The separate
/// composition worker can hold one.
/// Each test thread gets its own pair, so fixtures never see another
/// test's meters.
fn with_built<T>(f: impl FnOnce(&[AtomicUsize; 3]) -> T) -> T {
    #[cfg(not(test))]
    {
        static BUILT: [AtomicUsize; 3] = [
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
        ];
        f(&BUILT)
    }
    #[cfg(test)]
    {
        thread_local! {
            static BUILT: [AtomicUsize; 3] = const { [AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0)] };
        }
        BUILT.with(f)
    }
}

/// The most meters ever alive at once in this process (report-only).
pub(crate) fn lifetime_high_water() -> usize {
    with_built(|built| built[2].load(Relaxed))
}

/// The most meters alive at once since the last call, then reset to the
/// current count.
pub(crate) fn take_high_water() -> usize {
    with_built(|built| built[1].swap(built[0].load(Relaxed), Relaxed))
}

/// One step's lend of the page owner's slot to this thread.
pub(crate) struct Lend {
    /// Park the slot again at the end (a composition pass owns it).
    park: bool,
}

impl Lend {
    /// Borrow a caller's lend in place, otherwise the pass's parked slot, or
    /// own this read's lazy slot.
    pub(crate) fn for_composition() -> Option<Self> {
        let vacant = LENT.with(|lent| lent.borrow().is_none());
        vacant.then(|| {
            let parked = PARKED.take();
            let park = parked.is_some();
            let mut lend = Self::open(parked.unwrap_or_default());
            lend.park = park;
            lend
        })
    }

    pub(crate) fn open(slot: MeterSlot) -> Self {
        let previous = LENT.replace(Some(slot));
        debug_assert!(previous.is_none(), "start-token lends do not nest");
        Self { park: false }
    }

    /// Ends the lend and hands the slot back for the next step of the page.
    pub(crate) fn close(self) -> MeterSlot {
        std::mem::forget(self);
        LENT.take().unwrap_or_default()
    }
}

impl Drop for Lend {
    /// A lend that was not closed (the page completed, failed or unwound)
    /// drops its meter here.
    fn drop(&mut self) {
        let slot = LENT.take();
        if self.park {
            // The next read gets the retry budget a fresh slot has; a healthy
            // meter stays built.
            PARKED.set(slot.map(|mut slot| {
                slot.rebuilds = 0;
                if matches!(slot.state, SlotState::Failed) {
                    slot.state = SlotState::Unbuilt;
                }
                slot
            }));
        }
    }
}

/// Tokens of `text` under the lent meter, building it on first use.
/// `None`: no lend open, or the meter is unavailable on this page.
pub(crate) fn count(text: &str) -> Option<u64> {
    count_within(text, &[]).map(|(tokens, _)| tokens)
}

/// [`count`], and in the same pass the tokens wholly inside each of `spans`
/// (ascending, disjoint byte ranges of `text`), in their order. A token that
/// crosses a span's edge is in the total and in no span.
pub(crate) fn count_within(text: &str, spans: &[Range<usize>]) -> Option<(u64, Vec<u64>)> {
    let mut within = vec![0; spans.len()];
    LENT.with(|lent| {
        let mut lent = lent.borrow_mut();
        let Some(slot) = lent.as_mut() else {
            crate::local_resource_diagnostics::start_token_meter_event(MeterEvent::OutOfScope);
            return None;
        };
        if matches!(slot.state, SlotState::Unbuilt) {
            let started = Instant::now();
            match catch_unwind(Meter::build) {
                Ok(Some(meter)) => {
                    with_built(|built| {
                        let alive = built[0].fetch_add(1, Relaxed) + 1;
                        built[1].fetch_max(alive, Relaxed);
                        built[2].fetch_max(alive, Relaxed);
                    });
                    crate::local_resource_diagnostics::start_token_meter_built(started.elapsed());
                    slot.state = SlotState::Built(Box::new(meter), Instant::now());
                }
                Ok(None) | Err(_) => {
                    crate::local_resource_diagnostics::start_token_meter_event(
                        MeterEvent::BuildFailed,
                    );
                    slot.state = SlotState::Failed;
                }
            }
        }
        let SlotState::Built(meter, _) = &mut slot.state else {
            return None;
        };
        match catch_unwind(AssertUnwindSafe(|| meter.count(text, spans, &mut within))) {
            Ok(Ok(tokens)) => Some((tokens, within)),
            Ok(Err(failure)) => {
                crate::local_resource_diagnostics::start_token_meter_event(match failure {
                    CountFailure::Overflow => MeterEvent::CountFailed,
                    CountFailure::PieceOverBound => MeterEvent::PieceOverBound,
                    CountFailure::AllocFailed => MeterEvent::AllocFailed,
                });
                None
            }
            Err(_) => {
                crate::local_resource_diagnostics::start_token_meter_event(MeterEvent::Panicked);
                // The meter may be inconsistent: drop it. The next count
                // rebuilds it, so this text's failure never changes another
                // start's outcome.
                let built = std::mem::take(&mut slot.state);
                drop(MeterSlot {
                    state: built,
                    rebuilds: 0,
                });
                slot.rebuilds = slot.rebuilds.saturating_add(1);
                if slot.rebuilds > MAX_REBUILDS {
                    slot.state = SlotState::Failed;
                }
                None
            }
        }
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MeterEvent {
    BuildFailed,
    /// The count overflowed.
    CountFailed,
    Panicked,
    OutOfScope,
    LentAtBoundary,
    /// A built meter alive anywhere in the process at a boundary (the
    /// continuation worker's own is allowed: report-only).
    AliveAtBoundary,
    /// A piece longer than the merge bound: the count fails closed.
    PieceOverBound,
    /// A piece's merge scratch could not be reserved: the count fails closed.
    AllocFailed,
}

/// No step may hold a lent meter on this thread at `boundary` (the start of
/// `finish_sync_source`, its upload, saves and waits, a continuation
/// return, the end of a snapshot cycle). A meter parked with a Pending page
/// is not lent and is covered by the process-wide high-water instead.
pub(crate) fn assert_no_meter(boundary: &'static str) {
    let lent = LENT.with(|lent| lent.borrow().is_some());
    debug_assert!(!lent, "a start-token meter is lent at {boundary}");
    if lent {
        crate::local_resource_diagnostics::start_token_meter_event(MeterEvent::LentAtBoundary);
    }
    // This thread's parked pass meter is allowed between reads.
    let parked = PARKED.with(|parked| {
        parked
            .borrow()
            .as_ref()
            .is_some_and(|slot| matches!(slot.state, SlotState::Built(..)))
    });
    if with_built(|built| built[0].load(Relaxed)) > usize::from(parked) {
        crate::local_resource_diagnostics::start_token_meter_event(MeterEvent::AliveAtBoundary);
    }
}

#[cfg(test)]
pub(crate) fn lent_for_test() -> bool {
    LENT.with(|lent| lent.borrow().is_some())
}

/// Runs `f` with a lend open, as a scan step does.
#[cfg(test)]
pub(crate) fn with_test_lend<T>(f: impl FnOnce() -> T) -> T {
    let lend = Lend::open(MeterSlot::default());
    let out = f();
    drop(lend.close());
    out
}

#[cfg(test)]
pub(crate) fn count_for_test(text: &str) -> Option<u64> {
    let mut meter = Meter::build()?;
    meter.count(text, &[], &mut []).ok()
}

#[cfg(test)]
mod tests;
