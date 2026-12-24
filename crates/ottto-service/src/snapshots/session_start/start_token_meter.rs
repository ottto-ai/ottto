//! The start-token meter: exact o200k_base token counts (tiktoken
//! `encode_ordinary` semantics) for Codex starts and context splits. Claude
//! context splits use estimated counts from [`ctok`] in the same lent slot,
//! which then holds only that counter's word memory (1.1 MiB).
//!
//! The rank table is generated at build time (`build/o200k_table.rs`) and
//! linked as static bytes, read in place: no vocabulary is parsed or copied
//! at runtime. Its token bytes are stored XORed with a key of their arena
//! offset (`arena_key`), and the meter compares through that transform in
//! place, never decoding the vocabulary into a buffer. A lent meter holds only the compiled o200k
//! pre-tokenizer pattern and its caches, and the token counts of merged pieces it has already
//! counted (at most [`MAX_CACHED_PIECES`] pieces of up to [`MAX_CACHED_PIECE_BYTES`] bytes,
//! about 3 MiB, inside the held limit below).
//!
//! Lifetime (the memory decision for this meter): the scan page owner holds
//! one [`MeterSlot`] and lends it for each step ([`Lend`]); the meter is
//! built lazily inside a lend on the first count, at most once per page, and
//! dropped when the page completes, before any save, upload or wait.
//! The main process holds at most two meters (scan lane and continuation).
//! The locked composition worker holds at most one counter, built only for
//! owned text with window counting on. Its synchronous read drops the lend
//! before save, upload, wait or return, including on cut, error and unwind.
//! The counter may stay built, but not lent, until its pass ends ([`PassMeter`]).
//! Each meter has a 48 MiB build peak and a 40 MiB held limit. A meter
//! is never stored in shared caches, cursors, Tail heads or facts, or any
//! stored row: it is not `Clone` and appears in no heap-bound field list.
//!
//! Failure is token-only: a build failure, a pattern error, a panic or a
//! count with no lend gives `None`, and the caller sends
//! `start_tokens_unavailable = meter_unavailable`. Nothing else in the parse
//! changes. Composition uses the original length on failure.

mod ctok;
mod table_format;

use crate::context_composition::StartMemory;
use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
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

/// The longest text one count takes: many short pieces pass the piece bound,
/// so this bounds a count's CPU. Only a Codex start's own count is exempt
/// ([`count_start_within`]).
const MAX_TEXT_BYTES: usize = 2 * 1024 * 1024;

/// The most merged pieces one meter remembers, and the longest it keeps.
/// About 9% of pieces need a merge, nearly all of them 16 bytes or less, and
/// most repeat within a pass: a remembered count skips the merge. Full, the
/// map holds about 3 MiB (64K buckets of 24 bytes plus the keys).
const MAX_CACHED_PIECES: usize = 32 * 1024;
const MAX_CACHED_PIECE_BYTES: usize = 32;

/// Pieces this long or shorter merge in stack arrays with a linear scan
/// (tiktoken's own form), with no allocation; longer ones use the heap merge.
const SMALL_PIECE_BYTES: usize = 32;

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
    /// the merge scratch cannot be reserved: the count fails closed. The
    /// meter counts through [`Meter::piece_tokens`]; this uncached form is the
    /// tests' reference.
    #[cfg(all(test, target_os = "linux"))]
    fn piece_tokens(&self, piece: &[u8]) -> Option<u64> {
        let n = piece.len();
        if n <= 1 || self.rank(piece).is_some() {
            return Some(n.min(1) as u64);
        }
        self.merge(piece).map(|(parts, _)| parts)
    }

    /// A piece's tokens, as `piece_tokens` counts them, also lending each token's byte range in the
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

    /// [`Self::merge`]'s token count for a piece of 2 to
    /// [`SMALL_PIECE_BYTES`] bytes, in stack arrays. Same order: the lowest
    /// rank first, the leftmost of equal ranks, among the current neighbours.
    fn merge_small(&self, piece: &[u8]) -> u64 {
        let n = piece.len();
        debug_assert!((2..=SMALL_PIECE_BYTES).contains(&n));
        // Part `i` runs from `starts[i]` to `starts[i + 1]`; `starts[parts]` is `n`.
        let mut starts = [0u8; SMALL_PIECE_BYTES + 1];
        for (i, start) in starts.iter_mut().enumerate().take(n + 1) {
            *start = i as u8;
        }
        // The rank of merging part `i` with part `i + 1`.
        let pair = |starts: &[u8; SMALL_PIECE_BYTES + 1], i: usize| -> u32 {
            let bytes = &piece[usize::from(starts[i])..usize::from(starts[i + 2])];
            self.rank(bytes).unwrap_or(u32::MAX)
        };
        let mut parts = n;
        let mut ranks = [u32::MAX; SMALL_PIECE_BYTES];
        for (i, rank) in ranks.iter_mut().enumerate().take(parts - 1) {
            *rank = pair(&starts, i);
        }
        loop {
            let mut best = (u32::MAX, 0);
            for (i, &rank) in ranks[..parts - 1].iter().enumerate() {
                if rank < best.0 {
                    best = (rank, i);
                }
            }
            let (rank, i) = best;
            if rank == u32::MAX {
                break;
            }
            // Part `i + 1` joins part `i`; the pairs after it move down one.
            starts.copy_within(i + 2..=parts, i + 1);
            if i + 3 <= parts {
                ranks.copy_within(i + 2..parts - 1, i + 1);
            }
            parts -= 1;
            if i + 1 < parts {
                ranks[i] = pair(&starts, i);
            }
            if i > 0 {
                ranks[i - 1] = pair(&starts, i - 1);
            }
        }
        parts as u64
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
    pattern: regex_automata::meta::Regex,
    /// Token counts of pieces this meter merged, by the piece's bytes: the
    /// same bytes always merge to the same count.
    merged: HashMap<Box<[u8]>, u32>,
}

impl Meter {
    fn build() -> Option<Self> {
        let table = Table::open(TABLE)?;
        let pattern = regex_automata::meta::Regex::new(O200K_PATTERN_LINEAR).ok()?;
        Some(Self {
            table,
            pattern,
            merged: HashMap::new(),
        })
    }

    /// The pattern's match at or after `at`, as `find_at` gives it. Every
    /// character starts a match of some alternative, so the leftmost match
    /// starts at `at` and an anchored search finds it without the reverse
    /// scan for its start. The unanchored search stays as the fallback.
    fn find_at(&self, text: &str, at: usize) -> Option<regex_automata::Match> {
        let input = regex_automata::Input::new(text).range(at..);
        self.pattern
            .search(&input.clone().anchored(regex_automata::Anchored::Yes))
            .or_else(|| self.pattern.search(&input))
    }

    /// A piece's token count (`Table::piece_tokens`), remembering the counts
    /// of merged pieces and merging short pieces without allocating.
    fn piece_tokens(&mut self, piece: &[u8]) -> Option<u64> {
        let n = piece.len();
        if n <= 1 || self.table.rank(piece).is_some() {
            return Some(n.min(1) as u64);
        }
        if let Some(&tokens) = self.merged.get(piece) {
            return Some(u64::from(tokens));
        }
        let tokens = if n <= SMALL_PIECE_BYTES {
            self.table.merge_small(piece)
        } else {
            self.table.merge(piece)?.0
        };
        if n <= MAX_CACHED_PIECE_BYTES
            && self.merged.len() < MAX_CACHED_PIECES
            && self.merged.try_reserve(1).is_ok()
        {
            // A piece of up to 32 bytes has at most 32 tokens.
            if let Some(mut key) = try_vec(n) {
                key.extend_from_slice(piece);
                self.merged.insert(key.into_boxed_slice(), tokens as u32);
            }
        }
        Some(tokens)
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
        self.count_spans(text, spans, within, false)
    }

    fn count_spans(
        &mut self,
        text: &str,
        spans: &[Range<usize>],
        within: &mut [u64],
        by_start: bool,
    ) -> Result<u64, CountFailure> {
        let mut longest = 0;
        let counted = self.count_pieces(text, spans, within, &mut longest, by_start);
        crate::local_resource_diagnostics::start_token_meter_longest_piece(longest);
        counted
    }

    fn count_pieces(
        &mut self,
        text: &str,
        spans: &[Range<usize>],
        within: &mut [u64],
        longest: &mut usize,
        by_start: bool,
    ) -> Result<u64, CountFailure> {
        let mut total: u64 = 0;
        let mut at = 0;
        // The first span that does not end before the current piece.
        let mut first = 0;
        while let Some(found) = self.find_at(text, at) {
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
                // each token by its first byte or its entire range.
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
                                span.start <= token.start && (by_start || token.end <= span.end)
                            }) {
                                within[slot] = within[slot].saturating_add(1);
                            }
                        })
                        .ok_or(CountFailure::AllocFailed)?
                }
                // Wholly inside the span, or outside every span.
                next_span => {
                    let tokens = self.piece_tokens(bytes).ok_or(CountFailure::AllocFailed)?;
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

/// What a slot holds: one of the two, never both.
enum Counter {
    Codex(Box<Meter>),
    Claude(Box<ctok::Words>),
}

#[derive(Default)]
enum SlotState {
    #[default]
    Unbuilt,
    Built(Counter, Instant),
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
    // Only a composition pass can keep start cuts across reads.
    starts: Option<Box<StartMemory>>,
}

impl MeterSlot {
    /// Drops a built meter and counts its drop. The rebuild budget stays.
    fn discard(&mut self) {
        drop(Self {
            state: std::mem::take(&mut self.state),
            rebuilds: 0,
            starts: None,
        });
    }

    /// Holds a counter whose build began at `started`.
    fn hold(&mut self, counter: Counter, started: Instant) {
        with_built(|built| {
            let alive = built[0].fetch_add(1, Relaxed) + 1;
            built[1].fetch_max(alive, Relaxed);
            built[2].fetch_max(alive, Relaxed);
        });
        crate::local_resource_diagnostics::start_token_meter_built(started.elapsed());
        self.state = SlotState::Built(counter, Instant::now());
    }

    /// A count panicked, so the counter may be inconsistent: drop it. The next
    /// count rebuilds it, so this text's failure never changes another's outcome.
    fn panicked(&mut self) {
        crate::local_resource_diagnostics::start_token_meter_event(MeterEvent::Panicked);
        self.discard();
        self.rebuilds = self.rebuilds.saturating_add(1);
        if self.rebuilds > MAX_REBUILDS {
            self.state = SlotState::Failed;
        }
    }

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
        let slot = MeterSlot {
            state: SlotState::Unbuilt,
            rebuilds: 0,
            starts: Some(Box::default()),
        };
        let previous = PARKED.replace(Some(slot));
        debug_assert!(previous.is_none(), "composition passes do not nest");
        Self(())
    }
}

impl Drop for PassMeter {
    fn drop(&mut self) {
        drop(PARKED.take());
    }
}

/// Borrow only inside a pass's file read, never across a token count.
pub(crate) fn with_start_memory<T>(f: impl FnOnce(&mut StartMemory) -> Option<T>) -> Option<T> {
    LENT.with(|lent| f(lent.borrow_mut().as_mut()?.starts.as_deref_mut()?))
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
/// `None`: no lend open, a text over [`MAX_TEXT_BYTES`], or the meter is
/// unavailable on this page.
pub(crate) fn count(text: &str) -> Option<u64> {
    count_within(text, &[]).map(|(tokens, _)| tokens)
}

/// [`count`], and in the same pass the tokens wholly inside each of `spans`
/// (ascending, disjoint byte ranges of `text`), in their order. A token that
/// crosses a span's edge is in the total and in no span. `None` also for a
/// text over [`MAX_TEXT_BYTES`], before a meter is built for it.
pub(crate) fn count_within(text: &str, spans: &[Range<usize>]) -> Option<(u64, Vec<u64>)> {
    if text.len() > MAX_TEXT_BYTES {
        crate::local_resource_diagnostics::start_token_meter_event(MeterEvent::TextOverBound);
        return None;
    }
    count_start_within(text, spans)
}

/// [`count`] for a Codex start: see [`count_start_within`].
pub(crate) fn count_start(text: &str) -> Option<u64> {
    count_start_within(text, &[]).map(|(tokens, _)| tokens)
}

/// [`count_within`] with no bound on the whole text, for a Codex start alone:
/// its opening must keep its exact total and spans however long it is. Each
/// piece still has [`MAX_PIECE_BYTES`].
pub(super) fn count_start_within(text: &str, spans: &[Range<usize>]) -> Option<(u64, Vec<u64>)> {
    count_spans(text, spans, false)
}

/// [`count_start_within`], with each token in the range containing its first
/// byte. Adjacent ranges covering the text account for every token once.
pub(crate) fn count_by_start(text: &str, spans: &[Range<usize>]) -> Option<Vec<u64>> {
    count_spans(text, spans, true).map(|(_, counts)| counts)
}

fn count_spans(text: &str, spans: &[Range<usize>], by_start: bool) -> Option<(u64, Vec<u64>)> {
    let mut within = vec![0; spans.len()];
    LENT.with(|lent| {
        let mut lent = lent.borrow_mut();
        let Some(slot) = lent.as_mut() else {
            crate::local_resource_diagnostics::start_token_meter_event(MeterEvent::OutOfScope);
            return None;
        };
        if matches!(slot.state, SlotState::Built(Counter::Claude(_), _)) {
            slot.discard();
        }
        if matches!(slot.state, SlotState::Unbuilt) {
            let started = Instant::now();
            match catch_unwind(Meter::build) {
                Ok(Some(meter)) => slot.hold(Counter::Codex(Box::new(meter)), started),
                Ok(None) | Err(_) => {
                    crate::local_resource_diagnostics::start_token_meter_event(
                        MeterEvent::BuildFailed,
                    );
                    slot.state = SlotState::Failed;
                }
            }
        }
        let SlotState::Built(Counter::Codex(meter), _) = &mut slot.state else {
            return None;
        };
        match catch_unwind(AssertUnwindSafe(|| {
            if by_start {
                meter.count_spans(text, spans, &mut within, true)
            } else {
                meter.count(text, spans, &mut within)
            }
        })) {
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
                slot.panicked();
                None
            }
        }
    })
}

/// Estimated tokens of visible Claude text, with no frame around it ([`ctok`]).
/// `None`: no lend open, a text over [`MAX_TEXT_BYTES`] or a caught panic.
pub(crate) fn count_claude(text: &str) -> Option<u64> {
    let event = crate::local_resource_diagnostics::start_token_meter_event;
    if text.len() > MAX_TEXT_BYTES {
        event(MeterEvent::TextOverBound);
        return None;
    }
    LENT.with(|lent| {
        let mut lent = lent.borrow_mut();
        let Some(slot) = lent.as_mut() else {
            event(MeterEvent::OutOfScope);
            return None;
        };
        // A slot holds one counter: a built meter goes before this one runs.
        // This one reads static tables and holds only the counts of words it
        // has met. Without that memory it still counts, more slowly.
        if matches!(slot.state, SlotState::Built(Counter::Codex(_), _)) {
            slot.discard();
        }
        if matches!(slot.state, SlotState::Unbuilt) {
            let started = Instant::now();
            match ctok::Words::new() {
                Some(words) => slot.hold(Counter::Claude(Box::new(words)), started),
                None => {
                    event(MeterEvent::BuildFailed);
                    slot.state = SlotState::Failed;
                }
            }
        }
        let counted = catch_unwind(AssertUnwindSafe(|| match &mut slot.state {
            SlotState::Built(Counter::Claude(words), _) => ctok::count(text, words),
            _ => ctok::count_plain(text),
        }));
        if counted.is_err() {
            slot.panicked();
        }
        counted.ok()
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
    /// A text longer than the whole-text bound: the count fails closed.
    TextOverBound,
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
