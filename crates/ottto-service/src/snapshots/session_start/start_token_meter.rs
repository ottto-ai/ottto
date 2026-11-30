//! The start-token meter: exact o200k_base token counts (tiktoken
//! `encode_ordinary` semantics) of a Codex session start's request-1 parts.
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
//! dropped when the page completes, before any save, upload or wait. A meter
//! is never stored in shared caches, cursors, Tail heads or facts, or any
//! stored row: it is not `Clone` and appears in no heap-bound field list.
//!
//! Failure is token-only: a build failure, a pattern error, a panic or a
//! count with no lend gives `None`, and the caller sends
//! `start_tokens_unavailable = meter_unavailable`. Nothing else in the parse
//! changes.

mod table_format;

use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Instant;
#[cfg(test)]
use table_format::O200K_PATTERN;
use table_format::{
    hash, stored_matches, tag, EMPTY, FORMAT, HASH, HEADER_BYTES, MAGIC, O200K_PATTERN_LINEAR,
    RANK_MASK, SLOT_BYTES,
};

/// The longest pre-tokenizer piece the meter merges: 8 MiB (the resource
/// budget's largest input), whose scratch is about 224 MiB.
const MAX_PIECE_BYTES: usize = 8 * 1024 * 1024;

/// The wire method these counts follow.
pub(crate) const METHOD: &str = "o200k_base_v1";

static TABLE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/o200k_table.bin"));

/// The static table, validated once per meter build.
#[derive(Clone, Copy)]
struct Table {
    slots: &'static [u8],
    offsets: &'static [u8],
    arena: &'static [u8],
    mask: usize,
}

fn le_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

impl Table {
    /// The header, the sizes and every slot are checked, so lookups after
    /// this never index out of bounds. A mismatch is `None`, never a panic.
    fn open(table: &'static [u8]) -> Option<Self> {
        if table.get(..4)? != MAGIC || le_u32(table, 4)? != FORMAT || le_u32(table, 8)? != HASH {
            return None;
        }
        let ranks = le_u32(table, 12)? as usize;
        let slot_count = le_u32(table, 16)? as usize;
        let arena_len = le_u32(table, 20)? as usize;
        if !slot_count.is_power_of_two() || slot_count <= ranks {
            return None;
        }
        if ranks > RANK_MASK as usize {
            return None;
        }
        let slots_end = HEADER_BYTES.checked_add(slot_count.checked_mul(SLOT_BYTES)?)?;
        let offsets_end = slots_end.checked_add(ranks.checked_add(1)?.checked_mul(4)?)?;
        if offsets_end.checked_add(arena_len)? != table.len() {
            return None;
        }
        let this = Self {
            slots: &table[HEADER_BYTES..slots_end],
            offsets: &table[slots_end..offsets_end],
            arena: &table[offsets_end..],
            mask: slot_count - 1,
        };
        // Offsets rise strictly (no empty token) and end at the arena's end.
        let mut last = le_u32(this.offsets, 0)?;
        if last != 0 {
            return None;
        }
        for rank in 1..=ranks {
            let offset = le_u32(this.offsets, rank * 4)?;
            if offset <= last {
                return None;
            }
            last = offset;
        }
        if last as usize != arena_len {
            return None;
        }
        // As many occupied slots as ranks, all in range, so free slots remain
        // and a probe always ends. (That every rank is present once is the
        // build's round trip and pinned digest, not checked here.)
        let mut occupied = 0usize;
        for at in 0..slot_count {
            let word = le_u32(this.slots, at * SLOT_BYTES)?;
            if word == EMPTY {
                continue;
            }
            if (word & RANK_MASK) as usize >= ranks {
                return None;
            }
            occupied += 1;
        }
        if occupied != ranks {
            return None;
        }
        Some(this)
    }

    /// The arena offset and stored (transformed) bytes of one rank (bounds
    /// checked at `open`).
    fn stored_token(&self, rank: u32) -> Option<(usize, &'static [u8])> {
        let at = rank as usize * 4;
        let start = le_u32(self.offsets, at)? as usize;
        let end = le_u32(self.offsets, at + 4)? as usize;
        Some((start, self.arena.get(start..end)?))
    }

    /// The rank of exactly these bytes, if they are one token.
    fn rank(&self, bytes: &[u8]) -> Option<u32> {
        let h = hash(bytes);
        let want = tag(h);
        let mut at = (h as usize) & self.mask;
        loop {
            let word = le_u32(self.slots, at * SLOT_BYTES)?;
            if word == EMPTY {
                return None;
            }
            if word & !RANK_MASK == want {
                let rank = word & RANK_MASK;
                let (start, stored) = self.stored_token(rank)?;
                if stored_matches(stored, start, bytes) {
                    return Some(rank);
                }
            }
            at = (at + 1) & self.mask;
        }
    }

    /// Tokens of one pre-tokenized piece: byte-pair merges by lowest rank,
    /// leftmost first (tiktoken's merge order), with a heap so long pieces
    /// stay O(n log n). Every single byte is a token in o200k.
    fn piece_tokens(&self, piece: &[u8]) -> u64 {
        let n = piece.len();
        if n <= 1 || self.rank(piece).is_some() {
            return n.min(1) as u64;
        }
        // Part `i` starts at byte `i` and runs to `next[i]`; `n` ends the list.
        let end = n as u32;
        let mut next: Vec<u32> = (1..=end).collect();
        let mut prev: Vec<u32> = (0..end).map(|i| i.wrapping_sub(1)).collect();
        // The rank of merging part `i` with its successor, as last pushed;
        // `DEAD` once the part was merged into its predecessor.
        const DEAD: u32 = u32::MAX - 1;
        let mut pair: Vec<u32> = vec![u32::MAX; n];
        // Each merge pushes at most two pairs for one pop: sized so the heap
        // never grows (and never reallocates) during a count.
        let mut heap = BinaryHeap::with_capacity(2 * n);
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
        parts
    }
}

/// One built meter. Not `Clone`: there is never a second copy.
pub(crate) struct Meter {
    table: Table,
    pattern: regex::Regex,
}

impl Meter {
    fn build() -> Option<Self> {
        let table = Table::open(TABLE)?;
        let pattern = regex::Regex::new(O200K_PATTERN_LINEAR).ok()?;
        Some(Self { table, pattern })
    }

    /// `encode_ordinary(text).len()`, linear in the text; `None` only when
    /// the count overflows.
    fn count(&mut self, text: &str) -> Option<u64> {
        let mut total: u64 = 0;
        let mut at = 0;
        while let Some(found) = self.pattern.find_at(text, at) {
            let piece = lookahead_piece(text, found.start(), found.end());
            // A piece's merge scratch is about 28 bytes per byte: a piece over
            // the bound is not counted (`meter_unavailable`), never allocated.
            if piece.len() > MAX_PIECE_BYTES {
                return None;
            }
            total = total.checked_add(self.table.piece_tokens(&text.as_bytes()[piece.clone()]))?;
            at = piece.end;
        }
        Some(total)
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
}

/// Built meters alive in the process (a parked page can move threads, so
/// this is process-wide), and the most seen at once. Report-only: the lane
/// and the continuation worker can each hold one, so at most two.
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

/// The most meters ever alive at once in this process (support health;
/// report-only: at most two are expected, the lane and the continuation).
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
    previous: Option<Option<MeterSlot>>,
}

impl Lend {
    pub(crate) fn open(slot: MeterSlot) -> Self {
        let previous = LENT.with(|lent| lent.borrow_mut().replace(slot));
        debug_assert!(previous.is_none(), "start-token lends do not nest");
        Self {
            previous: Some(previous),
        }
    }

    /// Ends the lend and hands the slot back for the next step of the page.
    pub(crate) fn close(mut self) -> MeterSlot {
        let previous = self.previous.take().flatten();
        LENT.with(|lent| std::mem::replace(&mut *lent.borrow_mut(), previous))
            .unwrap_or_default()
    }
}

impl Drop for Lend {
    /// A lend that was not closed (the page completed, failed or unwound)
    /// drops its meter here.
    fn drop(&mut self) {
        if let Some(previous) = self.previous.take() {
            let lent = LENT.with(|lent| std::mem::replace(&mut *lent.borrow_mut(), previous));
            drop(lent);
        }
    }
}

/// Tokens of `text` under the lent meter, building it on first use.
/// `None`: no lend open, or the meter is unavailable on this page.
pub(crate) fn count(text: &str) -> Option<u64> {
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
        match catch_unwind(AssertUnwindSafe(|| meter.count(text))) {
            Ok(Some(tokens)) => Some(tokens),
            Ok(None) => {
                crate::local_resource_diagnostics::start_token_meter_event(MeterEvent::CountFailed);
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
    CountFailed,
    Panicked,
    OutOfScope,
    LentAtBoundary,
    /// A built meter alive anywhere in the process at a boundary (the
    /// continuation worker's own is allowed: report-only).
    AliveAtBoundary,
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
    if with_built(|built| built[0].load(Relaxed)) != 0 {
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
    meter.count(text)
}

#[cfg(test)]
mod tests;
