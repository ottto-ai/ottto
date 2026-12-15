//! Codex fresh-data probe answers that stay settled across passes, kept in
//! process RAM beside the header facts, and the page-scoped probe that reads
//! and fills them.
//!
//! The selector probes every queued Codex file on a page with no fresh data,
//! and each probe reads the file's committed head in its own read
//! transaction. The traversal is reloaded every pass, so only a cache owned
//! by the process can carry an answer to the next pass. It keeps one kind of
//! answer only: `false` where a readable committed head matched the file
//! physically AND the index entry's size equals the file's length. That
//! answer stays today's answer even if the head is unreadable later, because
//! the size fallback agrees with it. Every other answer (`true`, an error, no
//! store, an absent or metadata-only head, or a head match with a size
//! mismatch) is probed live on every call.
//!
//! A hit needs the file's current metadata and index entry to equal what the
//! cached answer saw; both are read again on every call. A commit that may
//! change a head drops that file's answer (the route's head-write log for
//! this kind); another store, an unknown log or a new session drops them all.
//! Dropping answers only means probing live again, as without this cache.

use super::{codex_fresh_answer, codex_fresh_data_pending};
use crate::heap_layout_bound::Counter;
use crate::snapshots::codex_file_join::HeaderCache;
use crate::snapshots::discovery::candidate_open::unix_nanos;
use crate::snapshots::sampled_scan::{codex_cursor, SharedCache};
use crate::snapshots::{local_index_key, state_v2, ScanIndex, ScanTraversalPath};
use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// The smallest fill buffer a page allocates.
const FILL_CHUNK: usize = 64;

/// What one settled `false` saw: the physical fields the head comparison
/// reads and the index entry's size.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ProbeFact {
    inode: u64,
    length: u64,
    /// Modified time, nanoseconds from the epoch.
    modified: i64,
    /// Birth time, nanoseconds from the epoch; `u64::MAX` when unknown.
    birth: u64,
    entry_size: u64,
}
impl ProbeFact {
    /// `None` when a field has no exact encoding here; such a file is never
    /// cached and is always probed live.
    fn of(metadata: &fs::Metadata, entry_size: u64) -> Option<Self> {
        let nanos = metadata.mtime_nsec();
        if !(0..1_000_000_000).contains(&nanos) {
            return None;
        }
        let modified =
            i64::try_from(i128::from(metadata.mtime()) * 1_000_000_000 + i128::from(nanos)).ok()?;
        let birth = match metadata.created().ok().and_then(unix_nanos) {
            None => u64::MAX,
            Some(u64::MAX) => return None,
            Some(nanos) => nanos,
        };
        Some(Self {
            inode: metadata.ino(),
            length: metadata.len(),
            modified,
            birth,
            entry_size,
        })
    }
}

#[derive(Debug, Default)]
struct ProbeEntry {
    key: Box<str>,
    fact: ProbeFact,
}

/// Settled `false` answers by index key. A sorted vector, not a map: each
/// answer costs its slot and its key bytes, and nothing per tree node.
#[derive(Debug, Default)]
pub(in crate::snapshots) struct FreshProbeMemo {
    /// Sorted by key.
    entries: Vec<ProbeEntry>,
    /// This page's new answers, merged into `entries` when the page ends.
    fills: Vec<ProbeEntry>,
    /// Bytes of every key in `entries` and `fills`, charged at insertion.
    key_bytes: usize,
    /// The store whose committed heads the answers were checked against.
    route: Option<PathBuf>,
}
impl FreshProbeMemo {
    /// Resident bytes: both vectors' slots, every key and the route.
    pub(in crate::snapshots) fn charged_bytes(&self) -> Option<usize> {
        Self::slot_bytes(self.entries.capacity(), self.fills.capacity())?
            .checked_add(self.key_bytes)?
            .checked_add(self.route.as_ref().map_or(0, PathBuf::capacity))
    }
    /// Paths that left the roster (a removed source, or retired, archived
    /// or deleted files) leave the memo too.
    pub(in crate::snapshots) fn retain_roster(&mut self, paths: &VecDeque<PathBuf>) {
        // The roster keeps the complete-string sort order.
        self.retain(|key| {
            paths
                .binary_search_by(|path| path.as_os_str().cmp(Path::new(key).as_os_str()))
                .is_ok()
        });
    }
    fn slot_bytes(entries: usize, fills: usize) -> Option<usize> {
        entries
            .checked_add(fills)?
            .checked_mul(size_of::<ProbeEntry>())
    }
    fn retain(&mut self, mut keep: impl FnMut(&str) -> bool) {
        let key_bytes = &mut self.key_bytes;
        let mut kept = |entry: &ProbeEntry| {
            let stays = keep(&entry.key);
            if !stays {
                *key_bytes = key_bytes.saturating_sub(entry.key.len());
            }
            stays
        };
        self.entries.retain(&mut kept);
        self.fills.retain(&mut kept);
    }
    /// Before a page's first lookup: drop the answers whose head a commit
    /// may have changed, or all of them when `route` is another store or
    /// `changed` is unknown (`None`). A page that never finished leaves no
    /// fills behind.
    fn begin_page(&mut self, route: &Path, changed: Option<Vec<String>>) {
        let unfinished = std::mem::take(&mut self.fills);
        self.key_bytes = unfinished.iter().fold(self.key_bytes, |bytes, fill| {
            bytes.saturating_sub(fill.key.len())
        });
        match changed {
            Some(keys) if self.route.as_deref() == Some(route) => {
                if !keys.is_empty() {
                    let keys = keys.into_iter().collect::<BTreeSet<_>>();
                    self.retain(|key| !keys.contains(key));
                }
            }
            _ => {
                self.entries = Vec::new();
                self.key_bytes = 0;
                self.route = Some(route.to_owned());
            }
        }
    }
    fn holds(&self, key: &str, seen: &ProbeFact) -> bool {
        self.entries
            .binary_search_by(|entry| (*entry.key).cmp(key))
            .is_ok_and(|at| self.entries[at].fact == *seen)
    }
    /// The charge once one more answer under a `key_len`-byte key is
    /// cached: the fill buffer grows, and the entries take every fill when
    /// the page ends.
    fn charge_with_fill(&self, key_len: usize) -> Option<usize> {
        let fills = self.fills.len().checked_add(1)?;
        let fill_slots = if fills > self.fills.capacity() {
            Self::grown(self.fills.capacity())
        } else {
            self.fills.capacity()
        };
        let merged = self
            .entries
            .capacity()
            .max(self.entries.len().checked_add(fills)?);
        Self::slot_bytes(merged, fill_slots)?
            .checked_add(self.key_bytes)?
            .checked_add(key_len)?
            .checked_add(self.route.as_ref().map_or(0, PathBuf::capacity))
    }
    fn grown(capacity: usize) -> usize {
        capacity.saturating_mul(2).max(FILL_CHUNK)
    }
    fn fill(&mut self, key: String, fact: ProbeFact) {
        if self.fills.len() == self.fills.capacity() {
            let additional = Self::grown(self.fills.capacity()) - self.fills.len();
            self.fills.reserve_exact(additional);
        }
        let key = key.into_boxed_str();
        self.key_bytes = self.key_bytes.saturating_add(key.len());
        self.fills.push(ProbeEntry { key, fact });
    }
    /// Merges this page's fills into the sorted entries, in place.
    fn finish_page(&mut self) {
        let mut fills = std::mem::take(&mut self.fills);
        if fills.is_empty() {
            return;
        }
        fills.sort_unstable_by(|a, b| a.key.cmp(&b.key));
        // A file probed twice on one page: either answer is settled.
        let mut dropped = 0usize;
        fills.dedup_by(|later, earlier| {
            let same = later.key == earlier.key;
            if same {
                dropped = dropped.saturating_add(later.key.len());
            }
            same
        });
        let entries = &mut self.entries;
        fills.retain(
            |fill| match entries.binary_search_by(|entry| entry.key.cmp(&fill.key)) {
                Ok(at) => {
                    entries[at].fact = fill.fact;
                    dropped = dropped.saturating_add(fill.key.len());
                    false
                }
                Err(_) => true,
            },
        );
        self.key_bytes = self.key_bytes.saturating_sub(dropped);
        // Merge from the back: [0, i) old entries still in place, [i, k)
        // free slots, one per fill left, [k, ..) merged.
        let old = self.entries.len();
        self.entries.reserve_exact(fills.len());
        self.entries
            .resize_with(old + fills.len(), ProbeEntry::default);
        let (mut i, mut k) = (old, old + fills.len());
        while let Some(fill) = fills.pop() {
            while i > 0 && self.entries[i - 1].key > fill.key {
                i -= 1;
                k -= 1;
                self.entries.swap(i, k);
            }
            k -= 1;
            self.entries[k] = fill;
        }
    }
    /// Tests only: one page that caches a settled answer for each of `keys`
    /// (with a synthetic fact per key), after taking `changed` on `route`.
    #[cfg(test)]
    pub(in crate::snapshots) fn fill_page_for_test(
        &mut self,
        route: &Path,
        changed: Option<Vec<String>>,
        keys: impl IntoIterator<Item = String>,
    ) {
        self.begin_page(route, changed);
        for key in keys {
            let fact = ProbeFact {
                length: key.len() as u64,
                entry_size: key.len() as u64,
                ..ProbeFact::default()
            };
            self.fill(key, fact);
        }
        self.finish_page();
    }
    /// Tests only: whether `key` has a cached answer.
    #[cfg(test)]
    pub(in crate::snapshots) fn contains_for_test(&self, key: &str) -> bool {
        self.entries
            .binary_search_by(|entry| (*entry.key).cmp(key))
            .is_ok()
    }
    /// Answers cached now (tests).
    #[cfg(test)]
    pub(in crate::snapshots) fn len_for_test(&self) -> usize {
        self.entries.len() + self.fills.len()
    }
    /// The heap counted entry by entry (tests): `charged_bytes` keeps it
    /// at insertion and removal instead.
    #[cfg(test)]
    pub(in crate::snapshots) fn walked_bytes_for_test(&self) -> Option<usize> {
        let keys = self
            .entries
            .iter()
            .chain(&self.fills)
            .map(|entry| entry.key.len())
            .sum::<usize>();
        Self::slot_bytes(self.entries.capacity(), self.fills.capacity())?
            .checked_add(keys)?
            .checked_add(self.route.as_ref().map_or(0, PathBuf::capacity))
    }
}

impl crate::heap_layout_bound::HeapLayoutBound for FreshProbeMemo {
    fn heap_bound(&self, c: &mut Counter) -> Option<()> {
        c.add(self.charged_bytes()?)
    }
}

/// Whether `growth` more bytes fit the state budget beside the header facts
/// and the answers already cached (`HeaderCache::charge` counts both).
fn fits_beside(headers: &HeaderCache, growth: usize) -> bool {
    let mut c = Counter::new(codex_cursor::state_budget());
    headers
        .charge(&mut c)
        .and_then(|()| c.add(growth))
        .is_some()
}

/// One selecting page's fresh-data probe: today's answer for every input,
/// from the memo when the file and its index entry are what a settled
/// answer saw.
pub(in crate::snapshots) struct FreshProbePage<'a> {
    /// The cache and the store stamp at the page's start; `None`: the page
    /// probes live and leaves the memo alone.
    memo: Option<(&'a SharedCache, (u64, u64))>,
}
impl<'a> FreshProbePage<'a> {
    /// Before the page's first probe. No cache (audit, fixtures), or a head
    /// read that would hold now, makes a page that neither reads nor fills
    /// the memo.
    pub(in crate::snapshots) fn begin(cache: Option<&'a SharedCache>, index: &ScanIndex) -> Self {
        #[cfg(test)]
        let cache = cache.filter(|_| !BYPASS.with(std::cell::Cell::get));
        let memo = cache.and_then(|cache| {
            let (route, stamp) = state_v2::head_read_ready(index)?;
            // No commit runs inside selection, so the log taken here covers
            // every head this page can read.
            let owner = std::ptr::from_ref::<SharedCache>(cache).addr();
            let changed =
                state_v2::take_head_writes(&route, state_v2::HeadLogConsumer::FreshProbe, owner)
                    .ok()
                    .flatten();
            cache.with_cursor(|cursor| cursor.headers.fresh_probes.begin_page(&route, changed))?;
            Some((cache, stamp))
        });
        #[cfg(test)]
        if cache.is_some() && memo.is_none() {
            count_page(0);
        }
        Self { memo }
    }

    /// `codex_fresh_data_pending`, answered from the memo when it can be.
    pub(in crate::snapshots) fn pending(
        &self,
        candidate: &ScanTraversalPath,
        index: &ScanIndex,
    ) -> bool {
        let Some((cache, _)) = self.memo else {
            return codex_fresh_data_pending(candidate, index);
        };
        let key = local_index_key(&candidate.path);
        let entry_size = index.files.get(&key).map(|entry| entry.size_bytes);
        if entry_size.is_none() && !candidate.watcher_hint {
            return false;
        }
        let Ok(metadata) = fs::symlink_metadata(&candidate.path) else {
            return false;
        };
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return false;
        }
        let seen = entry_size.and_then(|size| ProbeFact::of(&metadata, size));
        if let Some(seen) = &seen {
            if cache.with_cursor(|cursor| cursor.headers.fresh_probes.holds(&key, seen))
                == Some(true)
            {
                #[cfg(test)]
                HITS.with(|hits| hits.set(hits.get() + 1));
                return false;
            }
        }
        #[cfg(test)]
        MISSES.with(|misses| misses.set(misses.get() + 1));
        let (pending, settled) = codex_fresh_answer(index, &key, entry_size, &metadata);
        #[cfg(test)]
        count_page(if settled { 1 } else { 2 });
        if let Some(seen) = seen.filter(|_| settled) {
            cache.with_cursor(|cursor| {
                let headers = &mut cursor.headers;
                let growth = headers
                    .fresh_probes
                    .charge_with_fill(key.len())
                    .and_then(|after| after.checked_sub(headers.fresh_probes.charged_bytes()?));
                // Over the budget the answer is not cached: probed live.
                if growth.is_some_and(|growth| fits_beside(&*headers, growth)) {
                    headers.fresh_probes.fill(key, seen);
                }
            });
        }
        pending
    }

    /// After the page's last probe: its answers join the memo.
    pub(in crate::snapshots) fn finish(self, index: &ScanIndex) {
        let Some((cache, stamp)) = self.memo else {
            return;
        };
        debug_assert!(
            state_v2::head_read_ready(index).map_or(true, |(_, now)| now == stamp),
            "the store moved during selection"
        );
        cache.with_cursor(|cursor| cursor.headers.fresh_probes.finish_page());
    }
}

#[cfg(test)]
thread_local! {
    /// Tests only: every page probes live, as with no memo.
    static BYPASS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Tests only: memo-page probes that missed and ran live.
    static MISSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Tests only: memo-page probes answered from the memo.
    static HITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Tests only: [pages with a cache that probed live because a head read
    /// would hold, live answers that were settled, live answers that were not].
    static PAGE_COUNTS: std::cell::Cell<[usize; 3]> = const { std::cell::Cell::new([0; 3]) };
}
#[cfg(test)]
fn count_page(slot: usize) {
    PAGE_COUNTS.with(|counts| {
        let mut now = counts.get();
        now[slot] += 1;
        counts.set(now);
    });
}
/// Tests only: [live pages, settled misses, unsettled misses] since the last
/// call.
#[cfg(test)]
pub(in crate::snapshots) fn take_page_counts_for_test() -> [usize; 3] {
    PAGE_COUNTS.with(|counts| counts.replace([0; 3]))
}
/// Tests only: `run` with every page probing live, the comparison arm.
#[cfg(test)]
pub(in crate::snapshots) fn without_memo_for_test<T>(run: impl FnOnce() -> T) -> T {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            BYPASS.with(|bypass| bypass.set(self.0));
        }
    }
    let _reset = Reset(BYPASS.with(|bypass| bypass.replace(true)));
    run()
}
/// Tests only: (hits, misses) of memo pages since the last call.
#[cfg(test)]
pub(in crate::snapshots) fn take_counts_for_test() -> (usize, usize) {
    (
        HITS.with(|hits| hits.replace(0)),
        MISSES.with(|misses| misses.replace(0)),
    )
}
