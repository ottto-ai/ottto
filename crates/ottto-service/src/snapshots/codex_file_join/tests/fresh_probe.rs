//! Tests for the Codex fresh-data probe's settled answers across passes
//! (unix only). Every answer must equal the live probe's on the same inputs;
//! each case changes one input and fails by assertion if the guard that
//! covers that input is removed.

use super::super::*;
use crate::snapshots::discovery::traversal::fresh_probe::{
    take_counts_for_test, without_memo_for_test, FreshProbePage,
};
use crate::snapshots::sampled_scan::SharedCache;
use crate::snapshots::StateV2ColdSession;
use std::io::Write;
use std::time::{Duration, SystemTime};

/// How a store's committed head for a file compares with the file.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Head {
    /// Physical facts of the file as it is now.
    Matching,
    /// Physical facts of another object.
    Mismatching,
    /// No head.
    Absent,
}
use Head::{Absent, Matching, Mismatching};

/// Plain rollouts under `root/sessions`, the index entry size each page
/// reads for them, and one process cache.
struct Fixture {
    root: crate::test_scratch::ScratchDir,
    paths: Vec<PathBuf>,
    sizes: Vec<u64>,
    /// A file no rollout shares an inode with: a mismatching head's facts.
    decoy: PathBuf,
    cache: Arc<SharedCache>,
}
/// One state store over the fixture's files.
struct Store {
    session: StateV2ColdSession,
    index: ScanIndex,
}
/// One selecting page: the memo's answers, the live probe's on the same
/// inputs, and the memo's (hits, misses) and head reads.
#[derive(Debug)]
struct Page {
    memo: Vec<bool>,
    live: Vec<bool>,
    counts: (usize, usize),
    reads: usize,
}

fn rollout(sessions: &Path, n: usize) -> PathBuf {
    let id = format!("0199a1b2-c3d4-7e5f-8a9b-{n:012x}");
    let path = sessions.join(format!("rollout-2026-10-01T10-00-00-{id}.jsonl"));
    let header = json!({"type":"session_meta","timestamp":"2026-10-01T10:00:00Z",
        "payload":{"id":id,"timestamp":"2026-10-01T10:00:00Z"}});
    fs::write(&path, format!("{header}\n")).unwrap();
    path
}
fn set_modified(path: &Path, modified: SystemTime) {
    fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(modified))
        .unwrap();
}
fn modified(path: &Path) -> SystemTime {
    fs::metadata(path).unwrap().modified().unwrap()
}
/// `run` with its head reads failing, as an unreadable head does.
fn reads_failing<T>(failing: bool, run: impl FnOnce() -> T) -> T {
    if !failing {
        return run();
    }
    let (calls, fail) = state_v2::LOAD_HEAD_CALLS.get();
    state_v2::LOAD_HEAD_CALLS.set((calls, Some(calls + 1)));
    let value = run();
    let (calls, _) = state_v2::LOAD_HEAD_CALLS.get();
    state_v2::LOAD_HEAD_CALLS.set((calls, fail));
    value
}

impl Fixture {
    /// `files` rollouts, then a hard link to each of `links`.
    fn new(files: usize, links: &[usize]) -> Self {
        // State v2 refuses a store under a symlinked or shared ancestor.
        let root = crate::test_scratch::ScratchDir::canonical("codex-fresh-probe");
        let sessions = root.join("sessions");
        fs::create_dir_all(&sessions).unwrap();
        let mut paths = (0..files)
            .map(|n| rollout(&sessions, n))
            .collect::<Vec<_>>();
        for (k, &target) in links.iter().enumerate() {
            let link = sessions.join(format!(
                "rollout-2026-10-01T10-00-00-0199a1b2-c3d4-7e5f-8a9b-{:012x}.jsonl",
                0x100 + k
            ));
            fs::hard_link(&paths[target], &link).unwrap();
            paths.push(link);
        }
        let decoy = root.join("decoy");
        fs::write(&decoy, b"decoy\n").unwrap();
        let sizes = paths
            .iter()
            .map(|path| fs::metadata(path).unwrap().len())
            .collect();
        Self {
            root,
            paths,
            sizes,
            decoy,
            cache: Arc::new(SharedCache::default()),
        }
    }
    fn sessions(&self) -> PathBuf {
        self.root.join("sessions")
    }
    fn key(&self, n: usize) -> String {
        local_index_key(&self.paths[n])
    }
    fn accept(&self, index: &mut ScanIndex) {
        for (n, size) in self.sizes.iter().enumerate() {
            index.files.insert(
                self.key(n),
                ScanIndexEntry {
                    size_bytes: *size,
                    ..Default::default()
                },
            );
        }
    }
    fn candidates(&self) -> Vec<ScanTraversalPath> {
        self.paths
            .iter()
            .map(|path| ScanTraversalPath {
                scan_root: self.sessions(),
                path: path.clone(),
                census_member: true,
                watcher_hint: false,
            })
            .collect()
    }
    /// Stages `n`'s head for the next commit on `index`'s store.
    fn stage(&self, index: &ScanIndex, n: usize, head: Head) {
        let facts_of = match head {
            Matching => &self.paths[n],
            Mismatching => &self.decoy,
            Absent => return,
        };
        let route = state_v2::runtime_path(index).unwrap().unwrap();
        let key = self.key(n);
        let staged = state_v2::StagedFile {
            revision: 1,
            head: b"head".to_vec(),
            ..Default::default()
        };
        state_v2::stage_tail(&route, &key, staged).unwrap();
        let file = fs::File::open(facts_of).unwrap();
        let inventory = state_v2::InventoryFacts {
            owner: format!("0199a1b2-c3d4-7e5f-8a9b-{n:012x}"),
            created_unix_ms: Some(1),
            stamp: sampled_scan::codex_cursor::OpenStamp::capture(&file)
                .unwrap()
                .content_stamp(),
            read_bytes: 1,
        };
        let observation = state_v2::Observation {
            inventory: Some(inventory),
            ..Default::default()
        };
        state_v2::observe_tails(&route, vec![(key, observation)]).unwrap();
    }
    /// A store under `root/<name>` with one committed head per `heads`.
    fn store(&self, name: &str, heads: &[Head]) -> Store {
        let state = self.root.join(name);
        crate::test_scratch::create_private_dir(&state).unwrap();
        let (session, mut index) = StateV2ColdSession::publish(
            crate::snapshots::scan_index_persistence::Source::Codex,
            &ScanIndex::default(),
            &state,
        );
        self.accept(&mut index);
        for (n, head) in heads.iter().enumerate() {
            self.stage(&index, n, *head);
        }
        let mut index = session.save_reload(&mut index);
        self.accept(&mut index);
        Store { session, index }
    }
    /// One selecting page on `index` with `cache`. `during` runs after the
    /// page began and before its first probe.
    fn page_on(
        &self,
        cache: &SharedCache,
        index: &ScanIndex,
        failing: bool,
        during: impl FnOnce(),
    ) -> Page {
        take_counts_for_test();
        let before = state_v2::LOAD_HEAD_CALLS.get().0;
        let probe = FreshProbePage::begin(Some(cache), index);
        during();
        let candidates = self.candidates();
        let memo = candidates
            .iter()
            .map(|candidate| reads_failing(failing, || probe.pending(candidate, index)))
            .collect::<Vec<_>>();
        probe.finish(index);
        let reads = state_v2::LOAD_HEAD_CALLS.get().0 - before;
        let counts = take_counts_for_test();
        let live = candidates
            .iter()
            .map(|candidate| {
                reads_failing(failing, || {
                    crate::snapshots::codex_fresh_data_pending(candidate, index)
                })
            })
            .collect();
        Page {
            memo,
            live,
            counts,
            reads,
        }
    }
    fn page(&self, index: &ScanIndex) -> Page {
        self.page_on(&self.cache, index, false, || {})
    }
}
impl Store {
    /// Commits `n`'s new head through the store's save.
    fn commit(&mut self, fixture: &Fixture, n: usize, head: Head) {
        fixture.stage(&self.index, n, head);
        self.index = self.session.save_reload(&mut self.index);
        fixture.accept(&mut self.index);
    }
    /// The store reopened as a new session, as after a failed write.
    fn reopen(&mut self, fixture: &Fixture) {
        state_v2::mark_reload_for_test(&self.index);
        self.index = ScanIndex::load(self.session.path()).unwrap();
        fixture.accept(&mut self.index);
    }
    /// A fresh graph from the store, as every pass loads one.
    fn reload(&mut self, fixture: &Fixture) {
        self.index = ScanIndex::load(self.session.path()).unwrap();
        fixture.accept(&mut self.index);
    }
    fn route(&self) -> PathBuf {
        state_v2::runtime_path(&self.index).unwrap().unwrap()
    }
}
/// The memo's answers are the live probe's, which are `expected`.
#[track_caller]
fn same(case: &str, page: &Page, expected: &[bool]) {
    assert_eq!(page.memo, page.live, "{case}: memo and live probe differ");
    assert_eq!(page.live, expected, "{case}: live answers");
}

/// [regress] Each input the probe reads changes alone after its answer was
/// cached, and the memo still answers as the live probe does: the file's
/// stamp, its committed head (a commit, or a staged head published at
/// exit), the head's readability (before and after the fill), the store's
/// presence and the index entry's size.
#[test]
fn settled_answers_follow_the_live_probe_through_each_change() {
    // Stamp: an append-free touch forward, then the stamp restored.
    {
        let fx = Fixture::new(2, &[]);
        let store = fx.store("state", &[Matching, Matching]);
        let first = fx.page(&store.index);
        same("first", &first, &[false, false]);
        assert_eq!(first.counts, (0, 2), "the first page probes live");
        let warm = fx.page(&store.index);
        same("warm", &warm, &[false, false]);
        assert_eq!((warm.counts, warm.reads), ((2, 0), 0), "answers carry over");
        let original = modified(&fx.paths[0]);
        set_modified(&fx.paths[0], original + Duration::from_secs(1));
        let touched = fx.page(&store.index);
        same("touched", &touched, &[true, false]);
        assert_eq!(touched.counts, (1, 1));
        set_modified(&fx.paths[0], original);
        same("restored", &fx.page(&store.index), &[false, false]);
    }
    // Head only: a commit rewrites the head to another object's facts on an
    // unchanged file and entry, then back.
    {
        let fx = Fixture::new(2, &[]);
        let mut store = fx.store("state", &[Matching, Matching]);
        fx.page(&store.index);
        assert_eq!(fx.page(&store.index).counts, (2, 0));
        store.commit(&fx, 0, Mismatching);
        same("rewritten head", &fx.page(&store.index), &[true, false]);
        store.commit(&fx, 0, Matching);
        same("head restored", &fx.page(&store.index), &[false, false]);
    }
    // Head only: a grown file's new head is staged but not committed (the
    // committed head is stale), then the exit commit publishes it.
    {
        let mut fx = Fixture::new(2, &[]);
        let mut store = fx.store("state", &[Matching, Matching]);
        fx.page(&store.index);
        fs::OpenOptions::new()
            .append(true)
            .open(&fx.paths[0])
            .unwrap()
            .write_all(b"{}\n")
            .unwrap();
        fx.sizes[0] = fs::metadata(&fx.paths[0]).unwrap().len();
        fx.accept(&mut store.index);
        fx.stage(&store.index, 0, Matching);
        same("staged", &fx.page(&store.index), &[true, false]);
        state_v2::BaselineRelease::new(&store.route(), &store.index)
            .commit_tail()
            .unwrap();
        store.reload(&fx);
        same("published", &fx.page(&store.index), &[false, false]);
        let warm = fx.page(&store.index);
        same("published warm", &warm, &[false, false]);
        assert_eq!(warm.counts, (2, 0));
    }
    // Readability: a head that does not match the file is unreadable when
    // first probed (the size fallback says unchanged), then readable.
    {
        let fx = Fixture::new(2, &[]);
        let store = fx.store("state", &[Mismatching, Matching]);
        let unreadable = fx.page_on(&fx.cache, &store.index, true, || {});
        same("unreadable", &unreadable, &[false, false]);
        assert_eq!(unreadable.counts, (0, 2));
        same("readable", &fx.page(&store.index), &[true, false]);
    }
    // Entry only: no head, so the size fallback answers; only the entry's
    // size changes.
    {
        let mut fx = Fixture::new(2, &[]);
        let mut store = fx.store("state", &[Absent, Matching]);
        same("no head", &fx.page(&store.index), &[false, false]);
        fx.sizes[0] += 1;
        fx.accept(&mut store.index);
        same(
            "no head, entry grew",
            &fx.page(&store.index),
            &[true, false],
        );
        fx.sizes[0] -= 1;
        fx.accept(&mut store.index);
        same(
            "no head, entry back",
            &fx.page(&store.index),
            &[false, false],
        );
    }
    // Readability after a fill: the head matches but the entry's size does
    // not, so the answer is not settled; then reads fail, injected or
    // because the session is marked for reload mid-page.
    {
        let mut fx = Fixture::new(2, &[]);
        let mut store = fx.store("state", &[Matching, Matching]);
        fx.sizes[0] += 1;
        fx.accept(&mut store.index);
        same("size differs", &fx.page(&store.index), &[false, false]);
        let failing = fx.page_on(&fx.cache, &store.index, true, || {});
        same("reads fail", &failing, &[true, false]);
        assert_eq!(failing.counts, (1, 1));
        let index = store.index.clone();
        let reloading = fx.page_on(&fx.cache, &index, false, || {
            state_v2::mark_reload_for_test(&index)
        });
        same("reload", &reloading, &[true, false]);
        drop(index);
        store.reopen(&fx);
        // No store: the page neither reads nor fills the memo.
        fx.page(&store.index);
        let mut bare = store.index.clone();
        bare.v2_mut().persistence_v2 = None;
        let storeless = fx.page(&bare);
        same("no store", &storeless, &[true, false]);
        assert_eq!(storeless.counts, (0, 0));
    }
}

/// [regress] Answers never cross stores, sessions, consumer kinds or
/// caches: (a) stores alternating A, B, A, B with the same files; (b) the
/// same store reopened as a new session, as a forgotten and re-added
/// account's store is; (c) a new session resets the header inventory's log
/// and this one's, and neither kind drains the other; (d) a second cache on
/// the same store takes this kind's log first.
#[test]
fn settled_answers_never_cross_stores_sessions_or_caches() {
    let fx = Fixture::new(2, &[]);
    let a = fx.store("a", &[Matching, Matching]);
    let mut b = fx.store("b", &[Mismatching, Matching]);
    for (name, index, expected) in [
        ("A", &a.index, [false, false]),
        ("B", &b.index, [true, false]),
        ("A again", &a.index, [false, false]),
        ("B again", &b.index, [true, false]),
    ] {
        let page = fx.page(index);
        same(name, &page, &expected);
        assert_eq!(page.counts, (0, 2), "{name}: another store's answers");
    }
    drop(a);

    // (b) The same store as a new session: every first probe runs live.
    fx.page(&b.index);
    assert_eq!(fx.page(&b.index).counts, (1, 1));
    b.reopen(&fx);
    let reopened = fx.page(&b.index);
    same("reopened", &reopened, &[true, false]);
    assert_eq!(reopened.counts, (0, 2), "a new session drops every answer");

    // (c) Kinds keep separate logs and a new session resets both.
    let route = b.route();
    let inventory = SharedCache::default();
    let owner = std::ptr::from_ref(&inventory).addr();
    let take =
        || state_v2::take_head_writes(&route, state_v2::HeadLogConsumer::Inventory, owner).unwrap();
    assert_eq!(take(), None, "the inventory's first take");
    assert_eq!(fx.page(&b.index).counts, (1, 1));
    assert_eq!(take(), Some(Vec::new()), "a probe page leaves it alone");
    b.reopen(&fx);
    assert_eq!(take(), None, "a new session resets the inventory's log");
    let reset = fx.page(&b.index);
    same("reset", &reset, &[true, false]);
    assert_eq!(reset.counts, (0, 2), "and this kind's");

    // (d) Cache X caches `0`; a commit for `0` moves its head to a new
    // mtime at the same length, and the mtime is restored. Cache Y takes the
    // log first; X then knows nothing of what changed.
    let mut a = fx.store("a2", &[Matching, Matching]);
    fx.page(&a.index);
    assert_eq!(fx.page(&a.index).counts, (2, 0));
    let original = modified(&fx.paths[0]);
    set_modified(&fx.paths[0], original + Duration::from_secs(1));
    a.commit(&fx, 0, Matching);
    set_modified(&fx.paths[0], original);
    let y = SharedCache::default();
    same(
        "cache Y",
        &fx.page_on(&y, &a.index, false, || {}),
        &[true, false],
    );
    let x = fx.page(&a.index);
    same("cache X", &x, &[true, false]);
    assert_eq!(x.counts, (0, 2), "another cache took the log");
}

/// [regress] Paths that leave the roster leave the memo on the header
/// inventory's next prune: one file, then a forgotten account's whole slot.
#[test]
fn settled_answers_leave_with_the_roster() {
    let fx = Fixture::new(4, &[]);
    let store = fx.store("state", &[Matching; 4]);
    let roster = |keep: &[usize]| keep.iter().map(|n| fx.key(*n)).collect::<BTreeSet<_>>();
    let cached = || {
        fx.cache
            .with_cursor(|cursor| cursor.headers.fresh_probes.len_for_test())
            .unwrap()
    };
    fx.page(&store.index);
    assert_eq!(fx.page(&store.index).counts, (4, 0));
    header_cache_tests::page(&fx.root, &roster(&[0, 1, 2]), &fx.cache);
    assert_eq!(cached(), 3);
    let pruned = fx.page(&store.index);
    same("pruned", &pruned, &[false; 4]);
    assert_eq!(pruned.counts, (3, 1), "the removed path probes live");
    // The account owning `0` and `1` is forgotten: its slot's paths leave.
    header_cache_tests::page(&fx.root, &roster(&[2, 3]), &fx.cache);
    assert_eq!(cached(), 2, "no answer for the forgotten slot remains");
    assert!(fx
        .cache
        .with_cursor(
            |cursor| !cursor.headers.fresh_probes.contains_for_test(&fx.key(0))
                && !cursor.headers.fresh_probes.contains_for_test(&fx.key(1))
        )
        .unwrap());
    assert_eq!(fx.page(&store.index).counts, (2, 2));
}

/// A deterministic xorshift generator.
struct Rng(u64);
impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

/// The selector's choice on `index` (selected flags and the queue left),
/// with `cache` as the process cache.
fn selected(
    fx: &Fixture,
    index: &ScanIndex,
    cache: &SharedCache,
) -> (BTreeMap<String, (bool, bool)>, Vec<PathBuf>) {
    let roots = [fx.sessions()];
    let census_turn = crate::snapshots::codex_census_turn_was_last(&roots);
    let scan = OwnedSourceScan::new_with_recovery_priority(
        SnapshotSource::Codex,
        &roots,
        index.clone(),
        "2026-10-07T12:00:00Z",
        crate::snapshots::BACKFILL_WINDOW_DAYS,
        2,
        None,
        &[],
        false,
        &mut crate::snapshot_watcher::ListingRequest::default(),
        false,
        &[],
        Some((
            cache,
            &crate::transcript_acquisition::Scope("fresh-probe-oracle".into()),
        )),
        false,
    );
    // Both arms start from the same census turn.
    crate::snapshots::note_codex_census_turn(&roots, census_turn);
    let queue = scan
        .index
        .traversal
        .as_ref()
        .map(|traversal| {
            traversal
                .pending_candidates
                .iter()
                .map(|candidate| candidate.path.clone())
                .collect()
        })
        .unwrap_or_default();
    (scan.selected_flags.clone(), queue)
}

/// [regress] Equivalence oracle: on a seeded random schedule over passes,
/// each with a fresh graph, the memo answers every probe call as the live
/// probe does, and the selector chooses the same page with and without it.
/// The schedule mixes mtime moves at the same length, restored-mtime
/// same-size edits, head-only commits, unreadable heads (failed reads and a
/// session marked for reload mid-page), a page with no store, entry-size
/// changes, absent heads, store switches A and B, a hard link whose head
/// differs from its target's, and new sessions.
#[test]
fn settled_answers_match_the_live_probe_on_a_random_schedule() {
    // `5` is a hard link to `0`; `3` has no head on A, `4` none on B.
    let mut fx = Fixture::new(5, &[0]);
    let mut stores = [
        fx.store(
            "a",
            &[Matching, Matching, Matching, Absent, Matching, Mismatching],
        ),
        fx.store(
            "b",
            &[Mismatching, Matching, Matching, Matching, Absent, Matching],
        ),
    ];
    let originals = fx
        .paths
        .iter()
        .map(|path| modified(path))
        .collect::<Vec<_>>();
    let live_cache = SharedCache::default();
    let mut rng = Rng(0x5eed_c0de_f00d_0001);
    let (mut current, mut hits, mut misses, mut pages) = (0, 0, 0, 0);
    for pass in 0..48 {
        stores[current].reload(&fx);
        let n = rng.below(fx.paths.len());
        let (mut failing, mut reload, mut storeless) = (false, false, false);
        match rng.below(10) {
            0 => set_modified(
                &fx.paths[n],
                modified(&fx.paths[n]) + Duration::from_secs(1),
            ),
            1 => set_modified(&fx.paths[n], originals[n]),
            2 => {
                // Same size, new bytes, the mtime put back.
                let at = modified(&fx.paths[n]);
                let mut bytes = fs::read(&fx.paths[n]).unwrap();
                let last = bytes.len() - 2;
                bytes[last] = if bytes[last] == b'}' { b' ' } else { b'}' };
                fs::write(&fx.paths[n], bytes).unwrap();
                set_modified(&fx.paths[n], at);
            }
            3 => {
                let head = [Matching, Mismatching][rng.below(2)];
                stores[current].commit(&fx, n, head);
            }
            4 => {
                fx.sizes[n] = fs::metadata(&fx.paths[n]).unwrap().len() + rng.below(2) as u64;
                fx.accept(&mut stores[current].index);
            }
            5 => failing = true,
            6 => reload = true,
            7 => storeless = true,
            8 => {
                current = 1 - current;
                stores[current].reload(&fx);
            }
            _ => stores[current].reopen(&fx),
        }
        let mut index = stores[current].index.clone();
        if storeless {
            index.v2_mut().persistence_v2 = None;
        }
        let memo_choice = selected(&fx, &index, &fx.cache);
        let live_choice = without_memo_for_test(|| selected(&fx, &index, &live_cache));
        assert_eq!(memo_choice, live_choice, "pass {pass}: selected page");
        let page = fx.page_on(&fx.cache, &index, failing, || {
            if reload {
                state_v2::mark_reload_for_test(&index);
            }
        });
        assert_eq!(page.memo, page.live, "pass {pass}: answers");
        hits += page.counts.0;
        misses += page.counts.1;
        pages += 1;
        drop(index);
        if reload {
            stores[current].reopen(&fx);
        }
    }
    println!("fresh_probe_oracle pages={pages} hits={hits} misses={misses}");
    assert!(hits > 0 && misses > 0, "the schedule exercises both paths");
}

/// [regress] The memo's charge is its allocated heap, at most 260 bytes per
/// answer for real rollout key lengths (about 120 bytes), and repeated
/// passes at a fixed queue do not grow it. A pruned roster releases exactly
/// its keys.
#[test]
fn memo_charge_is_its_heap_and_stays_flat_across_passes() {
    use crate::snapshots::discovery::traversal::fresh_probe::FreshProbeMemo;
    let route = PathBuf::from("/synthetic-route/snapshots/codex.json");
    for files in [3_400usize, 34_000] {
        let keys = (0..files)
            .map(|n| {
                format!(
                    "/Users/example/sample/.codex/sessions/2026/12/{:02}/rollout-2026-12-09T10-11-12-0199a1b2-c3d4-7e5f-8a9b-{n:012x}.jsonl",
                    n % 28 + 1
                )
            })
            .collect::<Vec<_>>();
        let average = keys.iter().map(String::len).sum::<usize>() / files;
        assert!((110..=130).contains(&average), "key length {average}");
        // Probe order is queue order, not key order.
        let order = |n: usize| (n * 7919) % files;
        // The allocator's count of what the filled memo holds.
        let (mut memo, heap) = crate::retry_allocation_probe::measure(|| {
            let mut memo = FreshProbeMemo::default();
            memo.fill_page_for_test(&route, None, (0..files).map(|n| keys[order(n)].clone()));
            memo
        });
        let charged = memo.charged_bytes().unwrap();
        assert_eq!(
            heap.requested_live, charged as isize,
            "{files}: charge is the heap"
        );
        assert_eq!(memo.len_for_test(), files);
        assert_eq!(Some(charged), memo.walked_bytes_for_test());
        assert!(
            charged <= 260 * files,
            "{files}: {} B per answer",
            charged / files
        );
        assert!(keys.iter().all(|key| memo.contains_for_test(key)));
        // Passes with one commit's worth of changed heads each: they drop and
        // come back; the queue stays fixed.
        let mut roster = keys.iter().map(PathBuf::from).collect::<Vec<_>>();
        roster.sort_by(|a, b| a.as_os_str().cmp(b.as_os_str()));
        let roster = VecDeque::from(roster);
        for pass in 1..=5 {
            let changed = (0..files)
                .filter(|n| n % 97 == pass)
                .map(|n| keys[n].clone())
                .collect::<Vec<_>>();
            memo.fill_page_for_test(&route, Some(changed.clone()), changed);
            memo.retain_roster(&roster);
            assert_eq!(memo.len_for_test(), files, "pass {pass}");
            assert_eq!(memo.charged_bytes(), memo.walked_bytes_for_test());
            assert!(
                memo.charged_bytes().unwrap() <= charged,
                "{files}: pass {pass} grew"
            );
        }
        assert!(keys.iter().all(|key| memo.contains_for_test(key)));
        // A tenth of the paths leave the roster.
        let kept = roster
            .iter()
            .enumerate()
            .filter(|(n, _)| n % 10 != 0)
            .map(|(_, path)| path.clone())
            .collect::<VecDeque<_>>();
        let released = roster
            .iter()
            .enumerate()
            .filter(|(n, _)| n % 10 == 0)
            .map(|(_, path)| path.as_os_str().len())
            .sum::<usize>();
        let before = memo.charged_bytes().unwrap();
        memo.retain_roster(&kept);
        assert_eq!(memo.len_for_test(), kept.len());
        assert_eq!(memo.charged_bytes(), Some(before - released));
        assert_eq!(memo.charged_bytes(), memo.walked_bytes_for_test());
    }
}
