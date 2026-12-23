use crate::local_resource_diagnostics::StageWindow;
use crate::snapshots::{paths_from_events, PerSource, SnapshotSource};
use anyhow::Result;
use notify::event::{EventKind, ModifyKind};
use notify::RecursiveMode;
use notify_debouncer_full::{
    new_debouncer_opt, Config, DebounceEventResult, DebouncedEvent, Debouncer, NoCache,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

pub const SNAPSHOT_WATCH_DEBOUNCE: Duration = Duration::from_secs(2);
pub const MAX_PENDING_SNAPSHOT_PATHS_PER_SOURCE: usize = 4_096;
const SNAPSHOT_WATCH_SIGNAL_CAPACITY: usize = 64;
const SNAPSHOT_WATCH_RAW_CAPACITY: usize = 128;

/// Why every root of a source must be listed again: the watcher cannot vouch
/// for what changed while nobody watched or while events were lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ListingTrigger {
    /// The daemon started: nothing watched while it was down.
    Start,
    /// The watcher was (re)created or could not be.
    Watcher,
    /// The hint queue or the backend lost events.
    Overflow,
    /// FSEvents dropped events and asked for a rescan.
    Rescan,
    /// A non-transcript path under a root was renamed (a moved directory
    /// reports no events for the transcripts inside it).
    DirectoryRename,
}

const LISTING_TRIGGERS: usize = ListingTrigger::DirectoryRename as usize + 1;

const LISTING_TRIGGER_LABELS: [&str; LISTING_TRIGGERS] =
    ["start", "watcher", "overflow", "rescan", "directory_rename"];

/// One source's listing request: how often each trigger fired since the
/// last listing began. Any count requests one listing of every root.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ListingRequest([u32; LISTING_TRIGGERS]);

impl ListingRequest {
    pub(crate) fn record(&mut self, trigger: ListingTrigger) {
        let count = &mut self.0[trigger as usize];
        *count = count.saturating_add(1);
    }

    pub(crate) fn requested(&self) -> bool {
        self.0.iter().any(|count| *count > 0)
    }

    fn merge(&mut self, other: Self) {
        for (count, more) in self.0.iter_mut().zip(other.0) {
            *count = count.saturating_add(more);
        }
    }
}

impl std::fmt::Display for ListingRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (position, (label, count)) in LISTING_TRIGGER_LABELS.iter().zip(self.0).enumerate() {
            if position > 0 {
                f.write_str(" ")?;
            }
            write!(f, "{label}={count}")?;
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
struct PendingSnapshotPathsState {
    paths: PerSource<BTreeSet<PathBuf>>,
    overflowed: PerSource<bool>,
    list_all: PerSource<ListingRequest>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct PendingSnapshotPaths {
    pub paths: Vec<PathBuf>,
    pub overflowed: bool,
    pub list_all: ListingRequest,
}

fn pending_snapshot_paths() -> &'static Mutex<PendingSnapshotPathsState> {
    #[cfg(test)]
    if let Some(scoped) = SCOPED_PENDING.with(std::cell::Cell::get) {
        return scoped;
    }
    static PENDING: OnceLock<Mutex<PendingSnapshotPathsState>> = OnceLock::new();
    PENDING.get_or_init(|| Mutex::new(PendingSnapshotPathsState::default()))
}

fn lock_pending_snapshot_paths() -> std::sync::MutexGuard<'static, PendingSnapshotPathsState> {
    pending_snapshot_paths()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Requests a listing of every root of every source.
pub(crate) fn request_listing_all(trigger: ListingTrigger) {
    for request in &mut lock_pending_snapshot_paths().list_all {
        request.record(trigger);
    }
}

/// Returns a request a running walk could not serve yet; the next pass
/// after that walk ends lists once for all of it.
pub(crate) fn defer_listing(source: SnapshotSource, request: ListingRequest) {
    lock_pending_snapshot_paths().list_all[source.slot()].merge(request);
}

fn record_pending_snapshot_paths(source: SnapshotSource, paths: &BTreeSet<PathBuf>) {
    let mut state = lock_pending_snapshot_paths();
    let index = source.slot();
    for path in paths {
        if state.paths[index].contains(path) {
            continue;
        }
        if state.paths[index].len() >= MAX_PENDING_SNAPSHOT_PATHS_PER_SOURCE {
            state.overflowed[index] = true;
            state.list_all[index].record(ListingTrigger::Overflow);
            break;
        }
        state.paths[index].insert(path.clone());
    }
}

crate::local_resource_diagnostics::process_static!(
    fn with_sidecar_epochs: PerSource<AtomicU64> = [const { AtomicU64::new(0) }; SnapshotSource::COUNT]
);
crate::local_resource_diagnostics::process_static!(
    fn with_coverage: Mutex<Option<Vec<PathBuf>>> = Mutex::new(None)
);

/// Edits to Claude sidecars no transcript hint names (subagent `.meta.json`,
/// workflow records); the walk gate binds this count.
pub(crate) fn sidecar_epoch(source: SnapshotSource) -> u64 {
    with_sidecar_epochs(|epochs| epochs[source.slot()].load(Ordering::Relaxed))
}

fn claude_sidecar(path: &std::path::Path) -> bool {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    name.ends_with(".meta.json")
        || (name.ends_with(".json")
            && path.parent().and_then(|parent| parent.file_name())
                == Some(std::ffi::OsStr::new("workflows")))
}

/// Publishes what a live watcher watches recursively; `None` watches nothing.
pub(crate) fn cover(watcher: Option<&SnapshotWatcher>) {
    let covered = watcher
        .filter(|watcher| watcher.live.load(Ordering::Relaxed))
        .map(|watcher| {
            watcher
                .watch_paths
                .iter()
                .filter(|(_, mode)| **mode == RecursiveMode::Recursive)
                .map(|(path, _)| path.clone())
                .collect()
        });
    with_coverage(|coverage| {
        *coverage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = covered
    });
}

/// Test coverage without a native watcher: `Some` covers these paths.
#[cfg(test)]
pub(crate) fn cover_paths_for_test(paths: Option<Vec<PathBuf>>) {
    with_coverage(|coverage| *coverage.lock().unwrap() = paths);
}

#[cfg(test)]
thread_local! {
    static SCOPED_PENDING: std::cell::Cell<Option<&'static Mutex<PendingSnapshotPathsState>>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
thread_local! {
    static PROCESS_OVERFLOWS_TAKEN: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Runs `run` with this thread's own hint queue: other tests' events never
/// reach it, and its writes never reach their scans. A watcher created
/// inside `run` writes to this queue from its own threads too.
#[cfg(test)]
pub(crate) fn with_own_pending<T>(run: impl FnOnce() -> T) -> T {
    struct Restore(Option<&'static Mutex<PendingSnapshotPathsState>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            SCOPED_PENDING.with(|pending| pending.set(self.0));
        }
    }
    let queue: &'static Mutex<PendingSnapshotPathsState> = Box::leak(Box::default());
    let _restore = Restore(SCOPED_PENDING.with(|pending| pending.replace(Some(queue))));
    run()
}

/// Runs `run` as under a live watcher of `roots`: this thread gets its own
/// hint queue (`with_own_pending`) and covers `roots`.
#[cfg(test)]
pub(crate) fn with_simulated_watch<T>(roots: &[PathBuf], run: impl FnOnce() -> T) -> T {
    struct Uncover;
    impl Drop for Uncover {
        fn drop(&mut self) {
            cover_paths_for_test(None);
        }
    }
    with_own_pending(|| {
        let _uncover = Uncover;
        cover_paths_for_test(Some(roots.to_vec()));
        run()
    })
}

/// How many overflows this thread took from the process-wide queue. Tests
/// write hints only to their own queue, so any such overflow came from
/// another test's unscoped watcher.
#[cfg(test)]
pub(crate) fn process_overflows_taken() -> u64 {
    PROCESS_OVERFLOWS_TAKEN.with(std::cell::Cell::get)
}

/// One watcher batch that modified `paths` under `source`'s `roots`.
#[cfg(test)]
pub(crate) fn simulate_transcript_events(
    source: SnapshotSource,
    roots: &[PathBuf],
    paths: &[PathBuf],
) {
    let event = paths.iter().fold(
        notify::Event::new(EventKind::Modify(ModifyKind::Any)),
        |event, path| event.add_path(path.clone()),
    );
    let events = [DebouncedEvent::new(event, std::time::Instant::now())];
    let roots = roots
        .iter()
        .map(|root| (source, root.clone()))
        .collect::<Vec<_>>();
    let (event_tx, _) = mpsc::sync_channel(1);
    record_watcher_events(&roots, &events, &event_tx);
}

/// A live watcher hints every existing root (creating one recreates it).
pub(crate) fn covers(roots: &[PathBuf]) -> bool {
    with_coverage(|coverage| {
        coverage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_some_and(|watched| {
                roots
                    .iter()
                    .filter(|root| root.exists())
                    .all(|root| watched.iter().any(|path| root.starts_with(path)))
            })
    })
}

fn record_raw_watcher_overflow() {
    lock_pending_snapshot_paths().overflowed.fill(true);
    request_listing_all(ListingTrigger::Overflow);
}

/// Records one batch: each root's transcript paths as hints, and the
/// listings it requests. A Rescan requests every source, before the
/// transcript filter drops it. notify gives renames no folder kind, so a
/// moved directory shows up only as a renamed path the filter drops, with no
/// event for the transcripts inside it; that requests its own source.
fn record_watcher_events(
    roots: &[(SnapshotSource, PathBuf)],
    events: &[DebouncedEvent],
    event_tx: &mpsc::SyncSender<SnapshotFileEvent>,
) {
    if events.iter().any(|event| event.need_rescan()) {
        request_listing_all(ListingTrigger::Rescan);
    }
    for (source, root) in roots {
        if *source == SnapshotSource::ClaudeCode
            && events.iter().any(|event| {
                !matches!(event.kind, EventKind::Access(_))
                    && event
                        .paths
                        .iter()
                        .any(|path| path.starts_with(root) && claude_sidecar(path))
            })
        {
            with_sidecar_epochs(|epochs| epochs[source.slot()].fetch_add(1, Ordering::Relaxed));
        }
        let paths = paths_from_events(
            *source,
            events
                .iter()
                .flat_map(|event| event.paths.iter())
                .filter(|path| path.starts_with(root))
                .cloned(),
        );
        if events.iter().any(|event| {
            matches!(event.kind, EventKind::Modify(ModifyKind::Name(_)))
                && event
                    .paths
                    .iter()
                    .any(|path| path.starts_with(root) && !paths.contains(path))
        }) {
            lock_pending_snapshot_paths().list_all[source.slot()]
                .record(ListingTrigger::DirectoryRename);
        }
        if paths.is_empty() {
            continue;
        }
        if *source == SnapshotSource::Codex {
            // Recorded before the channel can coalesce or drop the event;
            // the cloud collector reads it for its active-Codex cadence.
            crate::cloud_sessions::note_local_codex_activity();
        }
        record_pending_snapshot_paths(*source, &paths);
        let _ = event_tx.try_send(SnapshotFileEvent {
            source: *source,
            paths: paths.into_iter().collect(),
        });
    }
}

fn complete_debounce_events(result: DebounceEventResult) -> Option<Vec<DebouncedEvent>> {
    match result {
        Ok(events) => Some(events),
        Err(_) => {
            record_raw_watcher_overflow();
            None
        }
    }
}

pub fn take_pending_snapshot_paths(source: SnapshotSource) -> PendingSnapshotPaths {
    // A caught panic in an unrelated watcher consumer must not turn the
    // process-global queue into a permanent manifest fence. The guarded state
    // is structurally valid after every mutation, so recover the poisoned
    // mutex and keep the explicit overflow/path witnesses moving.
    let mut state = lock_pending_snapshot_paths();
    let index = source.slot();
    #[cfg(test)]
    if state.overflowed[index] && SCOPED_PENDING.with(std::cell::Cell::get).is_none() {
        PROCESS_OVERFLOWS_TAKEN.with(|count| count.set(count.get() + 1));
    }
    PendingSnapshotPaths {
        paths: std::mem::take(&mut state.paths[index])
            .into_iter()
            .collect(),
        overflowed: std::mem::take(&mut state.overflowed[index]),
        list_all: std::mem::take(&mut state.list_all[index]),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotFileEvent {
    pub source: SnapshotSource,
    pub paths: Vec<PathBuf>,
}

pub struct SnapshotWatcher {
    _debouncer: Debouncer<notify::RecommendedWatcher, NoCache>,
    roots: Vec<(SnapshotSource, PathBuf)>,
    watch_paths: BTreeMap<PathBuf, RecursiveMode>,
    live: Arc<AtomicBool>,
    pub events: Receiver<SnapshotFileEvent>,
    /// The worker's raw input, so a test can deliver a backend error.
    #[cfg(test)]
    backend_for_test: mpsc::SyncSender<DebounceEventResult>,
}

impl SnapshotWatcher {
    pub(crate) fn matches_roots(&self, roots: &[(SnapshotSource, PathBuf)]) -> bool {
        self.live.load(Ordering::Relaxed)
            && self.roots == roots
            && self.watch_paths == watch_paths(roots)
    }

    pub(crate) fn roots(&self) -> &[(SnapshotSource, PathBuf)] {
        &self.roots
    }
}

fn watch_paths(roots: &[(SnapshotSource, PathBuf)]) -> BTreeMap<PathBuf, RecursiveMode> {
    let mut paths = BTreeMap::new();
    for (source, root) in roots {
        let target = if root.is_dir() {
            Some((root.clone(), RecursiveMode::Recursive))
        } else if *source == SnapshotSource::ClaudeCode {
            root.parent()
                .filter(|parent| parent.is_dir())
                .map(|parent| (parent.to_path_buf(), RecursiveMode::NonRecursive))
        } else {
            None
        };
        if let Some((path, mode)) = target {
            paths
                .entry(path)
                .and_modify(|current| {
                    if mode == RecursiveMode::Recursive {
                        *current = mode;
                    }
                })
                .or_insert(mode);
        }
    }
    paths
}

/// Stop `current`, then watch `roots`. macOS limits the folders a process
/// watches, and two running watchers would both count.
pub(crate) fn replace(
    current: &mut Option<SnapshotWatcher>,
    roots: Vec<(SnapshotSource, PathBuf)>,
) -> Result<()> {
    drop(current.take());
    *current = Some(watch_snapshot_roots(roots)?);
    Ok(())
}

/// One count-only line when the system refuses this many folders. Other
/// failures are logged by the caller.
fn log_watch_refused(error: &notify::Error, folders: usize) {
    if !matches!(error.kind, notify::ErrorKind::MaxFilesWatch) {
        return;
    }
    #[cfg(unix)]
    let limit = crate::control_plane_health::descriptor_limit().unwrap_or(0);
    #[cfg(not(unix))]
    let limit = 0;
    eprintln!(
        "local snapshot sync: filesystem watch refused watched_folders={folders} open_file_limit={limit}"
    );
}

pub fn watch_snapshot_roots(roots: Vec<(SnapshotSource, PathBuf)>) -> Result<SnapshotWatcher> {
    let (raw_tx, raw_rx) = mpsc::sync_channel::<DebounceEventResult>(SNAPSHOT_WATCH_RAW_CAPACITY);
    #[cfg(test)]
    let backend_for_test = raw_tx.clone();
    // Under test, the debouncer and worker threads write to the creating
    // thread's queue (`with_own_pending`), not the process queue.
    #[cfg(test)]
    let queue = SCOPED_PENDING.with(std::cell::Cell::get);
    // Watching promotes cadence; rename file-ID reconciliation is not scan
    // authority. NoCache avoids the recommended macOS cache's synchronous,
    // symlink-following filesystem walk during watch/refresh.
    let mut debouncer = new_debouncer_opt(
        Config::default()
            .with_timeout(SNAPSHOT_WATCH_DEBOUNCE)
            .with_notify_config(notify::Config::default()),
        move |result: DebounceEventResult| {
            #[cfg(test)]
            SCOPED_PENDING.with(|pending| pending.set(queue));
            if raw_tx.try_send(result).is_err() {
                record_raw_watcher_overflow();
            }
        },
        NoCache::new(),
    )?;

    // Missing projects directories use their config parent. Recompute these
    // targets on refresh so creation/removal cannot leave a permanent no-watch.
    let watch_paths = watch_paths(&roots);
    for (path, mode) in &watch_paths {
        debouncer
            .watch(path, *mode)
            .inspect_err(|error| log_watch_refused(error, watch_paths.len()))?;
    }

    let (event_tx, event_rx) =
        mpsc::sync_channel::<SnapshotFileEvent>(SNAPSHOT_WATCH_SIGNAL_CAPACITY);
    let configured_roots = roots.clone();
    let live = Arc::new(AtomicBool::new(true));
    let worker_live = Arc::clone(&live);
    std::thread::spawn(move || {
        #[cfg(test)]
        SCOPED_PENDING.with(|pending| pending.set(queue));
        // A stopped worker no longer hints: the watcher reads as stale.
        struct Stopped(Arc<AtomicBool>);
        impl Drop for Stopped {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Relaxed);
            }
        }
        let _stopped = Stopped(worker_live);
        while let Ok(result) = raw_rx.recv() {
            let _stage = StageWindow::begin("unknown", "offpass_watcher");
            // A backend watcher error means the event stream is no longer a
            // complete witness. The periodic durable scan must finish one
            // explicitly dirty generation and then a clean generation before
            // publishing a manifest. The worker stops: the lane re-creates it.
            let Some(events) = complete_debounce_events(result) else {
                break;
            };
            record_watcher_events(&roots, &events, &event_tx);
        }
    });

    Ok(SnapshotWatcher {
        _debouncer: debouncer,
        roots: configured_roots,
        watch_paths,
        live,
        events: event_rx,
        #[cfg(test)]
        backend_for_test,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_file_event_is_source_specific() {
        let event = SnapshotFileEvent {
            source: SnapshotSource::Codex,
            paths: vec![PathBuf::from("/tmp/a.jsonl")],
        };
        assert_eq!(event.source, SnapshotSource::Codex);
        assert_eq!(event.paths.len(), 1);
    }

    #[test]
    fn missing_registered_projects_refresh_when_created_removed_or_repointed() {
        let scratch = crate::test_scratch::ScratchDir::new("claude-watch-targets");
        let config = scratch.join("slot");
        let projects = config.join("projects");
        let roots = vec![(SnapshotSource::ClaudeCode, projects.clone())];
        assert!(watch_paths(&roots).is_empty());
        std::fs::create_dir(&config).unwrap();
        assert_eq!(
            watch_paths(&roots),
            BTreeMap::from([(config.clone(), RecursiveMode::NonRecursive)])
        );
        std::fs::create_dir(&projects).unwrap();
        assert_eq!(
            watch_paths(&roots),
            BTreeMap::from([(projects.clone(), RecursiveMode::Recursive)])
        );
        std::fs::remove_dir(&projects).unwrap();
        assert_eq!(
            watch_paths(&roots),
            BTreeMap::from([(config.clone(), RecursiveMode::NonRecursive)])
        );
        let other = scratch.join("other");
        std::fs::create_dir(&other).unwrap();
        let repointed = vec![(SnapshotSource::ClaudeCode, other.join("projects"))];
        assert_eq!(
            watch_paths(&repointed),
            BTreeMap::from([(other, RecursiveMode::NonRecursive)])
        );
    }

    #[test]
    fn native_watcher_selection_rechecks_missing_root_creation() {
        with_own_pending(|| {
            let scratch = crate::test_scratch::ScratchDir::new("claude-watch-refresh");
            let config = scratch.join("slot");
            let projects = config.join("projects");
            let roots = vec![(SnapshotSource::ClaudeCode, projects.clone())];
            let empty = watch_snapshot_roots(roots.clone()).unwrap();
            assert!(empty.matches_roots(&roots));
            std::fs::create_dir(&config).unwrap();
            assert!(!empty.matches_roots(&roots));
            let parent = watch_snapshot_roots(roots.clone()).unwrap();
            assert!(parent.matches_roots(&roots));
            std::fs::create_dir(&projects).unwrap();
            assert!(!parent.matches_roots(&roots));
            let created = watch_snapshot_roots(roots.clone()).unwrap();
            assert!(created.matches_roots(&roots));
            assert!(!created.matches_roots(&[]));
        });
    }

    /// Runs alone in a child process: it changes the process's file limit.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "started only by watcher_replacement_fits_the_default_file_limit"]
    fn default_file_limit_fixture() {
        use crate::control_plane_health::{descriptor_limit, raise_open_file_limit};
        let scratch = crate::test_scratch::ScratchDir::new("watch-file-limit");
        let folders = |count: usize| {
            (0..count)
                .map(|index| {
                    let root = scratch.join(format!("root-{index}"));
                    std::fs::create_dir_all(&root).unwrap();
                    (SnapshotSource::Pi, root)
                })
                .collect::<Vec<_>>()
        };
        let delivers = |watcher: &SnapshotWatcher| {
            let path = watcher.roots[0].1.join("session.jsonl");
            (0..40).any(|_| {
                std::fs::write(&path, "{}\n").unwrap();
                watcher
                    .events
                    .recv_timeout(Duration::from_millis(250))
                    .is_ok_and(|event| event.paths.contains(&path))
            })
        };
        let refused = |result: Result<()>| {
            let error = result.unwrap_err();
            let error = error.downcast_ref::<notify::Error>().unwrap();
            assert!(
                matches!(error.kind, notify::ErrorKind::MaxFilesWatch),
                "{error:?}"
            );
        };
        let mut watcher = None;
        // The first stream of a process raises the file limit, once. Let that
        // happen before pinning the limit.
        replace(&mut watcher, folders(1)).unwrap();
        assert!(delivers(watcher.as_ref().unwrap()), "first watcher");
        drop(watcher.take());
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: both calls use the live struct.
        unsafe {
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
            limit.rlim_cur = 256;
            assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
        }

        replace(&mut watcher, folders(12)).unwrap();
        // Two watchers at once pass the 21 folders allowed at 256 files.
        refused(watch_snapshot_roots(folders(13)).map(drop));
        replace(&mut watcher, folders(13)).unwrap();
        assert!(delivers(watcher.as_ref().unwrap()), "replaced watcher");
        refused(replace(&mut watcher, folders(30)));
        assert!(watcher.is_none());
        assert_eq!(descriptor_limit(), Some(256));

        raise_open_file_limit().unwrap();
        assert_eq!(descriptor_limit(), Some(1_024));
        replace(&mut watcher, folders(30)).unwrap();
        println!("file limit fixture passed");
    }

    /// [regress] The new watcher started while the old one still ran, so a
    /// changed folder list could be refused at a 256-file limit.
    #[cfg(target_os = "macos")]
    #[test]
    fn watcher_replacement_fits_the_default_file_limit() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "snapshot_watcher::tests::default_file_limit_fixture",
                "--ignored",
                "--nocapture",
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}{stderr}");
        assert!(stdout.contains("file limit fixture passed"), "{stdout}");
    }

    #[test]
    fn registered_transcript_events_survive_missing_root_refresh_without_file_id_cache() {
        with_own_pending(|| {
            let scratch = crate::test_scratch::ScratchDir::new("claude-watch-events");
            // FSEvents reports canonical paths, including /private for the macOS
            // temporary-directory alias. Match the actual watched fixture path.
            let config = std::fs::canonicalize(&scratch).unwrap().join("slot");
            let root = config.join("projects");
            let roots = vec![(SnapshotSource::ClaudeCode, root.clone())];
            std::fs::create_dir(&config).unwrap();
            let missing = watch_snapshot_roots(roots.clone()).unwrap();
            assert_eq!(
                missing.watch_paths.get(&config),
                Some(&RecursiveMode::NonRecursive)
            );
            std::fs::create_dir_all(root.join("project")).unwrap();
            assert!(!missing.matches_roots(&roots));
            drop(missing);
            let created = watch_snapshot_roots(roots).unwrap();
            let path = root.join("project/session.jsonl");
            // Native watcher startup is asynchronous. Initial files are covered by
            // the periodic scan; subsequent writes must still promote cadence.
            let deadline = std::time::Instant::now() + Duration::from_secs(8);
            let event = loop {
                assert!(std::time::Instant::now() < deadline, "no transcript event");
                std::fs::write(&path, "{}\n").unwrap();
                match created.events.recv_timeout(Duration::from_millis(250)) {
                    Ok(event) => break event,
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(error) => panic!("watch event channel: {error}"),
                }
            };
            assert_eq!(event.source, SnapshotSource::ClaudeCode);
            assert!(event.paths.contains(&path));
            let pending = take_pending_snapshot_paths(SnapshotSource::ClaudeCode);
            assert!(pending.paths.contains(&path));
            assert!(!pending.overflowed);
        });
    }

    #[test]
    fn pending_paths_are_coalesced_and_truthfully_report_overflow() {
        with_own_pending(|| {
            let source = SnapshotSource::Pi;
            let paths = (0..=MAX_PENDING_SNAPSHOT_PATHS_PER_SOURCE)
                .map(|index| PathBuf::from(format!("/tmp/session-{index}.jsonl")))
                .collect::<BTreeSet<_>>();
            record_pending_snapshot_paths(source, &paths);

            let pending = take_pending_snapshot_paths(source);
            assert_eq!(pending.paths.len(), MAX_PENDING_SNAPSHOT_PATHS_PER_SOURCE);
            assert!(pending.overflowed);
            assert_eq!(
                take_pending_snapshot_paths(source),
                PendingSnapshotPaths::default()
            );
        });
    }

    #[test]
    fn duplicate_pending_path_does_not_report_false_overflow() {
        with_own_pending(|| {
            let source = SnapshotSource::Pi;
            let paths = (0..MAX_PENDING_SNAPSHOT_PATHS_PER_SOURCE)
                .map(|index| PathBuf::from(format!("/tmp/session-{index}.jsonl")))
                .collect::<BTreeSet<_>>();
            record_pending_snapshot_paths(source, &paths);
            record_pending_snapshot_paths(
                source,
                &BTreeSet::from([PathBuf::from("/tmp/session-0.jsonl")]),
            );

            let pending = take_pending_snapshot_paths(source);
            assert_eq!(pending.paths.len(), MAX_PENDING_SNAPSHOT_PATHS_PER_SOURCE);
            assert!(!pending.overflowed);
        });
    }

    #[test]
    fn watcher_backend_error_marks_every_source_dirty() {
        with_own_pending(|| {
            assert!(complete_debounce_events(Err(vec![notify::Error::generic(
                "test watcher backend failure",
            )]))
            .is_none());
            for source in SnapshotSource::ALL {
                assert!(take_pending_snapshot_paths(source).overflowed);
            }
        });
    }

    /// A backend error stops the worker: the watcher is no longer live, so it
    /// covers nothing (the walk gate never idles uncovered roots) and the lane
    /// re-creates it. [regress] The worker marks every source of the creating
    /// test's own queue, never the process queue other tests' scans take.
    #[test]
    fn watcher_backend_error_stops_the_worker_and_its_coverage() {
        with_own_pending(|| {
            let root = crate::test_scratch::canonical_private_dir("watcher-backend-error");
            let roots = vec![(SnapshotSource::Pi, root.clone())];
            let watcher = watch_snapshot_roots(roots.clone()).unwrap();
            cover(Some(&watcher));
            assert!(covers(std::slice::from_ref(&root)), "a live watcher covers");
            watcher
                .backend_for_test
                .send(Err(vec![notify::Error::generic(
                    "test watcher backend failure",
                )]))
                .unwrap();
            let stopped = (0..400).any(|_| {
                std::thread::sleep(std::time::Duration::from_millis(25));
                !watcher.matches_roots(&roots)
            });
            assert!(stopped, "the worker stops on a backend error");
            cover(Some(&watcher));
            assert!(
                !covers(std::slice::from_ref(&root)),
                "a stopped worker covers nothing"
            );
            drop(watcher);
            // Read under the queue's mutex: the relaxed live flag orders nothing.
            let marked = (0..400).any(|_| {
                let all = lock_pending_snapshot_paths().overflowed == [true; SnapshotSource::COUNT];
                if !all {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                all
            });
            assert!(marked, "the worker marks every source of this test's queue");
            let _ = std::fs::remove_dir_all(root);
        });
    }

    fn requested(triggers: &[ListingTrigger]) -> ListingRequest {
        let mut request = ListingRequest::default();
        for trigger in triggers {
            request.record(*trigger);
        }
        request
    }

    /// [behaviour] A Rescan requests a listing of every source; a renamed
    /// non-transcript path (a moved directory) requests one for its own
    /// source only, and a renamed transcript is a path hint, not a request.
    /// A request a running walk returns waits, merged, for the next take.
    #[test]
    fn rescan_and_directory_rename_request_listings_that_wait_until_taken() {
        use notify::event::{Event, Flag, RenameMode};
        with_own_pending(|| {
            let root = |name: &str| PathBuf::from("/synthetic").join(name);
            let roots = vec![
                (SnapshotSource::Codex, root("codex")),
                (SnapshotSource::ClaudeCode, root("claude")),
                (SnapshotSource::Pi, root("pi")),
            ];
            let renamed = |path: PathBuf| {
                DebouncedEvent::new(
                    Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::Any))).add_path(path),
                    std::time::Instant::now(),
                )
            };
            let (event_tx, event_rx) = mpsc::sync_channel(SNAPSHOT_WATCH_SIGNAL_CAPACITY);
            let transcript = root("pi").join("session.jsonl");
            record_watcher_events(
                &roots,
                &[
                    renamed(root("claude").join("moved-project")),
                    renamed(transcript.clone()),
                ],
                &event_tx,
            );
            record_watcher_events(
                &roots,
                &[DebouncedEvent::new(
                    Event::new(EventKind::Other).set_flag(Flag::Rescan),
                    std::time::Instant::now(),
                )],
                &event_tx,
            );
            assert_eq!(
                event_rx.try_iter().collect::<Vec<_>>(),
                vec![SnapshotFileEvent {
                    source: SnapshotSource::Pi,
                    paths: vec![transcript],
                }]
            );
            let rescan = requested(&[ListingTrigger::Rescan]);
            let moved = requested(&[ListingTrigger::DirectoryRename, ListingTrigger::Rescan]);
            assert_eq!(
                take_pending_snapshot_paths(SnapshotSource::Codex).list_all,
                rescan
            );
            assert_eq!(
                take_pending_snapshot_paths(SnapshotSource::ClaudeCode).list_all,
                moved
            );
            assert_eq!(
                take_pending_snapshot_paths(SnapshotSource::Pi).list_all,
                rescan
            );

            defer_listing(SnapshotSource::Pi, moved);
            request_listing_all(ListingTrigger::Watcher);
            let pi = take_pending_snapshot_paths(SnapshotSource::Pi).list_all;
            assert!(pi.requested());
            assert_eq!(
                pi,
                requested(&[
                    ListingTrigger::DirectoryRename,
                    ListingTrigger::Rescan,
                    ListingTrigger::Watcher,
                ])
            );
            assert!(!take_pending_snapshot_paths(SnapshotSource::Pi)
                .list_all
                .requested());
        });
    }

    #[test]
    fn poisoned_pending_mutex_recovers_without_permanently_fencing_sources() {
        with_own_pending(|| {
            let source = SnapshotSource::Pi;
            let queue = pending_snapshot_paths();
            let poisoned = std::thread::spawn(move || {
                let _state = queue.lock().expect("unpoisoned test mutex");
                panic!("intentional watcher-state poison");
            })
            .join();
            assert!(poisoned.is_err());

            record_pending_snapshot_paths(
                source,
                &BTreeSet::from([PathBuf::from("/tmp/recovered-session.jsonl")]),
            );
            let recovered = take_pending_snapshot_paths(source);
            assert_eq!(recovered.paths.len(), 1);
            assert!(!recovered.overflowed);
        });
    }
}
