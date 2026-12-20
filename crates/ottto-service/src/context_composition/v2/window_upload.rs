//! Forward-only session-day accounting, consent fences and receipt decisions.
use super::checkpoint::{
    file_identity, install_path, read_json, write_json, Index, InstallRecord, ParseState,
};
use super::file::{LineSink, Source};
use super::harvest::{index_path, state_dir, Mode, Run, SourceStats};
use super::scope::{scope_file_stem, scope_path, Scope, ScopeInfo, ShardRef};
use super::upload::{ack_path, plain_session_id, UploadAck, UploadTarget};
use crate::context_counter::{DaySums, Window};
use crate::snapshot_client::{
    gzip, relay_sent, relay_token_upload_response, SnapshotApiClient, SNAPSHOT_HTTP_READ_TIMEOUT,
};
use crate::upload_policy::withheld_window_tool;
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use serde_json::value::{to_raw_value, RawValue};
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
    sync::{Arc, Mutex, MutexGuard, TryLockError},
    time::{Duration, Instant},
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct Hint {
    destination: String,
    labels_on_since: Option<i128>,
    at: i64,
    folders: bool,
}

fn destination() -> Result<Option<String>> {
    let a = ottto_core::FileAccountStore::default().load()?;
    let api = crate::snapshot_sync::snapshot_api_base_url()?;
    Ok(a.organization
        .zip(a.user)
        .map(|(o, u)| crate::context_footprint::sha256_hex(&[&o.id, &u.id, &api])))
}

pub(super) fn binding_current(
    device: Option<&ottto_core::LocalDeviceBinding>,
    expected: &str,
) -> bool {
    let same_account =
        expected.is_empty() || destination().ok().flatten().as_deref() == Some(expected);
    same_account
        && ottto_core::FileDeviceStore::default()
            .load()
            .is_ok_and(|current| current.as_ref() == device && current.is_some())
}

// Server time can still recover a lost mark when the contract is absent or malformed.
#[derive(Default)]
pub(super) struct FetchedHint {
    roll_ok: bool,
    settings: Option<Hint>,
    server_time: Option<i64>,
}

fn server_nanos(value: &str) -> Option<i64> {
    OffsetDateTime::parse(value, &Rfc3339)
        .ok()?
        .unix_timestamp_nanos()
        .try_into()
        .ok()
}

impl FetchedHint {
    pub(super) fn live(h: crate::snapshot_client::ActivityHintResponse) -> Result<Self> {
        Self::from_response(h, destination)
    }

    fn from_response(
        h: crate::snapshot_client::ActivityHintResponse,
        account: impl FnOnce() -> Result<Option<String>>,
    ) -> Result<Self> {
        let mut fetched = Self {
            server_time: server_nanos(&h.server_time),
            settings: None,
            roll_ok: false,
        };
        if !h.context_footprint_harvest_enabled || h.session_days == Some(false) {
            fetched.settings = Some(Hint::default());
            return Ok(fetched);
        }
        let (Some(true), Some(at)) = (h.session_days, fetched.server_time) else {
            return Ok(fetched);
        };
        fetched.roll_ok = h.session_days_roll_ok == Some(true);
        fetched.settings = Some(Hint {
            destination: account()?.ok_or_else(|| anyhow!("missing window account"))?,
            labels_on_since: h
                .window_labels_on_since
                .as_deref()
                .filter(|_| crate::upload_policy::SnapshotUploadPolicy::from_hint(&h).names())
                .and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
                .map(OffsetDateTime::unix_timestamp_nanos),
            at,
            folders: h.config_root_enabled,
        });
        Ok(fetched)
    }
}

// The small installation index is independent of the worker's pending pin writes.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Gate {
    era: Option<u64>,
    pub(super) epoch: u64,
    current: Hint,
    // First local observation of this destination's current label timestamp.
    // Unlike checked_at, a repeat confirmation must never advance this.
    #[serde(skip_serializing_if = "Option::is_none")]
    labels_confirmed_at: Option<i64>,
    // Only the current destination can be confirmed. Changing it starts a new epoch.
    #[serde(default)]
    confirmed: bool,
    since_nanos: i64,
    latest: BTreeMap<String, i64>,
    erased_through: BTreeMap<String, u64>,
    erased_all_through: u64,
    checked_at: i64,
    #[serde(skip)]
    fresh_hint: bool,
    #[serde(skip)]
    roll_ok: bool,
    // Local to this read or send. A failed clock sample is not a consent change.
    #[serde(skip)]
    clock_unreadable: bool,
}

fn uninterrupted(mut action: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    loop {
        match action() {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

fn lock(dir: &Path) -> Result<File> {
    let file = File::open(dir)?;
    uninterrupted(|| file.lock())?;
    Ok(file)
}

// The composition worker already serializes uploads. Cache the handles
// per state directory in each process, even if permissions change. flock belongs
// to the open file description, so a local caller must never convert a lock
// still held by another thread on the same handle.
struct Admission {
    file: Mutex<File>,
    identity: (u64, u64),
}

fn admission_path(dir: &Path) -> io::Result<PathBuf> {
    // Uninstall preserves the locks at the support root, outside the scan tree.
    let support = dir
        .ancestors()
        .nth(2)
        .filter(|root| state_dir(root) == dir)
        .ok_or(ErrorKind::InvalidInput)?;
    Ok(support.join(ottto_core::state_dir_lock::WINDOW_SEND_LOCK_FILE_NAME))
}

fn admission_current(path: &Path, handle: &Admission) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(meta.is_file() && file_identity(&meta) == handle.identity),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

struct AdmissionFiles {
    current: Arc<Admission>,
    pending: Vec<Arc<Admission>>,
}

fn admission_cache() -> io::Result<MutexGuard<'static, BTreeMap<PathBuf, AdmissionFiles>>> {
    static FILES: Mutex<BTreeMap<PathBuf, AdmissionFiles>> = Mutex::new(BTreeMap::new());
    FILES
        .lock()
        .map_err(|_| io::Error::other("admission unavailable"))
}

// Resolve under the directory lock. A replacement fences this upload, but
// even a refresh by an uploader must leave the old file for the next drain.
fn admission(path: &Path) -> io::Result<(Arc<Admission>, bool)> {
    let mut files = admission_cache()?;
    let cached = files.get_mut(path);
    if let Some(entry) = &cached
        && admission_current(path, &entry.current)?
    {
        return Ok((entry.current.clone(), false));
    }
    use std::os::unix::fs::OpenOptionsExt;
    let file = match File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            crate::locked_state_dir::open_private_lock_file(path)
        }
        existing => existing,
    }?;
    let handle = Arc::new(Admission {
        identity: file_identity(&file.metadata()?),
        file: Mutex::new(file),
    });
    if !admission_current(path, &handle)? {
        return Err(io::Error::other("admission file changed"));
    }
    if let Some(entry) = cached {
        entry
            .pending
            .push(std::mem::replace(&mut entry.current, handle.clone()));
        Ok((handle, true))
    } else {
        files.insert(
            path.to_owned(),
            AdmissionFiles {
                current: handle.clone(),
                pending: Vec::new(),
            },
        );
        Ok((handle, false))
    }
}

struct UploadLease<'a>(MutexGuard<'a, File>);

impl Drop for UploadLease<'_> {
    fn drop(&mut self) {
        if uninterrupted(|| self.0.unlock()).is_err() {
            admission_failure();
        }
    }
}

const POST_ATTEMPTS: u32 = 2;
const ADMISSION_LIMIT: Duration = SNAPSHOT_HTTP_READ_TIMEOUT
    .saturating_mul(POST_ATTEMPTS)
    .saturating_add(Duration::from_secs(1));

// The directory guard prevents new admissions. Only contention waits for
// the current upload. Any lock error other than interruption ends the wait.
fn wait_for_upload(dir: &Path, limit: Duration) -> io::Result<()> {
    let deadline = Instant::now() + limit;
    let path = admission_path(dir)?;
    let (handle, _) = admission(&path)?;
    drain(&handle, deadline)?;
    // Never hold the process-wide cache lock while waiting on a sender.
    // A failed drain leaves the file pending for the next credential fence.
    let mut files = admission_cache()?;
    while let Some(old) = files[&path].pending.last().cloned() {
        drop(files);
        drain(&old, deadline)?;
        files = admission_cache()?;
        if let Some(entry) = files.get_mut(&path)
            && entry
                .pending
                .last()
                .is_some_and(|file| Arc::ptr_eq(file, &old))
        {
            entry.pending.pop();
        }
    }
    if !Arc::ptr_eq(&files[&path].current, &handle) || !admission_current(&path, &handle)? {
        return Err(io::Error::other("admission file changed"));
    }
    if Instant::now() >= deadline {
        return Err(ErrorKind::TimedOut.into());
    }
    Ok(())
}

fn drain(handle: &Admission, deadline: Instant) -> io::Result<()> {
    loop {
        if Instant::now() >= deadline {
            return Err(ErrorKind::TimedOut.into());
        }
        match handle.file.try_lock() {
            Ok(file) => match file.try_lock().map_err(io::Error::from) {
                Ok(()) => return uninterrupted(|| file.unlock()),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            },
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Poisoned(_)) => {
                return Err(io::Error::other("admission unavailable"))
            }
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        std::thread::sleep(left.min(Duration::from_millis(10)));
    }
}

static ADMISSION_FAILED: AtomicUsize = AtomicUsize::new(0);

fn admission_failure() {
    let total = ADMISSION_FAILED
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1);
    crate::local_resource_diagnostics::traversal_point(
        "session_days",
        "unknown",
        &json!({"admission_failed": 1, "admission_failed_total": total}),
    );
    eprintln!("session_days admission_failed=1");
}

static CREDENTIAL_FENCE_FAILED: AtomicUsize = AtomicUsize::new(0);

fn credential_failure() {
    // Credential changes run in the daemon, outside the scan worker.
    let total = CREDENTIAL_FENCE_FAILED
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1);
    crate::local_resource_diagnostics::traversal_point(
        "session_days",
        "unknown",
        &json!({
            "credential_fence_failed": 1, "credential_fence_failed_total": total,
        }),
    );
    eprintln!("session_days credential_fence_failed=1");
}

const MAX_HINT_AGE_SECS: i64 = 6 * 60 * 60;

pub(crate) fn window_credential_change(erase: bool) -> Option<File> {
    let dir = state_dir(&ottto_core::default_support_dir());
    credential_change(&dir, erase, false, destination, ADMISSION_LIMIT)
}

pub(crate) fn finish_window_switch() -> Option<File> {
    let dir = state_dir(&ottto_core::default_support_dir());
    credential_change(&dir, false, true, destination, ADMISSION_LIMIT)
}

// Keep the guard through the local binding replacement. A missing destination on
// logout is ambiguous, so cover all accounts in that case. If both writes
// fail, logout still proceeds without a durable erase boundary. Signing back
// into the same account can then send its pending units. If the admission
// lock fails or exceeds ADMISSION_LIMIT, logout or switch proceeds and an
// already admitted upload can still send afterwards.
fn credential_change(
    dir: &Path,
    erase: bool,
    resumed_only: bool,
    destination: impl FnOnce() -> Result<Option<String>>,
    limit: Duration,
) -> Option<File> {
    let Ok(guard) = super::checkpoint::create_dir_durable(dir)
        .map_err(anyhow::Error::from)
        .and_then(|()| lock(dir))
    else {
        credential_failure();
        if wait_for_upload(dir, limit).is_err() {
            admission_failure();
        }
        return None;
    };
    let dest = if erase {
        destination().ok().flatten()
    } else {
        None
    };
    for source in [Source::Claude, Source::Codex] {
        let path = install_path(dir, source.label());
        update_install(&path, erase, resumed_only, dest.as_deref(), write_json);
    }
    // No new fence can pass while the local credentials are being replaced.
    // An already admitted sender needs no directory lock to finish its POST.
    if wait_for_upload(dir, limit).is_err() {
        admission_failure();
    }
    Some(guard)
}

fn update_install(
    path: &Path,
    erase: bool,
    resumed_only: bool,
    destination: Option<&str>,
    mut save: impl FnMut(&Path, &InstallRecord) -> std::io::Result<u64>,
) {
    match read_json::<InstallRecord>(path) {
        Ok(None) => return,
        Ok(Some(mut saved)) => {
            let gate = &mut saved.gate;
            if resumed_only && !gate.counting() {
                return;
            }
            if erase {
                if let Some(id) = destination {
                    gate.erased_through.insert(id.to_owned(), gate.epoch);
                } else {
                    gate.erased_all_through = gate.epoch;
                }
            }
            gate.credential_change();
            if gate.ensure_era().is_ok() && save(path, &saved).is_ok() {
                return;
            }
        }
        Err(()) => {}
    }
    if new_install().and_then(|saved| save(path, &saved)).is_err() {
        credential_failure();
    }
}

fn new_install() -> std::io::Result<InstallRecord> {
    // Lost epoch history cannot be reconstructed from a clock. Only records
    // written in this era may compare their epochs with this installation.
    let mut saved = InstallRecord {
        schema: super::STATE_SCHEMA,
        ..Default::default()
    };
    saved.gate.ensure_era()?;
    Ok(saved)
}

pub(super) fn install(dir: &Path, source: Source, cutoff: i64, reset: bool) -> Result<u64> {
    super::checkpoint::create_dir_durable(dir)?;
    let _guard = lock(dir)?;
    let path = install_path(dir, source.label());
    let mut saved = match read_json::<InstallRecord>(&path) {
        Ok(Some(saved)) => saved,
        _ => InstallRecord::default(),
    };
    saved.gate.ensure_era()?;
    saved.schema = super::STATE_SCHEMA;
    saved.cutoff = cutoff;
    Ok(if reset {
        write_json(&path, &saved)?
    } else {
        super::checkpoint::write_packed(&path, &saved)?
    })
}

// The marker distinguishes a lost manifest from uncommitted shards.
// It subsequently doubles as a high water mark for projected revisions.
pub(super) fn mark_committed(path: &Path, generation: u64, stats: &mut SourceStats) -> bool {
    let committed = path.with_extension("committed");
    if !committed.is_file() {
        match write_json(&committed, &generation) {
            Ok(bytes) => stats.state_bytes += bytes,
            Err(_) => {
                stats.scopes_failed += 1;
                return false;
            }
        }
    }
    true
}

const CLOCK_LEAD_LIMIT_NS: i64 = 24 * 60 * 60 * 1_000_000_000;
const CLOCK_FILE: &str = "wall-clock.json";

#[derive(Serialize, Deserialize)]
struct ClockMark {
    nanos: i64,
}

enum ClockSample {
    Known(i64),
    Unknown,
    Unreadable,
}

// One failure masks labels for the rest of this run, across both products.
// Continue sampling so later rises still reach the next worker.
#[derive(Default)]
pub(super) struct PassClock {
    unreadable: Cell<bool>,
    // The slot sample belongs to the first product reached. Hint samples
    // before and during a source pass are drained with that product.
    pending: Cell<(u64, BTreeMap<String, usize>)>,
    #[cfg(test)]
    pub(super) write_path: Option<PathBuf>,
}

impl PassClock {
    // A slot reservation or setup failure can end the worker before any
    // source takes the initial sample. Keep it out of product ratios.
    pub(super) fn run(
        worker: impl FnOnce(&Self) -> Result<()>,
        log: impl FnOnce(String),
    ) -> Result<()> {
        let clock = Self::default();
        let result = worker(&clock);
        let (bytes, counts) = clock.pending.take();
        if bytes != 0 || !counts.is_empty() {
            log(format!(
                "session_days source=none clock={bytes} counts={counts:?}"
            ));
        }
        result
    }

    fn record(&self, result: Result<ClockSample>, stats: &mut SourceStats) -> ClockSample {
        match result {
            Ok(sample) if !self.unreadable.get() => return sample,
            Ok(_) => {}
            Err(_) => {
                stats.count("clock_unreadable", 1);
                self.unreadable.set(true);
            }
        }
        ClockSample::Unreadable
    }

    pub(super) fn sample_clock(&self, dir: &Path, now: OffsetDateTime) {
        let (bytes, windows) = self.pending.take();
        let mut stats = SourceStats {
            windows,
            ..Default::default()
        };
        let result = lock(dir).and_then(|_guard| {
            self.sample_locked(dir, now.unix_timestamp_nanos(), None, &mut stats)
        });
        self.record(result, &mut stats);
        self.pending.set((bytes + stats.state_bytes, stats.windows));
    }

    pub(super) fn finish_source(&self, stats: &mut SourceStats) {
        let (bytes, counts) = self.pending.take();
        stats.record_clock(bytes);
        for (key, count) in counts {
            *stats.windows.entry(key).or_default() += count;
        }
    }
}

fn clock_limit(server: i64) -> i64 {
    server.saturating_add(CLOCK_LEAD_LIMIT_NS)
}

// Only checkpoint::write_atomic's wall-clock.json.<pid>.<sequence>.tmp files.
fn clock_temp(name: &str) -> bool {
    let Some(suffix) = name
        .strip_prefix(CLOCK_FILE)
        .and_then(|s| s.strip_prefix('.'))
    else {
        return false;
    };
    let Some((pid, sequence)) = suffix.strip_suffix(".tmp").and_then(|s| s.split_once('.')) else {
        return false;
    };
    pid.parse::<u32>().is_ok() && sequence.parse::<u64>().is_ok()
}

// A dangling link is unreadable, not absent.
fn absent(path: &Path) -> bool {
    matches!(fs::symlink_metadata(path), Err(e) if e.kind() == ErrorKind::NotFound)
}

// Return the mark and whether the file was absent. Invalid JSON needs recovery.
fn read_clock(path: &Path) -> io::Result<(Option<i64>, bool)> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound && absent(path) => return Ok((None, true)),
        Err(e) => return Err(e),
    };
    match serde_json::from_reader::<_, ClockMark>(io::BufReader::new(file)) {
        Ok(mark) => Ok((Some(mark.nanos), false)),
        Err(e) if e.is_io() => Err(e.into()),
        Err(_) => Ok((None, false)),
    }
}

impl PassClock {
    // Both products hold the directory lock through sampling and durable cleanup.
    // A backward correction after a line is written but before the next
    // sample can still expose that one pre-opt-in name on a deferred first read.
    // A crash or storage failure between sampling and durable save followed by
    // a backward clock step can expose that line's tool name on a deferred first read.
    // A line over a day fast can also become readable beyond the confirmation cap.
    fn sample_locked(
        &self,
        dir: &Path,
        now: i128,
        server: Option<i64>,
        stats: &mut SourceStats,
    ) -> Result<ClockSample> {
        let now = i64::try_from(now)?;
        let path = dir.join(CLOCK_FILE);
        let (previous, missing) = read_clock(&path)?;
        let mut leftovers = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if entry.file_name().to_str().is_some_and(clock_temp) {
                leftovers.push(entry.path());
            }
        }
        let mark = match previous {
            Some(old) if leftovers.is_empty() => old.max(now),
            // The first pass may end without a hint. Persist its high like any later rise.
            None if missing && leftovers.is_empty() && first_install(dir) => {
                stats.count("clock_first_install", 1);
                now
            }
            _ => {
                let Some(server) = server else {
                    return Ok(ClockSample::Unknown);
                };
                stats.count("clock_recovered", 1);
                clock_limit(server).max(previous.unwrap_or(i64::MIN))
            }
        };
        if previous != Some(mark) {
            #[cfg(test)]
            let path = self.write_path.clone().unwrap_or(path);
            stats.record_clock(write_json(&path, &ClockMark { nanos: mark })?);
        }
        if !leftovers.is_empty() {
            for leftover in leftovers {
                fs::remove_file(leftover)?;
            }
            super::checkpoint::sync_dir(dir)?;
        }
        Ok(ClockSample::Known(mark))
    }
}

// Read only the counting fields into memory, even for a large ordinary pin index.
fn unused_index(dir: &Path, source: Source, installed: bool) -> bool {
    #[derive(Deserialize)]
    struct History {
        schema: u32,
        window_check_era: Option<u64>,
        window_check: Option<(u64, i64)>,
        #[serde(default)]
        last_window_ms: u64,
        owed_windows: Option<serde::de::IgnoredAny>,
    }
    let path = index_path(dir, source);
    match read_json::<History>(&path) {
        // restore_check records the era whenever counting starts, even with labels off.
        Ok(Some(index)) => {
            if index.schema != super::STATE_SCHEMA
                || index.window_check_era.is_some()
                || index.window_check.is_some()
                || index.last_window_ms != 0
                || index.owed_windows.is_some()
            {
                return false;
            }
            if installed {
                return true;
            }
        }
        Ok(None) if absent(&path) => {}
        _ => return false,
    }
    // A scope can commit before the index. With either witness missing,
    // reject orphaned state by filename without opening any shards.
    let scopes = dir.join("scopes");
    let Ok(mut entries) = fs::read_dir(&scopes) else {
        return absent(&scopes);
    };
    let prefix = scope_file_stem(source, "");
    entries.all(|entry| {
        entry.is_ok_and(|e| {
            !e.file_name()
                .as_encoded_bytes()
                .starts_with(prefix.as_bytes())
        })
    })
}

fn first_install(dir: &Path) -> bool {
    [Source::Claude, Source::Codex].into_iter().all(|source| {
        let path = install_path(dir, source.label());
        let installed = match read_json::<InstallRecord>(&path) {
            Ok(Some(saved)) if saved.gate.unused() => true,
            Ok(None) if absent(&path) => false,
            _ => return false,
        };
        unused_index(dir, source, installed)
    })
}

impl Gate {
    fn unused(&self) -> bool {
        // observe_at records every destination in latest, even with labels off.
        // Logout and account switches keep that history.
        self.latest.is_empty()
            && self.labels_confirmed_at.is_none()
            && !self.counting()
            && !self.confirmed
    }

    // Existing installations from before session-day counting only have a
    // schema and cutoff. Give them a durable era before granting any reads.
    fn ensure_era(&mut self) -> std::io::Result<bool> {
        if self.era.is_some() {
            return Ok(false);
        }
        self.era =
            Some(getrandom::u64().map_err(|_| std::io::Error::other("window era unavailable"))?);
        Ok(true)
    }

    pub(super) fn disable(run: &Run, source: Source, server_time: &str, stats: &mut SourceStats) {
        Gate::refresh(
            (&run.state_dir, run.clock),
            OffsetDateTime::now_utc,
            source,
            FetchedHint {
                roll_ok: false,
                settings: Some(Hint::default()),
                server_time: server_nanos(server_time),
            },
            None,
            None,
            stats,
        );
    }

    pub(super) fn counting(&self) -> bool {
        !self.current.destination.is_empty()
    }

    fn active(&self) -> bool {
        self.counting()
            && self
                .latest
                .get(&self.current.destination)
                .is_some_and(|at| self.current.at >= *at)
    }

    fn recent(&self) -> bool {
        let age = OffsetDateTime::now_utc()
            .unix_timestamp()
            .saturating_sub(self.checked_at);
        (0..=MAX_HINT_AGE_SECS).contains(&age)
    }

    fn credential_change(&mut self) {
        self.epoch = self.epoch.saturating_add(1);
        self.confirmed = false;
        self.current = Hint::default();
        self.labels_confirmed_at = None;
    }

    fn observe_at(&mut self, h: Hint, now: i64) {
        if h.destination != self.current.destination
            || h.labels_on_since != self.current.labels_on_since
        {
            self.confirmed = false;
            self.labels_confirmed_at = None;
        }
        if h.destination != self.current.destination {
            self.epoch = self.epoch.saturating_add(1);
            self.since_nanos = now;
        }
        if !h.destination.is_empty() {
            let latest = self.latest.entry(h.destination.clone()).or_default();
            if h.at < *latest {
                self.confirmed = false;
            }
            *latest = (*latest).max(h.at);
        }
        self.current = h;
        self.checked_at = now / 1_000_000_000;
        self.fresh_hint = true;
    }

    // The index is saved at pass end anyway. Keep the newest successful
    // observation there without rewriting the install file on every GET.
    fn restore_check(&mut self, index: &mut Index) {
        if self.counting() {
            if !self.fresh_hint
                && index.window_check_era == self.era
                && let Some((epoch, at)) = index.window_check
                && epoch == self.epoch
            {
                self.checked_at = self.checked_at.max(at);
            }
            index.window_check_era = self.era;
            index.window_check = Some((self.epoch, self.checked_at));
        }
    }

    pub(super) fn begin_pass(
        run: &Run,
        source: Source,
        mut target: Option<&mut UploadTarget>,
        index: &mut Index,
        stats: &mut SourceStats,
    ) -> Option<Self> {
        let hint = match target.as_mut() {
            Some(t) => t.uploader.window_hint().ok()?,
            None => FetchedHint::default(),
        };
        let mut gate = Self::refresh(
            (&run.state_dir, run.clock),
            OffsetDateTime::now_utc,
            source,
            hint,
            target.as_deref(),
            None,
            stats,
        )?;
        gate.restore_check(index);
        if let Some(target) = target {
            target.details_enabled &= !(gate.active() && gate.recent() && gate.confirmed);
        }
        Some(gate)
    }

    fn binding(&self) -> (Option<u64>, u64, String) {
        (self.era, self.epoch, self.current.destination.clone())
    }

    fn same_pass(&self, pass: &Self) -> bool {
        self.era == pass.era
            && self.epoch == pass.epoch
            && self.current.destination == pass.current.destination
    }

    fn locked(run: &Run, source: Source) -> Option<(InstallRecord, File)> {
        let guard = lock(&run.state_dir).ok()?;
        let saved = read_json(&install_path(&run.state_dir, source.label())).ok()??;
        Some((saved, guard))
    }

    // Only a decoded setting can withdraw consent.
    fn refresh(
        (dir, samples): (&Path, &PassClock),
        clock: impl FnOnce() -> OffsetDateTime,
        source: Source,
        hint: FetchedHint,
        target: Option<&UploadTarget>,
        pass: Option<&Self>,
        stats: &mut SourceStats,
    ) -> Option<Self> {
        let _guard = lock(dir).ok()?;
        let path = install_path(dir, source.label());
        let Some(mut saved) = read_json::<InstallRecord>(&path).ok()? else {
            return pass.is_none().then(Self::default);
        };
        let gate = &mut saved.gate;
        let expected = hint.settings.as_ref().unwrap_or(&gate.current);
        if pass.is_some_and(|p| !gate.same_pass(p))
            || target.is_some_and(|t| !t.uploader.binding_current(&expected.destination))
        {
            return None;
        }
        let server = hint.server_time.filter(|at| {
            gate.latest
                .get(&expected.destination)
                .is_none_or(|latest| at >= latest)
        });
        let mut dirty = gate.ensure_era().ok()?;
        let now = clock().unix_timestamp_nanos();
        let result = samples.sample_locked(dir, now, server, stats);
        let sample = samples.record(result, stats);
        // An out-of-range sample still has to apply settings such as opt-out.
        let now = now.clamp(i64::MIN.into(), i64::MAX.into()) as i64;
        dirty |= gate.update(hint, sample, now);
        if dirty {
            stats.record_install(write_json(&path, &saved).ok()?);
        }
        Some(saved.gate)
    }

    fn update(&mut self, fetched: FetchedHint, sample: ClockSample, now: i64) -> bool {
        self.roll_ok = fetched.roll_ok;
        self.clock_unreadable = matches!(sample, ClockSample::Unreadable);
        let mut dirty = false;
        let fresh = fetched.settings.is_some();
        if let Some(hint) = fetched.settings {
            let persisted = |gate: &Self, destination: &str| {
                (
                    gate.epoch,
                    gate.current.labels_on_since,
                    gate.confirmed,
                    gate.day(destination),
                    gate.current.folders,
                    gate.active(),
                )
            };
            let before = persisted(self, &hint.destination);
            self.observe_at(hint, now);
            dirty |= before != persisted(self, &self.current.destination);
        }
        if self.active()
            && self.current.labels_on_since.is_some()
            && self.labels_confirmed_at.is_none()
            && let ClockSample::Known(mark) = sample
        {
            // Only the confirming hint can cap the mark. A legacy gate
            // loaded without a fresh hint keeps the full known bound.
            let bound = if fresh {
                mark.min(clock_limit(self.current.at))
            } else {
                mark
            };
            self.labels_confirmed_at = Some(now.max(bound));
            dirty = true;
        }
        dirty
    }

    pub(super) fn erase(&self, records: &mut Vec<Record>) {
        // No install witness carries no authority to erase.
        if self.era.is_none() {
            return;
        }
        let before = records.len();
        records.retain(|r| {
            r.era == self.era
                && r.epoch > self.erased_all_through
                && self
                    .erased_through
                    .get(&r.destination)
                    .is_none_or(|n| r.epoch > *n)
        });
        if before > records.len() {
            eprintln!("session_days erased={}", before - records.len());
        }
    }
    fn day(&self, dest: &str) -> i32 {
        (self.latest.get(dest).copied().unwrap_or_default() / 86_400_000_000_000) as i32
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Record {
    destination: String,
    #[serde(default)]
    era: Option<u64>,
    #[serde(default)]
    labels_on_since: Option<i128>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    labels_confirmed_at: Option<i64>,
    #[serde(default)]
    from_zero: bool,
    epoch: u64,
    pub(super) through: u64,
    generation: u64,
    start: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    continues: Option<u64>,
    session: Box<str>,
    agent: bool,
    withheld: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) next_model: Option<Box<str>>,
    window: Option<Box<Window>>,
    // A merged tool has only one loaded flag. Keep any additional loads
    // until the same request credits the merged definition.
    #[serde(default)]
    extra_other_loads: u64,
    units: BTreeMap<i32, (u64, DaySums)>,
    floor: i32,
    #[serde(skip)]
    limit: Option<i32>,
    #[serde(skip)]
    clock_unreadable: bool,
}

pub(super) fn heap(records: &[Record]) -> usize {
    let mut bytes = std::mem::size_of_val(records);
    for r in records {
        bytes += r.next_model.as_deref().map_or(0, str::len);
        bytes += r.window.as_deref().map_or(0, Window::heap_bytes);
        bytes += r.units.values().map(|(_, s)| s.heap_bytes()).sum::<usize>();
    }
    bytes
}

fn generation(last: &mut u64, now: u64) -> Option<u64> {
    *last = now.max(last.checked_add(1)?);
    let random = getrandom::u64().ok()? >> 43;
    (*last < 1 << 42).then_some((*last << 21) | random)
}

pub(super) fn finish(records: &mut [Record], revision: u64, close: bool) -> bool {
    let Some(r) = records.last_mut() else {
        return false;
    };
    let Some(w) = &mut r.window else { return false };
    if close {
        w.close();
    } else {
        w.idle();
    }
    for mut sums in w.drain() {
        if r.extra_other_loads > 0
            && let Some((_, _, loads)) = sums
                .tools
                .iter_mut()
                .find(|(name, ..)| name.as_ref() == "other")
        {
            *loads = loads.saturating_add(std::mem::take(&mut r.extra_other_loads));
        }
        sums.day = sums.day.max(r.floor);
        let unit = r.units.entry(sums.day).or_default();
        unit.0 = revision;
        unit.1.day = sums.day;
        unit.1.merge(&sums);
    }
    if close {
        r.limit = None;
        r.window = None;
        r.extra_other_loads = 0;
    }
    true
}

// Keep row order and indices intact: an unresolved split refers to them.
// The counter exposes its open rows and tool list only in checkpoint form.
// Completed sums are drained before the checkpoint is saved.
fn mask_window(window: &mut Window) -> Result<u64> {
    let mut saved = serde_json::to_value(&*window)?;
    let mask = |name: &mut serde_json::Value| -> Result<()> {
        if !name.is_null() {
            let text = name
                .as_str()
                .ok_or_else(|| anyhow!("invalid window tool"))?;
            *name = json!(withheld_window_tool(text));
        }
        Ok(())
    };
    for row in saved["rows"]
        .as_array_mut()
        .ok_or_else(|| anyhow!("missing window rows"))?
    {
        mask(&mut row["k"][1])?;
    }
    // Window::tool_list updates by unique name. Collapse definitions now
    // so a subsequent size change cannot be overwritten by an older entry.
    let mut tools: Vec<(Box<str>, u64, bool)> = serde_json::from_value(saved["tools"].take())?;
    let mut size = 0_u64;
    let mut pending = 0_u64;
    let mut first = None;
    let mut kept = 0;
    tools.retain(|(name, bytes, loaded)| {
        if withheld_window_tool(name) == "other" {
            first.get_or_insert(kept);
            size = size.saturating_add(*bytes);
            pending += u64::from(!loaded);
            false
        } else {
            kept += 1;
            true
        }
    });
    if let Some(index) = first {
        tools.insert(index, ("other".into(), size, pending == 0));
    }
    saved["tools"] = serde_json::to_value(tools)?;
    *window = serde_json::from_value(saved)?;
    Ok(pending.saturating_sub(1))
}

impl Record {
    pub(super) fn apply_labels(&mut self, gate: &Gate) -> Result<bool> {
        if self.destination != gate.current.destination {
            return Ok(false);
        }
        let stamp = gate.current.labels_on_since;
        if self.labels_on_since == stamp
            && self.labels_confirmed_at == gate.labels_confirmed_at
            && (self.withheld || (stamp.is_some() && self.labels_confirmed_at.is_some()))
        {
            return Ok(false);
        }
        if !self.withheld {
            if let Some(window) = &mut self.window {
                self.extra_other_loads = mask_window(window)?;
            }
            for (_, sums) in self.units.values_mut() {
                *sums = masked_sums(sums);
            }
            self.withheld = true;
        }
        self.labels_on_since = stamp;
        self.labels_confirmed_at = gate.labels_confirmed_at;
        Ok(true)
    }

    pub(super) fn protected(&self, ack: &UploadAck) -> bool {
        ack.holds.contains_key(&self.generation) || ack.ids.iter().any(|id| id.1 == self.generation)
    }

    pub(super) fn advance(&mut self, offset: u64) {
        // Repair, restart and disabled reads may retain an old generation
        // without counting into it. Their parse cursor proves no coverage.
        if self.limit.is_some() {
            self.through = self.through.max(offset);
        }
    }

    pub(super) fn short(&self, key: &str, ack: &UploadAck, stats: &mut SourceStats) -> bool {
        let short = ack
            .holds
            .get(&self.generation)
            .is_some_and(|x| self.through < *x)
            || ack.ids.iter().any(|(file, g, start, _, through)| {
                *g == self.generation
                    && *start == self.start
                    && self.through < *through
                    && *file == file_key(key)
            });
        if short {
            stats.session_writes.short.insert(self.generation);
        }
        short
    }

    pub(super) fn recover(&self, last: &mut u64, ack: &UploadAck) -> bool {
        *last = (*last).max(self.generation >> 21);
        self.units.iter().any(|(day, (rev, _))| {
            let id = format!("{}/{}/{day}", self.destination, self.generation);
            !ack.windows
                .get(&id)
                .is_some_and(|a| a.answered && a.revision == *rev)
        })
    }

    pub(super) fn changed(&self, generation: u64) -> bool {
        self.units.values().any(|(rev, _)| *rev == generation)
    }
    pub(super) fn has_units(&self) -> bool {
        !self.units.is_empty()
    }
}

pub(super) fn birth_nanos(metadata: &std::fs::Metadata) -> Option<i64> {
    metadata
        .created()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_nanos()
        .try_into()
        .ok()
}

impl Index {
    #[expect(
        clippy::too_many_arguments,
        reason = "checkpoint bounds and pass identity"
    )]
    pub(super) fn begin_counts(
        &mut self,
        recovery: Option<(&UploadAck, &str)>,
        s: &mut ParseState,
        mode: Mode,
        offset: u64,
        end: u64,
        born: Option<i64>,
        revision: u64,
        now: u64,
    ) -> Result<()> {
        let gate = &self.gate;
        let records = &mut s.counts;
        for record in &mut *records {
            record.apply_labels(gate)?;
        }
        let forward = mode == Mode::Forward && gate.counting();
        // Only the first checkpoint gets a birth witness from the reader.
        let from_zero = forward
            && offset == 0
            && gate.since_nanos > 0
            && born.is_some_and(|b| b >= gate.since_nanos);
        if !forward
            || !records.last().is_some_and(|r| {
                r.era == gate.era
                    && r.epoch == gate.epoch
                    && r.destination == gate.current.destination
                    && r.through == offset
            })
        {
            finish(records, revision, true);
            records.retain(|r| !r.units.is_empty());
            if !gate.counting() || !plain_session_id(&s.session) {
                return Ok(());
            }
            let start = if from_zero { 0 } else { end };
            let reserved = recovery.and_then(|(ack, file)| {
                if !forward || ack.ids.is_empty() || ack.id_gate != Some(gate.binding()) {
                    return None;
                }
                let file = file_key(file);
                ack.ids.iter().find(|(key, g, at, _, _)| {
                    *key == file && *at == start && !records.iter().any(|r| r.generation == *g)
                })
            });
            let id = if let Some((_, id, _, _, _)) = reserved {
                self.last_window_ms = self.last_window_ms.max(id >> 21);
                *id
            } else if let Some(id) = generation(&mut self.last_window_ms, now) {
                id
            } else {
                return Ok(());
            };
            records.push(Record {
                era: gate.era,
                labels_on_since: gate.current.labels_on_since,
                labels_confirmed_at: gate.labels_confirmed_at,
                from_zero,
                destination: gate.current.destination.clone(),
                epoch: gate.epoch,
                through: start,
                generation: id,
                continues: None,
                start,
                session: s.session.clone(),
                agent: s.agent_author,
                withheld: gate.current.labels_on_since.is_none(),
                next_model: None,
                window: from_zero.then(Box::default),
                extra_other_loads: 0,
                units: BTreeMap::new(),
                floor: 0,
                limit: None,
                clock_unreadable: false,
            });
            if !from_zero {
                return Ok(());
            }
        }
        let r = records.last_mut().unwrap();
        // An empty repair has no additive boundary yet. Consume the first
        // regrowth without counting and wait for the next owned compaction.
        if !r.from_zero && r.start == 0 && r.through == 0 && r.units.is_empty() {
            r.start = end;
            r.through = end;
            return Ok(());
        }
        // A previously closed window cannot recount a reserved tail, even
        // if a later compaction could start a new window in this read.
        if r.window.is_none() && recovery.is_some_and(|(ack, _)| r.protected(ack)) {
            return Ok(());
        }
        let limit = gate.day(&r.destination) + 1;
        r.limit = Some(limit);
        r.clock_unreadable = gate.clock_unreadable;
        if let Some(w) = &mut r.window {
            w.limit_day(limit);
        }
        Ok(())
    }
}

impl LineSink<'_> {
    pub(super) fn counter_labels(&self, state: &ParseState, at: Option<OffsetDateTime>) -> bool {
        // Only this line can establish its time. File birth and the previous
        // request's time say nothing about consent for its names.
        state
            .counts
            .last()
            .filter(|r| r.limit.is_some() && !r.withheld && !r.clock_unreadable)
            .and_then(|r| r.labels_on_since.zip(r.labels_confirmed_at))
            .zip(at)
            .is_some_and(|((since, confirmed), line)| {
                let boundary = since.max(i128::from(confirmed));
                line.unix_timestamp_nanos() >= boundary && line <= OffsetDateTime::now_utc()
            })
    }
    pub(super) fn counter<'a>(
        &mut self,
        state: &'a mut ParseState,
        copied: bool,
    ) -> Option<&'a mut Window> {
        let r = state.counts.last_mut()?;
        (!copied && r.limit.is_some()).then_some(())?;
        r.window.as_deref_mut()
    }
    pub(super) fn compacted(
        &mut self,
        state: &mut ParseState,
        copied: bool,
        input: Option<u64>,
        at: Option<i64>,
    ) {
        if let Some(w) = self.counter(state, copied) {
            w.compacted(input, at);
            // A window compacted without a request can discard pending
            // definitions. Settle any credited loads before the next window.
            if state.counts.last().is_some_and(|r| r.extra_other_loads > 0) {
                finish(&mut state.counts, self.sink.generation, false);
                state.counts.last_mut().unwrap().extra_other_loads = 0;
            }
        } else if let Some(r) = state.counts.last_mut().filter(|_| !copied) {
            if let Some(limit) = r.limit {
                r.window.get_or_insert_with(Box::default).limit_day(limit);
            }
        }
    }
    pub(super) fn suspect_request(&mut self, state: &mut ParseState, copied: bool) {
        if let Some(w) = self.counter(state, copied) {
            w.suspect_request();
        }
    }
}

impl Gate {
    /// Restore only the counts from the previous immutable shards if local
    /// consent moved. Keep the lock through publication of the manifest.
    #[expect(clippy::too_many_arguments, reason = "one call site, all pass state")]
    pub(super) fn fence_commit(
        &self,
        run: &Run,
        source: Source,
        scope: &mut Scope,
        path: &Path,
        generation: u64,
        prior: Option<BTreeMap<u16, ShardRef>>,
        stats: &mut SourceStats,
    ) -> Option<(Option<File>, bool)> {
        let Some(prior) = prior else {
            return Some((None, false));
        };
        let (saved, guard) = Self::locked(run, source)?;
        let restored = !saved.gate.same_pass(self);
        if restored {
            let mut old = Scope::new(&scope.scope_id, scope.info.clone());
            old.shards = prior;
            for id in scope.shards.keys().copied().collect::<Vec<_>>() {
                if scope.shards[&id].generation != generation {
                    continue;
                }
                old.files.clear();
                old.load_shard(path, id).ok()?;
                scope.load_shard(path, id).ok()?;
                for (key, cp) in &mut scope.files {
                    cp.parse.counts = old
                        .files
                        .remove(key)
                        .map(|cp| cp.parse.counts)
                        .unwrap_or_default();
                    saved.gate.erase(&mut cp.parse.counts);
                }
                scope
                    .save_shard(path, id, generation, stats.shard_write(true))
                    .ok()?;
                scope.files.clear();
            }
        }
        Some((Some(guard), restored))
    }
}

/// The model rule both sides apply: provider/model ids pass; anything shaped like a
/// path, a file name or an opaque id becomes an unknown model.
pub(super) fn model_id_ok(id: &str) -> bool {
    const ROOTS: [&str; 10] = [
        "users", "home", "tmp", "var", "private", "volumes", "opt", "etc", "mnt", "root",
    ];
    let segments: Vec<&str> = id.split('/').collect();
    let segment_ok = |s: &&str| {
        s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:@+-".contains(&b))
    };
    let hex_run = id
        .split(|c: char| !c.is_ascii_hexdigit())
        .any(|run| run.len() >= 16);
    let uuid = id
        .as_bytes()
        .windows(36)
        .any(|w| std::str::from_utf8(w).is_ok_and(crate::hex::is_uuid));
    let extension = segments
        .last()
        .and_then(|s| s.rsplit_once('.'))
        .is_some_and(|(_, e)| {
            super::file::FILE_TYPES
                .split_ascii_whitespace()
                .any(|t| t.eq_ignore_ascii_case(e))
        });
    (1..=128).contains(&id.len())
        && (1..=3).contains(&segments.len())
        && segments.iter().all(segment_ok)
        && id.bytes().any(|b| b.is_ascii_alphabetic())
        && !ROOTS.iter().any(|r| segments[0].eq_ignore_ascii_case(r))
        && !hex_run
        && !uuid
        && !extension
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct Receipt {
    revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    shard: Option<u16>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    stale: bool,
    #[serde(skip)]
    parent: Option<u64>,
    #[serde(skip)]
    zero_start: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wire_revision: Option<u64>,
    answered: bool,
    invalid_build: Option<String>,
    withheld: bool,
    folder: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    frozen: Vec<Box<RawValue>>,
}

fn file_key(key: &str) -> String {
    crate::hex::sha256_lower(format!("ottto-session-day-file:{key}").as_bytes())[..32].to_owned()
}

impl UploadAck {
    pub(super) fn for_pass(file: &Path, gate: &Gate, stats: &mut SourceStats) -> Result<Self, ()> {
        let mut ack = Self::load(file).map_err(|_| ())?.unwrap_or_default();
        if !ack.ids.is_empty() && ack.id_gate != Some(gate.binding()) {
            // A switch can restore an older, unanswered checkpoint after a
            // longer sum landed. Discard the identity but keep its lower bound.
            for (_, generation, _, _, through) in ack.ids.drain(..) {
                ack.holds.insert(generation, through);
            }
            ack.id_gate = None;
            stats.record_ack(ack.save(file).map_err(|_| ())?);
        }
        Ok(ack)
    }

    pub(super) fn save_final(&self, path: &Path, stats: &mut SourceStats) -> bool {
        #[cfg(test)]
        if !tests::roll::before_settlement() {
            return false;
        }
        self.save(path).map(|write| stats.record_ack(write)).is_ok()
    }

    // Only persist this change after verifying the manifest that owns these records.
    pub(super) fn cover(&mut self, key: &str, records: &[Record]) {
        if self.ids.is_empty() {
            return;
        }
        let file = file_key(key);
        self.ids.retain(|(f, g, start, _, through)| {
            *f != file
                || !records.iter().any(|r| {
                    (r.generation == *g && r.start == *start && r.through >= *through)
                        || (r.continues == Some(*g) && r.start >= *through)
                })
        });
        if self.ids.is_empty() {
            self.id_gate = None;
        }
    }
}

#[cfg(test)]
pub(super) fn receipts(run: &Run, source: Source, id: &str) -> UploadAck {
    read_json(&ack_path(&run.state_dir, source, id))
        .ok()
        .flatten()
        .unwrap_or_default()
}

impl Gate {
    pub(super) fn clear(&self, records: &mut [Record], ack: &UploadAck, caught_up: bool) {
        for r in records {
            let latest = r.units.keys().next_back().copied();
            let today = self.day(&r.destination);
            r.units.retain(|&day, (revision, _)| {
                let key = format!("{}/{}/{day}", r.destination, r.generation);
                let confirmed = ack
                    .windows
                    .get(&key)
                    .is_some_and(|a| a.answered && a.revision == *revision);
                if confirmed && day < today && (caught_up || latest > Some(day)) {
                    r.floor = r.floor.max(day + 1);
                    // Keep the exact stale unit and its receipt until its
                    // siblings settle, even across a partial receipt sweep.
                    return ack.windows[&key].stale;
                }
                true
            });
        }
    }
}

impl Receipt {
    // Frozen pieces are already compact JSON. Include brackets and separators
    // for a present array. Empty arrays are omitted from the receipt.
    pub(super) fn frozen_bytes(&self) -> u64 {
        if self.frozen.is_empty() {
            return 0;
        }
        1 + self
            .frozen
            .iter()
            .map(|piece| piece.get().len() as u64 + 1)
            .sum::<u64>()
    }

    // Only complete revisions settle. A stale or expired revision is final
    // but is not evidence that the server has started serving these rows.
    fn answer(&mut self, results: &[Answer], pieces: usize, build: &str) -> bool {
        if results.len() != pieces || pieces == 0 {
            return false;
        }
        if results.contains(&Answer::Invalid) {
            self.invalid_build = Some(build.to_owned());
            return false;
        }
        self.stale = results.contains(&Answer::Stale);
        self.answered = true;
        self.invalid_build = None;
        self.frozen.clear();
        results.iter().all(|answer| *answer == Answer::Accepted)
    }

    fn owed(&self, revision: u64, build: &str) -> bool {
        self.invalid_build.as_deref() != Some(build) && (!self.answered || revision > self.revision)
    }

    fn project(&self, sums: &DaySums) -> (DaySums, usize) {
        let mut sums = sums.clone();
        let mut hidden = 0;
        for (_, rows) in &mut sums.windows {
            for (_, model, _) in rows {
                if model.as_deref().is_some_and(|m| !model_id_ok(m)) {
                    *model = None;
                    hidden += 1;
                }
            }
        }
        // Nulling unsafe models can also collapse two keys.
        let projected = if self.withheld {
            masked_sums(&sums)
        } else {
            sums.renamed(Clone::clone, |name| name.into())
        };
        (projected, hidden)
    }
}

fn masked_sums(sums: &DaySums) -> DaySums {
    let tool = |name: &str| Box::<str>::from(withheld_window_tool(name));
    sums.renamed(
        |key| {
            let mut key = key.clone();
            key.1 = key.1.as_deref().map(tool);
            key
        },
        tool,
    )
}

const PIECE_BYTES: usize = 640 * 1024;
const POST_BYTES: usize = 512_000;
const POST_UNITS: usize = 2_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    Accepted,
    Final,
    Stale,
    Invalid,
}

fn answers(words: &[String], expected: usize) -> Option<Vec<Answer>> {
    if words.len() != expected {
        return None;
    }
    words
        .iter()
        .map(|word| match word.as_str() {
            "stored" | "replaced" | "duplicate" => Some(Answer::Accepted),
            "expired" => Some(Answer::Final),
            "stale" => Some(Answer::Stale),
            "invalid" => Some(Answer::Invalid),
            _ => None,
        })
        .collect()
}

pub(super) enum Reply {
    Refused,
    Answers(Vec<String>),
}

pub(super) fn post(client: &SnapshotApiClient, token: &str, body: &[u8]) -> Result<Reply> {
    let encoded = gzip(body).ok_or_else(|| anyhow!("window compression failed"))?;
    let mut attempts = 0;
    let sent = loop {
        attempts += 1;
        let request = client.session_day_post(token);
        #[cfg(test)]
        tests::before_transport(attempts);
        let sent = relay_sent(token, request.send_bytes(&encoded));
        if attempts == POST_ATTEMPTS || !matches!(sent, Err(ureq::Error::Transport(_))) {
            break sent;
        }
    };
    if let Ok(response) = &sent {
        anyhow::ensure!(
            (200..300).contains(&response.status()),
            "unexpected session-day response"
        );
    }
    if matches!(sent, Err(ureq::Error::Status(400 | 403 | 413, _))) {
        return Ok(Reply::Refused);
    }
    let reply = match relay_token_upload_response(sent, "session days") {
        Err(error) if error.is::<crate::snapshot_client::UploadRefused>() => {
            return Ok(Reply::Refused)
        }
        other => other?,
    };
    match reply["accepted"].as_bool() {
        Some(false) => Ok(Reply::Refused),
        Some(true) => Ok(Reply::Answers(Vec::deserialize(&reply["results"])?)),
        None => Err(anyhow!("missing session-day acceptance")),
    }
}

impl Receipt {
    fn freeze(&mut self, r: &Record, s: &DaySums, key: &str, info: &ScopeInfo) -> Result<usize> {
        let (s, hidden) = self.project(s);
        let file = file_key(key);
        let date = OffsetDateTime::from_unix_timestamp(i64::from(s.day) * 86400)?.date();
        let mut base = json!({
            "session_id": r.session,
            "day": date.to_string(),
            "file_key": file,
            "generation": r.generation,
            "start_offset": r.start,
            "revision": self.wire_revision.unwrap_or(self.revision),
            "workspace_hash": info.workspace_hash,
            "agent_thread": r.agent,
            "names_withheld": self.withheld,
            "rows": [],
            "piece": 0
        });
        if let Some(hash) = &info.identity.repository_hash {
            base["repository_hash"] = json!(hash);
        }
        if let Some(id) = &self.folder {
            base["config_root_id"] = json!(id);
        }
        let rows = s.wire_rows();
        let h = s.head;
        let values = json!({
            "requests": h[0],
            "unmeasured_requests": h[1],
            "windows_started": h[2],
            "start_input_sum": h[3],
            "compactions": h[4],
            "compaction_input_sum": h[5],
            "unplaced_tokens": h[6],
            "removed_tokens": h[7],
            "suspect_requests": h[8],
            "pieces": rows.len() + 1
        });
        let mut piece = base.clone();
        for (name, value) in values.as_object().unwrap() {
            piece[name] = value.clone();
        }
        if let Some(parent) = self.parent {
            piece["continues"] = json!(parent);
        }
        if !s.tools.is_empty() {
            piece["tools"] = json!(s.tools);
        }
        let mut pieces = vec![piece];
        let mut size = pieces[0].to_string().len();
        anyhow::ensure!(size <= PIECE_BYTES);
        for row in rows {
            let row = json!(row);
            let bytes = row.to_string().len() + 1;
            let mut rows = pieces.last_mut().unwrap()["rows"].as_array_mut().unwrap();
            if size + bytes > PIECE_BYTES || rows.len() == 5000 {
                base["piece"] = json!(pieces.len());
                size = base.to_string().len();
                anyhow::ensure!(size + bytes <= PIECE_BYTES);
                pieces.push(base.clone());
                rows = pieces.last_mut().unwrap()["rows"].as_array_mut().unwrap();
            }
            size += bytes;
            rows.push(row);
        }
        pieces[0]["pieces"] = json!(pieces.len());
        self.frozen = pieces.iter().map(to_raw_value).collect::<Result<_, _>>()?;
        Ok(hidden)
    }
}

// Count the envelope once and commas only between units. A single large
// piece travels alone, so taking a batch always advances a nonempty queue.
fn batch<'a>(ack: &'a UploadAck, queue: &[(String, usize)], overhead: usize) -> Vec<&'a RawValue> {
    let mut size = overhead;
    let mut units = Vec::new();
    for (key, index) in queue.iter().take(POST_UNITS) {
        let piece = &ack.windows[key].frozen[*index];
        size += piece.get().len() + usize::from(!units.is_empty());
        if !units.is_empty() && size > POST_BYTES {
            break;
        }
        units.push(piece.as_ref());
    }
    units
}

#[derive(Debug, Default, Clone)]
#[cfg_attr(test, derive(Serialize, Deserialize))]
pub(super) struct SessionWrites {
    counts_shared_uncompressed: u64,
    counts_all_uncompressed: u64,
    session_shards: u64,
    frozen_uncompressed: u64,
    receipts_uncompressed: u64,
    install: u64,
    clock: u64,
    ack_packed: u64,
    upload_us: u64,
    pub(super) counted_bytes: u64,
    stale_before_roll: u64,
    stale_recount: u64,
    #[cfg_attr(test, serde(skip))]
    short: BTreeSet<u64>,
    #[cfg_attr(test, serde(skip))]
    send_gate: Option<Gate>,
    #[cfg_attr(test, serde(skip))]
    pub(super) failed: BTreeSet<String>,
    stopped: bool,
}

impl SourceStats {
    pub(super) fn shard_write(&mut self, session_only: bool) -> impl FnOnce(u64, u64) + '_ {
        move |packed, counts| {
            self.state_bytes += packed;
            self.session_writes.counts_all_uncompressed += counts;
            if session_only {
                self.session_writes.session_shards += packed;
            } else {
                self.session_writes.counts_shared_uncompressed += counts;
            }
        }
    }

    pub(super) fn record_ack(&mut self, write: super::upload::AckWrite) {
        self.state_bytes += write.bytes;
        self.session_writes.frozen_uncompressed += write.frozen_uncompressed;
        self.session_writes.receipts_uncompressed += write.receipts_uncompressed;
        if write.receipts_uncompressed != 0 {
            self.session_writes.ack_packed += write.bytes;
        }
    }

    pub(super) fn record_install(&mut self, bytes: u64) {
        self.state_bytes += bytes;
        self.session_writes.install += bytes;
    }

    fn record_clock(&mut self, bytes: u64) {
        self.state_bytes += bytes;
        self.session_writes.clock += bytes;
    }

    pub(super) fn session_days(&self, source: Source) -> String {
        let SessionWrites {
            counts_shared_uncompressed,
            counts_all_uncompressed,
            session_shards,
            frozen_uncompressed,
            receipts_uncompressed,
            install,
            clock,
            ack_packed,
            upload_us,
            counted_bytes,
            stale_before_roll,
            stale_recount,
            ..
        } = self.session_writes;
        let upload_cpu_ms = upload_us / 1000;
        let held_short_prefix = self.session_writes.short.len();
        // Estimated at 0.5 ms per MB. Per-line timing costs more than counting.
        let read_cpu_ms_est = counted_bytes as f64 / 2_000_000.0;
        let feature_bytes = counts_shared_uncompressed
            + session_shards
            + frozen_uncompressed
            + receipts_uncompressed
            + install
            + clock;
        format!(
            "session_days source={source:?} feature_bytes={feature_bytes} counts_shared_uncompressed={counts_shared_uncompressed} session_shards={session_shards} frozen_uncompressed={frozen_uncompressed} receipts_uncompressed={receipts_uncompressed} install={install} clock={clock} state_bytes={} counts_all_uncompressed={counts_all_uncompressed} ack_packed={ack_packed} upload_cpu_ms={upload_cpu_ms} counted_bytes={counted_bytes} read_cpu_ms_est={read_cpu_ms_est:.3} stale_before_roll={stale_before_roll} stale_recount={stale_recount} held_short_prefix={held_short_prefix} counts={:?}",
            self.state_bytes, self.windows
        )
    }

    fn count(&mut self, key: &str, n: usize) {
        *self.windows.entry(key.to_owned()).or_default() += n;
    }
}

pub(super) type Shards = BTreeMap<u16, BTreeMap<String, super::checkpoint::Checkpoint>>;

pub(super) fn resident_budget() -> usize {
    #[cfg(test)]
    if tests::roll::BUDGET.get() != 0 {
        return tests::roll::BUDGET.get();
    }
    POST_BYTES
}

#[derive(Default)]
pub(super) struct Batch {
    pub(super) shards: Shards,
    pub(super) buffered: usize,
    pub(super) delivery: Option<Delivery>,
    remaining: Option<BTreeSet<u16>>,
}

pub(super) struct Delivery {
    pub(super) owed: BTreeSet<u16>,

    stale: u64,
    ack: UploadAck,
    queue: Vec<(String, usize)>,
    dirty: bool,
}

struct Projections {
    prior: BTreeMap<String, Receipt>,
    sequence: u64,
    ids: Vec<(String, u64, u64, u64, u64)>,
    delivery: Delivery,
}

impl Projections {
    fn stage(
        &mut self,
        sender: &Sender<'_>,
        record: &Record,
        file: &Path,
        key: &str,
        info: &ScopeInfo,
        stats: &mut SourceStats,
    ) -> Result<(), ()> {
        let gate = sender.gate;
        let before = self.delivery.queue.len();
        let short = record.short(key, &self.delivery.ack, stats);
        for (&day, &(revision, ref sums)) in &record.units {
            let id = format!("{}/{}/{day}", record.destination, record.generation);
            let prior = self.prior.remove(&id).unwrap_or_default();
            let receipt = self.delivery.ack.windows.entry(id.clone()).or_insert(prior);
            receipt.shard = Some(super::scope::shard_id(key));
            if short || (receipt.answered && receipt.revision == revision) {
                continue;
            }
            if record.destination != gate.current.destination
                || day > gate.day(&record.destination)
                || !receipt.owed(revision, sender.build)
            {
                continue;
            }
            // Rebuild even frozen readable pieces before a retry.
            let withheld = gate.clock_unreadable || record.withheld || receipt.withheld;
            let folder = sender.folders.as_ref().and_then(|p| p.transcript_id(file));
            let last = receipt.wire_revision.unwrap_or(receipt.revision);
            self.sequence = self
                .sequence
                .max(revision)
                .max(last.checked_add(1).ok_or(())?);
            let mut next = Receipt {
                revision,
                wire_revision: Some(self.sequence),
                shard: receipt.shard,
                parent: record.continues.filter(|_| gate.roll_ok),
                zero_start: record.start == 0,
                withheld,
                folder,
                ..Default::default()
            };
            let Ok(hidden) = next.freeze(record, sums, key, info) else {
                stats.count("oversize", 1);
                continue;
            };
            stats.count("nulled", hidden);
            *receipt = next;
            self.delivery
                .queue
                .extend((0..receipt.frozen.len()).map(|i| (id.clone(), i)));
        }
        if self.delivery.queue.len() != before {
            let generation = record.generation;
            self.ids.push((
                file_key(key),
                generation,
                record.start,
                self.sequence,
                record.through,
            ));
        }
        Ok(())
    }
}

struct Sender<'a> {
    gate: &'a Gate,
    build: &'a str,
    folders: Option<crate::snapshot_roots::folders::Page>,
}

impl Sender<'_> {
    // Stage the selected shards before changing either their receipts or the
    // durable sequence. A damaged shard must never look like a removal.
    fn prepare(
        &self,
        run: &Run,
        source: Source,
        scope: &mut Scope,
        group: &mut Batch,
        index: &Index,
        stats: &mut SourceStats,
    ) -> Result<Option<Delivery>, ()> {
        let id = scope.scope_id.as_str();
        let path = scope_path(&run.state_dir, source, id);
        let shards = &mut group.shards;
        let disk = group.remaining.is_some();
        let prior = group.delivery.as_ref();
        let file = ack_path(&run.state_dir, source, id);
        let mut reservation = UploadAck::for_pass(&file, self.gate, stats)?;
        // Earlier groups have only provisional answers. Extend the durable
        // reservation from disk, never from their speculative receipts.
        let mut ack = prior.map_or(&reservation, |d| &d.ack).clone();
        let owed = prior.map(|d| &d.owed).or_else(|| index.owed_shards.get(id));
        // The existing committed marker is a scope-local sequence independent
        // of both the ack and the discovery index. Reserve before publishing
        // new pieces so loss of either cannot reuse a wire revision.
        let marker = path.with_extension("committed");
        let previous = reservation
            .ids
            .iter()
            .map(|id| id.3)
            .fold(read_json::<u64>(&marker)?.unwrap_or_default(), u64::max);
        let mut staged = Projections {
            prior: std::mem::take(&mut ack.windows),
            sequence: previous.checked_add(1).ok_or(())?.max(scope.generation),
            ids: Vec::new(),
            delivery: Delivery {
                owed: owed
                    .or(group.remaining.as_ref())
                    .cloned()
                    .unwrap_or_default(),
                stale: prior.map_or(0, |d| d.stale),
                ack,
                queue: Vec::new(),
                dirty: !reservation.ids.is_empty() || prior.is_some_and(|d| d.dirty),
            },
        };
        let mut replacement = None;
        let selected: Vec<_> = match &group.remaining {
            Some(ids) => ids.iter().copied().collect(),
            None => shards.keys().copied().collect(),
        };
        let mut defer = false;
        for shard in selected {
            let files = if disk {
                scope.shards.get(&shard).ok_or(())?;
                scope.load_shard(&path, shard)?;
                stats.peak_accounted_bytes = stats
                    .peak_accounted_bytes
                    .max(group.buffered + scope.accounted_bytes());
                let bytes = scope.file_bytes();
                if !shards.is_empty() && group.buffered + bytes > resident_budget() {
                    scope.files.clear();
                    break;
                }
                group.buffered += bytes;
                group.remaining.as_mut().unwrap().remove(&shard);
                &mut scope.files
            } else {
                shards.get_mut(&shard).unwrap()
            };
            let mut masked = false;
            for (key, cp) in files {
                if disk {
                    staged.delivery.ack.cover(key, &cp.parse.counts);
                }
                self.gate.erase(&mut cp.parse.counts);
                for record in &mut cp.parse.counts {
                    masked |= record.apply_labels(self.gate).map_err(|_| ())?;
                    staged.stage(self, record, cp.path.as_ref(), key, &scope.info, stats)?;
                }
            }
            defer |= !disk && masked;
            if disk && masked {
                // Stage immutable replacements. Until the entire scope has
                // loaded successfully the old manifest remains authoritative.
                let generation = match replacement {
                    Some(n) => n,
                    None => {
                        let next = scope.begin_masks(&path)?;
                        replacement = Some(next);
                        next
                    }
                };
                scope
                    .save_shard(&path, shard, generation, stats.shard_write(true))
                    .map_err(|_| ())?;
            }
            if disk {
                shards.insert(shard, std::mem::take(&mut scope.files));
                if group.buffered >= resident_budget() {
                    break;
                }
            }
        }
        // A stricter mask must be durable before posting. The ordinary write
        // publishes these maps, then the leftover path can send them.
        if defer {
            return Ok(None);
        }
        if let Some(rest) = &group.remaining
            && (rest.iter().any(|id| !scope.shards.contains_key(id))
                || !scope.verify_shards(&path, rest.iter().copied()).is_empty())
        {
            return Err(());
        }
        if let Some(generation) = replacement {
            scope.publish_masks(&path, source, generation, &mut stats.state_bytes)?;
        }
        let mut delivery = staged.delivery;
        delivery
            .ack
            .windows
            .retain(|_, receipt| receipt.revision != 0 || receipt.withheld);
        for (key, prior) in staged.prior {
            if prior.shard.is_some_and(|id| shards.contains_key(&id)) {
                delivery.dirty = true;
            } else {
                delivery.ack.windows.insert(key, prior);
            }
        }
        if !staged.ids.is_empty() {
            // All early groups share one reservation. A disk retry has a
            // published identity and the marker reserves its revision. Omit
            // its IDs when an unrelated interrupted send still needs the list.
            if !disk {
                reservation.ids.extend(staged.ids);
                reservation.id_gate = Some(self.gate.binding());
            } else if delivery.ack.ids.is_empty() {
                reservation.ids = staged.ids;
                reservation.id_gate = Some(self.gate.binding());
            }
            for (id, receipt) in &delivery.ack.windows {
                if receipt.withheld && !receipt.frozen.is_empty() {
                    reservation.windows.entry(id.clone()).or_default().withheld = true;
                }
            }
            for r in reservation.windows.values_mut() {
                r.frozen.clear();
            }
            stats.record_ack(reservation.save(&file).map_err(|_| ())?);
            stats.state_bytes += write_json(&marker, &staged.sequence).map_err(|_| ())?;
            delivery.dirty = true;
        }
        Ok(Some(delivery))
    }

    fn admitted<T>(
        &self,
        run: &Run,
        source: Source,
        target: &mut UploadTarget,
        post: impl FnOnce(&mut UploadTarget) -> T,
    ) -> Option<T> {
        let (saved, guard) = Gate::locked(run, source)?;
        let path = admission_path(&run.state_dir).ok()?;
        let (handle, false) = admission(&path).ok()? else {
            return None;
        };
        let file = handle.file.try_lock().ok()?;
        uninterrupted(|| file.lock_shared()).ok()?;
        let _lease = UploadLease(file);
        if !admission_current(&path, &handle).ok()? || !self.gate.permitted(&saved, target) {
            return None;
        }
        drop(guard);
        Some(post(target))
    }

    fn transmit(
        &self,
        run: &Run,
        source: Source,
        target: &mut UploadTarget,
        stats: &mut SourceStats,
        delivery: &mut Delivery,
        body: &mut serde_json::Value,
    ) -> Option<File> {
        body["units"] = json!([]);
        let overhead = body.to_string().len();
        stats.session_writes.stopped = true;
        let mut queue = delivery.queue.as_slice();
        let mut results = Vec::new();
        let mut stop = false;
        while !queue.is_empty() {
            let units = batch(&delivery.ack, queue, overhead);
            let (keys, rest) = queue.split_at(units.len());
            queue = rest;
            body["units"] = json!(units);
            let bytes = serde_json::to_vec(body).ok()?;
            #[cfg(test)]
            tests::body_prepared(run);
            let Some(reply) = self.admitted(run, source, target, |target| {
                stats.count("units", keys.iter().filter(|(_, i)| *i == 0).count());
                stats.count("pieces", keys.len());
                stats.count("bytes", bytes.len());
                target.uploader.post_windows(&bytes)
            }) else {
                stats.count("fenced", 1);
                return None;
            };
            let Ok(reply) = reply else {
                stop = true;
                break;
            };
            let Some((mut saved, _guard)) =
                Gate::locked(run, source).filter(|(saved, _)| self.gate.permitted(saved, target))
            else {
                stats.count("fenced", 1);
                return None;
            };
            let before = saved.gate.confirmed;
            match reply {
                Reply::Refused => {
                    stats.count("refused", 1);
                    saved.gate.confirmed = false;
                    stop = true;
                }
                Reply::Answers(words) => {
                    let Some(valid) = answers(&words, keys.len()) else {
                        results.clear();
                        continue;
                    };
                    for ((k, piece), (word, answer)) in keys.iter().zip(words.iter().zip(valid)) {
                        stats.count(word, 1);
                        let a = delivery.ack.windows.get_mut(k)?;
                        if *piece == 0 {
                            results.clear();
                        }
                        results.push(answer);
                        let pieces = a.frozen.len();
                        if *piece + 1 == pieces && results.len() == pieces {
                            saved.gate.confirmed |= a.answer(&results, pieces, self.build);
                            stats.session_writes.stale_recount +=
                                u64::from(a.stale && a.zero_start);
                            delivery.dirty = true;
                            results.clear();
                        }
                    }
                }
            }
            if saved.gate.confirmed != before {
                let path = install_path(&run.state_dir, source.label());
                stats.record_install(write_json(&path, &saved).ok()?);
            }
            if stop {
                break;
            }
        }
        #[cfg(test)]
        if !delivery.queue.is_empty() {
            tests::roll::after_post(run)?;
        }
        for r in delivery.ack.windows.values_mut() {
            r.frozen.clear();
        }
        let Some((_, guard)) =
            Gate::locked(run, source).filter(|(saved, _)| self.gate.permitted(saved, target))
        else {
            stats.count("fenced", 1);
            return None;
        };
        stats.session_writes.stopped = stop;
        Some(guard)
    }
}

impl SourceStats {
    pub(super) fn cleanup_debt(&mut self, id: &str, index: &mut Index) {
        self.count("scope_failed", 1);
        self.session_writes.failed.insert(id.to_owned());
        index.owed_shards.remove(id);
        index.owed_windows.insert(id.to_owned());
    }

    pub(super) fn timed_upload<T>(&mut self, work: impl FnOnce(&mut Self) -> T) -> T {
        let clock = || {
            #[cfg(test)]
            if let Some(t) = tests::roll::upload_clock() {
                return Some(t);
            }
            super::harvest::thread_cpu_micros()
        };
        let start = clock();
        let result = work(self);
        if let Some((start, end)) = start.zip(clock()) {
            self.session_writes.upload_us += end.saturating_sub(start);
        }
        result
    }

    // Earlier groups released their guards before reading more or posting.
    // Revalidate all provisional rolls and hold this guard through publication.
    pub(super) fn publication_guard(
        &mut self,
        run: &Run,
        source: Source,
        target: &UploadTarget,
    ) -> Option<File> {
        let gate = self.session_writes.send_gate.as_ref()?;
        let (saved, guard) = Gate::locked(run, source)?;
        if !gate.permitted(&saved, target) {
            self.count("fenced", 1);
            self.session_writes.stopped = true;
            return None;
        }
        Some(guard)
    }
}

impl Gate {
    fn permitted(&self, saved: &InstallRecord, target: &UploadTarget) -> bool {
        saved.gate.same_pass(self)
            && saved.gate.current.labels_on_since == self.current.labels_on_since
            && saved.gate.labels_confirmed_at == self.labels_confirmed_at
            && saved.gate.active()
            && saved.gate.current.folders == self.current.folders
            && self.recent()
            && target.uploader.binding_current(&self.current.destination)
    }
}

impl Delivery {
    pub(super) fn commit(
        self,
        file: &Path,
        id: &str,
        index: &mut Index,
        stats: &mut SourceStats,
    ) -> Option<()> {
        stats.session_writes.stale_before_roll += self.stale;
        if self.dirty && !self.ack.save_final(file, stats) {
            stats.cleanup_debt(id, index);
            return None;
        }
        if self.owed.is_empty() {
            index.owed_windows.remove(id);
            index.owed_shards.remove(id);
        } else {
            index.owed_windows.insert(id.to_owned());
            index.owed_shards.insert(id.to_owned(), self.owed);
        }
        Some(())
    }

    fn settle(
        &mut self,
        shards: &mut Shards,
        last: &mut u64,
        now: u64,
        gate: &Gate,
        short: &BTreeSet<u64>,
    ) -> BTreeSet<u16> {
        let mut rolled = BTreeSet::new();
        let receipts = &mut self.ack.windows;
        for (&id, files) in shards {
            self.owed.remove(&id);
            for r in files.values_mut().flat_map(|cp| &mut cp.parse.counts) {
                let keys = r.units.iter().map(|(day, (rev, _))| {
                    (format!("{}/{}/{day}", r.destination, r.generation), *rev)
                });
                if short.contains(&r.generation)
                    || !keys.clone().all(|(key, rev)| {
                        receipts
                            .get(&key)
                            .is_some_and(|a| a.answered && a.revision == rev)
                    })
                {
                    self.owed.insert(id);
                } else if gate.roll_ok
                    && r.has_units()
                    && r.through > 0
                    && r.destination == gate.current.destination
                    && r.units.keys().all(|day| *day <= gate.day(&r.destination))
                {
                    *last = (*last).max(r.generation >> 21);
                    let Some(next) = generation(last, now) else {
                        continue;
                    };
                    for (key, _) in keys {
                        self.stale += u64::from(receipts.remove(&key).unwrap().stale);
                    }
                    r.continues = Some(r.generation);
                    r.generation = next;
                    r.start = r.through;
                    r.units.clear();
                    rolled.insert(id);
                    self.dirty = true;
                }
            }
        }
        rolled
    }
}

pub(super) fn send(
    run: &Run,
    source: Source,
    index: &mut Index,
    target: &mut UploadTarget,
    stats: &mut SourceStats,
    pending: Option<(&Scope, &mut Batch)>,
) -> Option<Delivery> {
    if stats.session_writes.stopped
        || !index.gate.counting()
        || stats.cut
        || Instant::now() >= run.deadline
    {
        return None;
    }
    stats.timed_upload(|stats| send_inner(run, source, index, target, stats, pending))
}

fn send_inner(
    run: &Run,
    source: Source,
    index: &mut Index,
    target: &mut UploadTarget,
    stats: &mut SourceStats,
    mut pending: Option<(&Scope, &mut Batch)>,
) -> Option<Delivery> {
    stats.session_writes.stopped = true;
    let gate = if let Some(saved) = &stats.session_writes.send_gate {
        saved.clone()
    } else {
        let pass = &index.gate;
        let hint = target.uploader.window_hint().ok()?;
        let Some(mut gate) = Gate::refresh(
            (&run.state_dir, run.clock),
            OffsetDateTime::now_utc,
            source,
            hint,
            Some(target),
            Some(pass),
            stats,
        ) else {
            stats.count("fenced", 1);
            return None;
        };
        gate.restore_check(index);
        index.gate.clock_unreadable |= gate.clock_unreadable;
        stats.session_writes.send_gate = Some(gate.clone());
        gate
    };
    let pass = &index.gate;
    if !gate.same_pass(pass)
        || !gate.active()
        || !gate.fresh_hint
        || !gate.recent()
        || gate.current.folders != pass.current.folders
    {
        stats.count("fenced", 1);
        return None;
    }
    stats.session_writes.stopped = false;
    let build =
        ottto_core::compiled_build_id().unwrap_or_else(ottto_core::compiled_release_version);
    let folders = if gate.current.folders {
        let (product, _) = super::harvest::source_order(0)
            .into_iter()
            .find(|p| p.1 == source)?;
        let home = crate::snapshot_sync::home_dir().ok()?;
        crate::snapshot_roots::folders::Page::capture(product, &home, &[]).ok()
    } else {
        None
    };
    let sender = Sender {
        gate: &gate,
        folders,
        build: &build,
    };
    let mut body = json!({
        "contract": "context_composition_session_days:v2",
        "agent_source": source.label(),
        "machine_id": target.machine_id,
        "collector_version": super::COLLECTOR_VERSION,
        "counting_version": 1,
        "captured_at": run.now.format(&Rfc3339).ok()?,
        "units": []
    });
    let scopes = pending.as_ref().map_or_else(
        || index.owed_windows.clone(),
        |(s, _)| BTreeSet::from([s.scope_id.clone()]),
    );
    for id in scopes {
        if index.quarantined_scopes.contains_key(&id) || stats.session_writes.failed.contains(&id) {
            continue;
        }
        let path = scope_path(&run.state_dir, source, &id);
        let mut loaded = Batch::default();
        let current = pending.as_ref().map(|(s, _)| *s);
        let (mut scope, group) = if let Some((s, batch)) = &mut pending {
            let mut scope = Scope::new(&id, s.info.clone());
            scope.generation = s.generation;
            (scope, &mut **batch)
        } else {
            stats.count("scopes_loaded", 1);
            let Ok(Some(scope)) = super::scope::load_manifest(&path, source, &id, false) else {
                stats.count("scope_failed", 1);
                continue;
            };
            if index
                .scope_generations
                .get(&id)
                .is_some_and(|g| *g != scope.generation)
            {
                stats.count("scope_failed", 1);
                continue;
            }
            loaded.remaining = Some(
                index
                    .owed_shards
                    .get(&id)
                    .cloned()
                    .unwrap_or_else(|| scope.shards.keys().copied().collect()),
            );
            (scope, &mut loaded)
        };
        loop {
            let Ok(delivery) = sender.prepare(run, source, &mut scope, group, index, stats) else {
                stats.count("scope_failed", 1);
                break;
            };
            let mut delivery = delivery?;
            let shards = &mut group.shards;
            let _guard = sender.transmit(run, source, target, stats, &mut delivery, &mut body)?;
            if let Some(s) = current
                && group.delivery.is_none()
                && index.owed_windows.contains(&id)
                && !index.owed_shards.contains_key(&id)
            {
                delivery.owed.extend(s.shards.keys());
            }
            let now = (run.now.unix_timestamp_nanos() / 1_000_000) as u64;
            let rolled = delivery.settle(
                shards,
                &mut index.last_window_ms,
                now,
                &gate,
                &stats.session_writes.short,
            );
            if current.is_some() {
                return Some(delivery);
            }
            if !rolled.is_empty() {
                let next = scope.begin_masks(&path).ok()?;
                for shard in rolled {
                    scope.files = shards.remove(&shard)?;
                    scope
                        .save_shard(&path, shard, next, stats.shard_write(true))
                        .ok()?;
                }
                scope
                    .publish_masks(&path, source, next, &mut stats.state_bytes)
                    .ok()?;
            }
            let file = ack_path(&run.state_dir, source, &id);
            if delivery.commit(&file, &id, index, stats).is_none() {
                break;
            }
            if stats.session_writes.stopped {
                return None;
            }
            if group.remaining.as_ref()?.is_empty() || !index.owed_shards.contains_key(&id) {
                break;
            }
            shards.clear();
            scope.files.clear();
            group.buffered = 0;
        }
    }
    None
}
#[cfg(test)]
pub(super) mod tests;
