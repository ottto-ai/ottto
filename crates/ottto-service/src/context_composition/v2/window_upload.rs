//! Forward-only session-day accounting, consent fences and receipt decisions.
mod columns;
pub(super) mod recount;
mod skills_cache;
use skills_cache::{project_key, projected_sums};

use super::checkpoint::{
    file_identity, install_path, read_json, write_json, Index, InstallRecord, ParseState,
};
use super::file::{LineSink, Source};
use super::harvest::{index_path, state_dir, Mode, Run, SourceStats};
use super::scope::{scope_file_stem, scope_path, Scope, ScopeInfo, ShardRef};
use super::upload::{ack_path, ack_stamp, plain_session_id, AckStamp, UploadAck, UploadTarget};
use super::window_start::Saved;
use crate::composition_kinds::names::masked;
use crate::context_counter::{DaySums, Window, TYPE_RULES};
use crate::snapshot_client::{
    gzip, relay_sent, relay_token_upload_response, SnapshotApiClient, SNAPSHOT_HTTP_READ_TIMEOUT,
};
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use serde_json::value::{to_raw_value, RawValue};
use serde_json::{json, Value};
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
    // Retain the counting decision across failed fetches. Sending still needs a fresh hint.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    skills_cache: bool,
    // Only a live response can select the upload layout. Both readers always count.
    #[serde(skip)]
    token_types: bool,
    #[serde(skip)]
    recount_days: u64,
}

/// The signed-in account as the saved state names it.
pub(super) fn account_key() -> Option<String> {
    destination().ok().flatten()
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
    settings: Option<Hint>,
    server_time: Option<i64>,
    /// The first day names may go, when this answer gives one.
    names_first: Option<super::aggregate::Day>,
    /// The account that day is kept for, when no upload of this pass says.
    account: Option<String>,
}

/// Where a pass gets its first day with names: only from the refresh that
/// also keeps it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Named {
    /// There is no record to keep a day in. Names are left out of the pass;
    /// its counts still go.
    #[default]
    Unsaved,
    /// The day kept for the account, with this pass's answers in it. None:
    /// no answer gave one, or the account could not be read.
    Kept(Option<super::aggregate::Day>),
}

fn server_nanos(value: &str) -> Option<i64> {
    OffsetDateTime::parse(value, &Rfc3339)
        .ok()?
        .unix_timestamp_nanos()
        .try_into()
        .ok()
}

impl FetchedHint {
    /// An answer that carries only the server's time.
    #[cfg(test)]
    pub(in crate::context_composition::v2) fn at(seconds: i64) -> Self {
        Self {
            settings: None,
            server_time: Some(seconds * 1_000_000_000),
            names_first: None,
            account: None,
        }
    }

    #[cfg(test)]
    pub(in crate::context_composition::v2) fn named(&self) -> Option<super::aggregate::Day> {
        self.names_first
    }

    /// The same answer, with the first day names may go.
    #[cfg(test)]
    pub(in crate::context_composition::v2) fn naming(
        mut self,
        day: Option<super::aggregate::Day>,
    ) -> Self {
        self.names_first = day;
        self
    }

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
            names_first: super::upload::first_named_day(h.names_first_day),
            account: None,
        };
        if !h.context_footprint_harvest_enabled || h.session_days == Some(false) {
            fetched.settings = Some(Hint::default());
            return Ok(fetched);
        }
        let (Some(true), Some(at)) = (h.session_days, fetched.server_time) else {
            return Ok(fetched);
        };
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
            skills_cache: h.session_days_skills_cache_ok,
            // The server names the lowest counting rules it accepts. A
            // build under them sends no tokens by type.
            token_types: (1..=u64::from(TYPE_RULES)).contains(&h.session_days_token_types_ok),
            recount_days: h.session_days_recount_days,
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
    /// The latest first day names may go that an answer gave, per account
    /// (the key of `latest`). Read by `first_named_day` only. A build from
    /// before this field skips it, and drops it when it next saves.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    names_first: BTreeMap<String, super::aggregate::Day>,
    #[serde(skip)]
    fresh_hint: bool,
    #[serde(skip)]
    claude: bool,
    // Local to this read or send. A failed clock sample is not a consent change.
    #[serde(skip)]
    clock_unreadable: bool,
    /// Names and totals of every day may go, also the names of late results.
    #[serde(skip)]
    named: Named,
    /// The account `named` was worked out for, for the pass's later refresh.
    #[serde(skip)]
    account: Option<String>,
    #[serde(skip)]
    pub(super) names_all_days: bool,
    /// The server's UTC day in this pass's answer, when it gave one.
    #[serde(skip)]
    pub(super) names_through: Option<super::aggregate::Day>,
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
        #[cfg(test)]
        if tests::marker::FAIL_INITIAL.take() {
            stats.scopes_failed += 1;
            return false;
        }
        if !matches!(fs::symlink_metadata(&committed), Err(e) if e.kind() == ErrorKind::NotFound) {
            stats.scopes_failed += 1;
            return false;
        }
        match write_json(&committed, &generation) {
            Ok(bytes) => {
                stats.state_bytes += bytes;
                stats.count("markers_created", 1);
            }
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
pub(super) fn absent(path: &Path) -> bool {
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

    /// Counting is switched off for this app. The answer's first day with
    /// names is still kept.
    pub(super) fn disable(
        run: &Run,
        source: Source,
        server_time: &str,
        named: Option<super::aggregate::Day>,
        stats: &mut SourceStats,
    ) {
        Gate::refresh(
            (&run.state_dir, run.clock),
            OffsetDateTime::now_utc,
            source,
            FetchedHint {
                settings: Some(Hint::default()),
                server_time: server_nanos(server_time),
                names_first: named,
                account: named.and_then(|_| account_key()),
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
        if self.fresh_hint && self.active() {
            // A previously settled scope can still own a readable window.
            let stamp = self.mask_stamp();
            for (id, previous) in &index.window_masks {
                if *previous != stamp {
                    index.owed_windows.insert(id.clone());
                    index.owed_shards.remove(id);
                }
            }
        }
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
        let answered_at = hint.server_time;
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
        gate.answered(answered_at);
        stats.server_day = gate.counting().then(|| gate.day(&gate.current.destination));
        if let Some(target) = target {
            target.details_enabled &= !(gate.active() && gate.recent() && gate.confirmed);
            match gate.named {
                Named::Kept(day) => target.names_first = day,
                Named::Unsaved => {
                    target.names_first = None;
                    target.policy.session_titles_enabled = false;
                    target.policy.workspace_labels_enabled = false;
                    stats.count("uploads_names_unsaved", 1);
                }
            }
            gate.names_all_days =
                target.start.is_none() && target.names_from() == Some(super::upload::ALL_DAYS);
        }
        Some(gate)
    }

    /// The server's day, from the time of this pass's answer.
    fn answered(&mut self, at: Option<i64>) {
        self.names_through = at
            .and_then(|at| OffsetDateTime::from_unix_timestamp_nanos(at.into()).ok())
            .map(|at| super::aggregate::day_of(at.date()));
    }

    /// The first day names may go in this pass, and whether the saved one
    /// moved. The server decides the day; an answer can arrive out of order,
    /// so a day already seen for this account is never moved back. Without
    /// an answer in this pass there is none, whatever is saved. An answer
    /// that sets no limit has nothing to keep.
    fn first_named_day(
        &mut self,
        account: &str,
        answered: Option<super::aggregate::Day>,
    ) -> (Option<super::aggregate::Day>, bool) {
        let Some(answered) = answered else {
            return (None, false);
        };
        match self.names_first.get_mut(account) {
            Some(saved) if *saved >= answered => (Some(*saved), false),
            Some(saved) => {
                *saved = answered;
                (Some(answered), true)
            }
            None if answered == super::upload::ALL_DAYS => (Some(answered), false),
            None => {
                self.names_first.insert(account.to_owned(), answered);
                (Some(answered), true)
            }
        }
    }

    fn same_pass(&self, pass: &Self) -> bool {
        self.era == pass.era
            && self.epoch == pass.epoch
            && self.current.destination == pass.current.destination
    }

    /// Post one changed-days upload, only while the account this pass began
    /// under is still the signed-in one.
    pub(super) fn admitted<T>(
        &self,
        run: &Run,
        source: Source,
        target: &mut UploadTarget,
        post: impl FnOnce(&mut UploadTarget) -> T,
    ) -> Option<T> {
        let permitted = |saved: Option<&InstallRecord>, target: &UploadTarget| {
            // No install record: the counter is closed, and the pass must have
            // begun that way. Then only the device is checked, as before.
            saved.map_or(self.era.is_none(), |saved| saved.gate.same_pass(self))
                && target.uploader.binding_current(&self.current.destination)
        };
        admit(run, source, target, permitted, post)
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
        gate.claude = source == Source::Claude;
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
        // Every answer counts, the one before the session-day send too: an
        // older answer in a later pass must not bring an earlier day back.
        // The account is read once, here, and kept for the pass.
        let answered = [hint.names_first, target.and_then(|t| t.names_first)];
        let account = (hint.account.clone())
            .or_else(|| pass.and_then(|p| p.account.clone()))
            .or_else(|| target.and_then(|t| t.uploader.names_account()));
        dirty |= gate.update(hint, sample, now);
        let mut day = None;
        for answered in answered.into_iter().flatten() {
            let Some(account) = &account else { break };
            let (kept, moved) = gate.first_named_day(account, Some(answered));
            (day, dirty) = (kept, dirty | moved);
        }
        // What the pass uses is what was kept: without the save below there
        // is no pass.
        gate.named = Named::Kept(day);
        gate.account = account;
        if dirty {
            stats.record_install(write_json(&path, &saved).ok()?);
        }
        Some(saved.gate)
    }

    fn update(&mut self, fetched: FetchedHint, sample: ClockSample, now: i64) -> bool {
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
                    gate.current.skills_cache,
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
            // Release the room, so memory estimates see what is held.
            records.shrink_to_fit();
            eprintln!("session_days erased={}", before - records.len());
        }
    }
    pub(super) fn day(&self, dest: &str) -> i32 {
        (self.latest.get(dest).copied().unwrap_or_default() / 86_400_000_000_000) as i32
    }
}

/// Starts only divide what is counted elsewhere. Those a later build saved in
/// words this one does not know are left whole; the counts stay.
fn known_starts<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Saved, D::Error> {
    let saved = Box::<RawValue>::deserialize(d)?;
    Ok(serde_json::from_str(saved.get()).unwrap_or_default())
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
    session: Box<str>,
    agent: bool,
    withheld: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) next_model: Option<Box<str>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) claude_charged: Option<super::claude::ClaudeCharged>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) codex_charged: Option<crate::snapshots::CodexCharged>,
    // A missing turn model disables sizing but preserves pending request attribution.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) turn_model_missing: bool,
    pub(super) window: Option<Box<Window>>,
    #[serde(
        default,
        deserialize_with = "known_starts",
        skip_serializing_if = "Saved::is_empty"
    )]
    pub(super) starts: Saved,
    // Only older checkpoints kept excess loads outside the open window.
    #[serde(default)]
    extra_other_loads: u64,
    units: BTreeMap<i32, (u64, DaySums)>,
    floor: i32,
    #[serde(skip)]
    limit: Option<i32>,
    #[serde(skip)]
    skills_cache: bool,
    #[serde(skip)]
    clock_unreadable: bool,
}

pub(super) fn heap(records: &[Record]) -> usize {
    let mut bytes = std::mem::size_of_val(records);
    for r in records {
        if let Some(charged) = &r.codex_charged {
            bytes += charged.heap_bytes();
        }
        bytes += r.next_model.as_deref().map_or(0, str::len);
        bytes += r.starts.heap_bytes();
        bytes += r.window.as_deref().map_or(0, Window::heap_bytes);
        bytes += r.units.values().map(|(_, s)| s.heap_bytes()).sum::<usize>();
    }
    bytes
}

pub(super) const GENERATION_RANDOM_BITS: u32 = 21;

// A recount can reserve this lower bound on a copy of the clock before reading.
pub(super) fn next_generation(last: &mut u64, now: u64) -> Option<u64> {
    *last = now.max(last.checked_add(1)?);
    (*last < 1 << 42).then_some(*last << GENERATION_RANDOM_BITS)
}

fn generation(last: &mut u64, now: u64) -> Option<u64> {
    let base = next_generation(last, now)?;
    let random = getrandom::u64().ok()? >> (u64::BITS - GENERATION_RANDOM_BITS);
    Some(base | random)
}

pub(super) fn finish(records: &mut [Record], revision: u64, close: bool) -> bool {
    let end = if close { End::Close } else { End::Pass };
    finish_window(records, revision, end)
}

pub(super) fn settle(records: &mut [Record], revision: u64) -> bool {
    finish_window(records, revision, End::Settle)
}

enum End {
    Pass,
    Settle,
    Close,
}

fn finish_window(records: &mut [Record], revision: u64, end: End) -> bool {
    let Some(r) = records.last_mut() else {
        return false;
    };
    let close = matches!(end, End::Close);
    let Some(w) = &mut r.window else {
        return close && r.starts.discard_pending();
    };
    match end {
        End::Pass => w.idle(),
        End::Settle => w.settle_idle(),
        End::Close => w.close(),
    }
    // A pass counts the bytes read with a window, even without new sums.
    // An idle visit reports only new credit. A consumed charge also needs saving.
    let mut changed = !matches!(end, End::Settle);
    for mut sums in w.drain() {
        sums.day = sums.day.max(r.floor);
        // A continuation may add only a cache diagnostic or a zero-token
        // charge across midnight. Only an enabled cache table can create
        // a unit or invalidate a receipt on its own.
        if sums.extras_only() && (sums.cache.is_empty() || !r.skills_cache) {
            if let Some((_, saved)) = r.units.get_mut(&sums.day) {
                saved.merge(&sums);
                changed = true;
            } else if !close {
                w.defer_extras(&sums);
            }
            continue;
        }
        changed = true;
        let unit = r.units.entry(sums.day).or_default();
        unit.0 = revision;
        unit.1.day = sums.day;
        unit.1.merge(&sums);
    }
    if close {
        r.limit = None;
        r.window = None;
    }
    r.starts.retain(r.window.as_deref(), &r.units);
    changed
}

// Keep row order and indices intact: an unresolved split refers to them.
fn mask_window(window: &mut Window, claude: bool) {
    window.mask_tools(|key| project_key(key, claude, true, true), masked);
}

impl Record {
    pub(super) fn codex_charges(&mut self) -> &mut crate::snapshots::CodexCharged {
        self.codex_charged
            .get_or_insert_with(|| crate::snapshots::CodexCharged::new(self.from_zero))
    }

    // Older senders sometimes withheld only in the receipt. Invalidate the
    // confirmation so apply_labels masks the whole window before reuse, even
    // when the receipt's day has already been cleared from the record.
    pub(super) fn inherit_mask(&mut self, receipts: &BTreeMap<String, Receipt>) -> bool {
        if self.withheld || receipts.is_empty() {
            return false;
        }
        let prefix = format!("{}/{}/", self.destination, self.generation);
        if receipts
            .range(prefix.clone()..)
            .take_while(|(key, _)| key.starts_with(&prefix))
            .any(|(_, receipt)| receipt.withheld)
        {
            self.labels_confirmed_at = None;
            return true;
        }
        false
    }

    fn apply_labels(&mut self, gate: &Gate) -> bool {
        if self.destination != gate.current.destination {
            return false;
        }
        let stamp = gate.current.labels_on_since;
        if self.labels_on_since == stamp
            && self.labels_confirmed_at == gate.labels_confirmed_at
            && (self.withheld || (stamp.is_some() && self.labels_confirmed_at.is_some()))
        {
            return false;
        }
        self.withhold(gate);
        self.labels_on_since = stamp;
        self.labels_confirmed_at = gate.labels_confirmed_at;
        true
    }

    fn withhold(&mut self, gate: &Gate) {
        if !self.withheld {
            if let Some(window) = &mut self.window {
                mask_window(window, gate.claude);
            }
            for (_, sums) in self.units.values_mut() {
                *sums = projected_sums(sums, gate.claude, true, true);
            }
            self.starts.hide_names();
            self.withheld = true;
        }
    }

    pub(super) fn pending_day(&self) -> Option<i32> {
        self.window
            .as_deref()
            .and_then(Window::unsettled_reply_day)
            .map(|day| day.max(self.floor))
    }

    fn due_to_settle(&self, sender: &Sender<'_>, prior: &BTreeMap<String, Receipt>) -> bool {
        let gate = sender.gate;
        if !gate.by_column() || self.destination != gate.current.destination {
            return false;
        }
        let Some(day) = self.pending_day() else {
            return false;
        };
        let Some((revision, sums)) = self.units.get(&day) else {
            return false;
        };
        gate.day(&self.destination).saturating_sub(day) > CHARGE_HOLD_DAYS
            && sums.counted_by_type()
            && (1..=i64::MAX as u64).contains(revision)
            && prior
                .get(&format!("{}/{}/{day}", self.destination, self.generation))
                .is_none_or(|a| a.owed(*revision, sender.build, true))
    }

    pub(super) fn changed(&self, generation: u64) -> bool {
        self.units.values().any(|(rev, _)| *rev == generation)
    }
    pub(super) fn unused(&self) -> bool {
        // A raised floor witnesses previously answered days even after cleanup.
        self.units.is_empty() && self.floor == 0
    }
    pub(super) fn has_units(&self) -> bool {
        !self.units.is_empty()
    }
}

#[derive(Clone, Copy)]
pub(super) enum FirstRead {
    Born(i64),
    Imported,
}

pub(super) fn first_read(metadata: &std::fs::Metadata, imported: bool) -> Option<FirstRead> {
    if imported {
        return Some(FirstRead::Imported);
    }
    metadata
        .created()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_nanos()
        .try_into()
        .ok()
        .map(FirstRead::Born)
}

impl Index {
    #[expect(
        clippy::too_many_arguments,
        reason = "checkpoint bounds and pass identity"
    )]
    pub(super) fn begin_counts(
        &mut self,
        s: &mut ParseState,
        mode: Mode,
        offset: u64,
        end: u64,
        first: Option<FirstRead>,
        revision: u64,
        now: u64,
    ) -> Result<()> {
        let gate = &self.gate;
        let records = &mut s.counts;
        for record in &mut *records {
            record.apply_labels(gate);
            if record.extra_other_loads > 0
                && let Some(w) = &mut record.window
            {
                let loads = std::mem::take(&mut record.extra_other_loads);
                w.legacy_loads = Some(("other".into(), loads));
            }
        }
        let forward = mode == Mode::Forward && gate.counting();
        // Only the initial counting epoch can include an imported prefix.
        let from_zero = forward
            && offset == 0
            && gate.since_nanos > 0
            && match first {
                Some(FirstRead::Born(born)) => born >= gate.since_nanos,
                Some(FirstRead::Imported) => gate.epoch == 1,
                None => false,
            };
        if !forward
            || !records.last().is_some_and(|r| {
                r.era == gate.era
                    && r.epoch == gate.epoch
                    && r.destination == gate.current.destination
                    && r.through == offset
            })
        {
            s.skill_links.clear();
            for call in s.open_calls.values_mut() {
                call.skill = None;
            }
            finish(records, revision, true);
            records.retain(|r| !r.units.is_empty());
            if !gate.counting() || !plain_session_id(&s.session) {
                return Ok(());
            }
            let Some(id) = generation(&mut self.last_window_ms, now) else {
                return Ok(());
            };
            let start = if from_zero { 0 } else { end };
            records.push(Record {
                era: gate.era,
                labels_on_since: gate.current.labels_on_since,
                labels_confirmed_at: gate.labels_confirmed_at,
                from_zero,
                destination: gate.current.destination.clone(),
                epoch: gate.epoch,
                through: start,
                generation: id,
                start,
                session: s.session.clone(),
                agent: s.agent_author,
                withheld: gate.current.labels_on_since.is_none(),
                next_model: None,
                claude_charged: None,
                codex_charged: None,
                turn_model_missing: false,
                window: from_zero.then(|| Box::new(Window::file_start())),
                starts: Saved::default(),
                extra_other_loads: 0,
                units: BTreeMap::new(),
                floor: 0,
                limit: None,
                skills_cache: false,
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
        let limit = gate.day(&r.destination) + 1;
        r.limit = Some(limit);
        r.skills_cache = gate.claude && gate.current.skills_cache;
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
    pub(super) fn counting_record<'a>(
        &self,
        records: &'a mut [Record],
        copied: bool,
    ) -> Option<&'a mut Record> {
        records.last_mut().filter(|r| !copied && r.limit.is_some())
    }

    pub(super) fn counter<'a>(
        &mut self,
        state: &'a mut ParseState,
        copied: bool,
    ) -> Option<&'a mut Window> {
        self.counting_record(&mut state.counts, copied)?
            .window
            .as_deref_mut()
    }
    pub(super) fn start_counter<'a>(
        &self,
        records: &'a mut [Record],
        copied: bool,
    ) -> Option<(&'a mut Saved, Option<&'a mut Window>)> {
        let r = self.counting_record(records, copied)?;
        Some((&mut r.starts, r.window.as_deref_mut()))
    }
    /// Weighs the text a read still holds, before its state is saved.
    pub(super) fn settle_text(&mut self, state: &mut ParseState) {
        if let Some(w) = self.counter(state, false) {
            w.settle();
        }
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
        } else if let Some(r) = state.counts.last_mut().filter(|_| !copied) {
            if let Some(limit) = r.limit {
                r.window
                    .get_or_insert_with(|| Box::new(Window::compaction_start()))
                    .limit_day(limit);
            }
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
    ) -> Option<Option<File>> {
        let Some(prior) = prior else {
            return Some(None);
        };
        let (saved, guard) = Self::locked(run, source)?;
        if !saved.gate.same_pass(self) {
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
                    cp.parse.restore_counts(
                        old.files.remove(key).map(|cp| cp.parse).unwrap_or_default(),
                    );
                    saved.gate.erase_parse(&mut cp.parse);
                }
                scope
                    .save_shard(path, id, generation, stats.shard_write(true))
                    .ok()?;
                scope.files.clear();
            }
        }
        Some(Some(guard))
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
    // A malformed key retains its mask and wire history without owing a retry.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    skipped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wire_revision: Option<u64>,
    answered: bool,
    invalid_build: Option<String>,
    // Answers `not_applied` for this unit in a row; the last one ends the resending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    not_applied: Option<u8>,
    withheld: bool,
    folder: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    skills_cache: bool,
    // Freeze the whole unit's layout, including pieces rebuilt from the shard.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    by_column: bool,
    #[serde(skip)]
    claude: bool,
    #[serde(skip)]
    charge_left_waiting: bool,
    // Detect a legacy cache without retaining its pieces.
    #[serde(default, rename = "frozen", skip_serializing)]
    legacy: Option<serde::de::IgnoredAny>,
    #[serde(skip)]
    frozen: Vec<Box<RawValue>>,
}

/// The scope's receipts (empty when missing or unreadable), with the file's
/// stamp when it was read whole and did not change meanwhile.
pub(super) fn receipts(run: &Run, source: Source, id: &str) -> (UploadAck, Option<AckStamp>) {
    let file = ack_path(&run.state_dir, source, id);
    let before = ack_stamp(&file);
    let ack: Option<UploadAck> = read_json(&file).ok().flatten();
    let stamp = before.filter(|b| ack.is_some() && ack_stamp(&file).as_ref() == Some(b));
    (ack.unwrap_or_default(), stamp)
}

impl Receipt {
    pub(super) fn heap_bytes(&self) -> usize {
        let text = |s: &Option<String>| s.as_ref().map_or(0, String::len);
        let frozen = self.frozen.iter().map(|piece| piece.get().len());
        text(&self.invalid_build) + text(&self.folder) + frozen.sum::<usize>()
    }
}

/// The receipts as a reload of the file just saved would give them.
pub(super) fn as_saved(ack: &mut UploadAck) {
    for receipt in ack.windows.values_mut() {
        receipt.legacy = None;
    }
}

pub(super) type MaskStamp = (String, Option<i128>, Option<i64>);

impl Gate {
    fn cache_enabled(&self) -> bool {
        self.claude && self.fresh_hint && self.current.skills_cache
    }

    fn by_column(&self) -> bool {
        self.fresh_hint && self.current.token_types
    }

    fn mask_stamp(&self) -> MaskStamp {
        (
            self.current.destination.clone(),
            self.current.labels_on_since,
            self.labels_confirmed_at,
        )
    }

    pub(super) fn clear(&self, records: &mut [Record], ack: &UploadAck, caught_up: bool) {
        for r in records {
            // Request days never decrease. A pending reply can still credit
            // the latest day on measurement or cold close, even at EOF.
            let caught_up =
                caught_up && r.window.as_ref().is_none_or(|w| w.current_reply_settled());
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
                    return false;
                }
                true
            });
            r.starts.retain(r.window.as_deref(), &r.units);
        }
    }
}

pub(super) fn file_key(key: &str) -> String {
    let mut file = crate::hex::sha256_lower(format!("ottto-session-day-file:{key}").as_bytes());
    file.truncate(32);
    file
}

fn stale_mixed(results: &[Answer]) -> bool {
    results.contains(&Answer::Stale) && results.contains(&Answer::Accepted)
}

impl Receipt {
    // Only complete revisions settle. A wholly stale or expired revision is final
    // but is not evidence that the server has started serving these rows.
    fn answer(&mut self, results: &[Answer], pieces: usize, build: &str) -> bool {
        if results.len() != pieces || pieces == 0 {
            return false;
        }
        // A newer generation can age out between posts, leaving only part of this day.
        if stale_mixed(results) {
            return false;
        }
        if results.contains(&Answer::Invalid) {
            self.invalid_build = Some(build.to_owned());
            return false;
        }
        if results.contains(&Answer::NotApplied) {
            let times = self.not_applied.unwrap_or(0).saturating_add(1);
            self.not_applied = Some(times);
            if times >= NOT_APPLIED_SENDS {
                // The end of resending: this build leaves the unit as it leaves a refused one.
                self.invalid_build = Some(build.to_owned());
            }
            return false;
        }
        self.answered = true;
        self.invalid_build = None;
        self.not_applied = None;
        self.frozen.clear();
        results.iter().all(|answer| *answer == Answer::Accepted)
    }

    fn owed(&self, revision: u64, build: &str, by_column: bool) -> bool {
        let refused = self.invalid_build.as_deref() == Some(build) && self.by_column == by_column;
        !refused && (!self.answered || revision > self.revision)
    }

    fn project(&self, sums: &DaySums) -> (DaySums, usize) {
        let mut sums = sums.clone();
        let hidden = sums.hide_models(|model| !model_id_ok(model));
        // Nulling unsafe models can also collapse two keys.
        (
            projected_sums(&sums, self.claude, self.withheld, self.skills_cache),
            hidden,
        )
    }
}

#[cfg(test)]
fn masked_sums(sums: &DaySums) -> DaySums {
    projected_sums(sums, false, true, true)
}

const PIECE_ROWS: usize = 5000;
const PIECE_BYTES: usize = 640 * 1024;
const POST_BYTES: usize = 512_000;
const POST_UNITS: usize = 2_000;
const CHARGE_HOLD_DAYS: i32 = 2;
// A unit answered `not_applied` this many times in a row is not sent again by this build.
const NOT_APPLIED_SENDS: u8 = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    Accepted,
    Stale,
    Final,
    Invalid,
    // The server kept its earlier count of this file: the unit goes again.
    NotApplied,
}

fn answers(words: &[String], expected: usize) -> Option<Vec<Answer>> {
    if words.len() != expected {
        return None;
    }
    words
        .iter()
        .map(|word| match word.as_str() {
            "stored" | "replaced" | "duplicate" => Some(Answer::Accepted),
            "stale" => Some(Answer::Stale),
            "expired" => Some(Answer::Final),
            "invalid" => Some(Answer::Invalid),
            "not_applied" => Some(Answer::NotApplied),
            _ => None,
        })
        .collect()
}

pub(super) use recount::Refusal;

pub(super) enum Reply {
    Refused(Refusal),
    Answers(Vec<String>),
}

/// `may_retry` is read before a second try: a pause ends the post there.
pub(super) fn post(
    client: &SnapshotApiClient,
    token: &str,
    body: &[u8],
    limit: u32,
    may_retry: &dyn Fn() -> bool,
) -> Result<Reply> {
    let encoded = gzip(body).ok_or_else(|| anyhow!("window compression failed"))?;
    let mut attempts = 0;
    let sent = loop {
        attempts += 1;
        let request = client.session_day_post(token);
        #[cfg(test)]
        tests::before_transport(attempts);
        let sent = relay_sent(token, request.send_bytes(&encoded));
        if attempts >= limit || !matches!(sent, Err(ureq::Error::Transport(_))) || !may_retry() {
            break sent;
        }
    };
    if let Ok(response) = &sent {
        anyhow::ensure!(
            (200..300).contains(&response.status()),
            "unexpected session-day response"
        );
    }
    if let Err(ureq::Error::Status(status @ (400 | 403 | 413), _)) = &sent {
        return Ok(Reply::Refused(match status {
            400 => Refusal::Body,
            413 => Refusal::TooLarge,
            _ => Refusal::Login,
        }));
    }
    let reply = match relay_token_upload_response(sent, "session days") {
        Err(error) if error.is::<crate::snapshot_client::UploadRefused>() => {
            return Ok(Reply::Refused(Refusal::Login))
        }
        other => other?,
    };
    match reply["accepted"].as_bool() {
        Some(false) => Ok(Reply::Refused(Refusal::Login)),
        Some(true) => Ok(Reply::Answers(Vec::deserialize(&reply["results"])?)),
        None => Err(anyhow!("missing session-day acceptance")),
    }
}

impl Receipt {
    #[cfg(test)]
    fn freeze(&mut self, r: &Record, s: &DaySums, key: &str, info: &ScopeInfo) -> Result<usize> {
        let (hidden, pieces) = self.pieces(r, s, key, info)?;
        self.frozen = pieces
            .map(|p| to_raw_value(&p))
            .collect::<serde_json::Result<_>>()?;
        Ok(hidden)
    }

    fn pieces(
        &self,
        r: &Record,
        s: &DaySums,
        key: &str,
        info: &ScopeInfo,
    ) -> Result<(usize, std::vec::IntoIter<Piece>)> {
        // Only Codex measures starts. Even an empty result reports that
        // measurement, unless the table is too long for the first piece.
        if self.by_column
            && s.sends_types()
            && !self.claude
            && let Ok(pieces) = self.pieces_of(r, s, key, info, Some(&r.starts))
        {
            return Ok(pieces);
        }
        self.pieces_of(r, s, key, info, None)
    }

    fn pieces_of(
        &self,
        r: &Record,
        s: &DaySums,
        key: &str,
        info: &ScopeInfo,
        starts: Option<&Saved>,
    ) -> Result<(usize, std::vec::IntoIter<Piece>)> {
        let (s, hidden) = self.project(s);
        let (s, start_parts) = match starts {
            Some(starts) => {
                let (divided, parts) = starts.divide_openings(s, !self.withheld);
                (divided, Some(parts))
            }
            None => (s, None),
        };
        let date = OffsetDateTime::from_unix_timestamp(i64::from(s.day) * 86400)?.date();
        let mut base = json!({
            "session_id": r.session,
            "day": date.to_string(),
            "file_key": file_key(key),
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
        let rows = if self.by_column {
            s.column_rows()
        } else {
            s.wire_rows()
        };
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
        // Only piece zero carries the other tables.
        if !s.tools.is_empty() {
            piece["tools"] = if self.by_column {
                columns::table(&s.tools)?
            } else {
                json!(s.tools)
            };
        }
        if let Some(parts) = start_parts.filter(|_| !rows.is_empty()) {
            piece["start_parts"] = columns::table(&parts)?;
        }
        if self.claude && self.skills_cache && s.cache_counted {
            piece["cache_changes"] = if self.by_column {
                columns::table(&s.cache_rows())?
            } else {
                json!(s.cache_rows())
            };
        }
        if self.by_column
            && s.sends_types()
            && !rows.is_empty()
            && let Some(wakes) = &s.wake_ups
        {
            let mut table = Vec::with_capacity(wakes.len());
            for (reason, model, counts) in wakes {
                let [requests, read, hour, short, input] = *counts;
                anyhow::ensure!(counts.iter().all(|&n| i64::try_from(n).is_ok()));
                table.push((reason, model, requests, read, hour, short, input));
            }
            piece["wake_ups"] = columns::table(&table)?;
        }
        let pieces = if self.by_column {
            columns::split(piece, base, &rows)?
        } else {
            split_pieces(piece, base, &rows)?
        };
        Ok((hidden, pieces.into_iter()))
    }
}

/// The first piece, then pieces of `base` as the rows overflow a piece's
/// bytes or row count. Each row is written once; a piece is its envelope
/// with its rows' text in place of the empty list.
fn split_pieces<R: Serialize>(first: Value, mut base: Value, rows: &[R]) -> Result<Vec<Piece>> {
    let mut pieces = vec![Piece {
        envelope: first,
        rows: Vec::new(),
    }];
    let mut size = pieces[0].envelope.to_string().len();
    anyhow::ensure!(size <= PIECE_BYTES);
    for row in rows {
        let row = to_raw_value(row)?;
        let bytes = row.get().len() + 1;
        let held = pieces.last().unwrap().rows.len();
        if size + bytes > PIECE_BYTES || held == PIECE_ROWS {
            base["piece"] = json!(pieces.len());
            size = base.to_string().len();
            anyhow::ensure!(size + bytes <= PIECE_BYTES);
            pieces.push(Piece {
                envelope: base.clone(),
                rows: Vec::new(),
            });
        }
        size += bytes;
        pieces.last_mut().unwrap().rows.push(row);
    }
    pieces[0].envelope["pieces"] = json!(pieces.len());
    Ok(pieces)
}

/// The envelope plus the serialized entries of its `rows` array. These
/// are either individual rows or the row count followed by columns.
struct Piece {
    envelope: Value,
    rows: Vec<Box<RawValue>>,
}

impl Piece {
    // The empty row list already includes both brackets.
    fn bytes(&self) -> usize {
        self.envelope.to_string().len()
            + self.rows.iter().map(|r| r.get().len()).sum::<usize>()
            + self.rows.len().saturating_sub(1)
    }
}

impl Serialize for Piece {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{Error, SerializeMap};
        let Value::Object(fields) = &self.envelope else {
            return Err(S::Error::custom("piece envelope is not an object"));
        };
        let mut map = serializer.serialize_map(Some(fields.len()))?;
        for (name, value) in fields {
            if name == "rows" {
                map.serialize_entry(name, &self.rows)?;
            } else {
                map.serialize_entry(name, value)?;
            }
        }
        map.end()
    }
}

// Pack the envelope, separators and independent pieces with text still
// inline. Indexing names can change the final size. A single large piece
// travels alone, so taking a batch always advances a nonempty queue.
fn batch(lengths: impl Iterator<Item = usize>, overhead: usize) -> usize {
    let mut size = overhead;
    let mut count = 0;
    for bytes in lengths.take(POST_UNITS) {
        size += bytes + usize::from(count != 0);
        if count != 0 && size > POST_BYTES {
            break;
        }
        count += 1;
    }
    count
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
    pub(super) upload_us: u64,
    pub(super) counted_bytes: u64,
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
        } = self.session_writes;
        let upload_cpu_ms = upload_us / 1000;
        // Estimate at 0.5 ms per MB of forward range, including any prefix
        // before a window opened mid-read.
        let read_cpu_ms_est = counted_bytes as f64 / 2_000_000.0;
        let feature_bytes = counts_shared_uncompressed
            + session_shards
            + frozen_uncompressed
            + receipts_uncompressed
            + install
            + clock;
        let mut counts = self.windows.clone();
        if self.lines.replies_before_birth > 0 {
            counts.insert(
                "replies_before_birth".into(),
                self.lines.replies_before_birth,
            );
        }
        if self.lines.reply_lines_older_than_file > 0 {
            counts.insert(
                "reply_lines_older_than_file".into(),
                self.lines.reply_lines_older_than_file,
            );
        }
        if self.lines.history_lines_skipped > 0 {
            counts.insert(
                "history_lines_skipped".into(),
                self.lines.history_lines_skipped,
            );
        }
        if self.lines.cache_ignored_late_numbers > 0 {
            counts.insert(
                "cache_ignored_late_numbers".into(),
                self.lines.cache_ignored_late_numbers,
            );
        }
        format!(
            "session_days source={source:?} feature_bytes={feature_bytes} counts_shared_uncompressed={counts_shared_uncompressed} session_shards={session_shards} frozen_uncompressed={frozen_uncompressed} receipts_uncompressed={receipts_uncompressed} install={install} clock={clock} state_bytes={} counts_all_uncompressed={counts_all_uncompressed} ack_packed={ack_packed} upload_cpu_ms={upload_cpu_ms} counted_bytes={counted_bytes} read_cpu_ms_est={read_cpu_ms_est:.3} counts={:?}",
            self.state_bytes, counts
        )
    }

    pub(super) fn count(&mut self, key: &str, n: usize) {
        *self.windows.entry(key.to_owned()).or_default() += n;
    }
}

fn save_receipts(ack: &UploadAck, file: &Path) -> io::Result<super::upload::AckWrite> {
    #[cfg(test)]
    if tests::marker::FAIL_ACK.take() {
        return Err(io::Error::other("receipt save"));
    }
    ack.save(file)
}

// The scope scan can still disqualify a day in a later shard. Keep at
// most one post of frozen JSON until then. For the rest, remember where
// to rebuild the same projection and how its pieces fit into posts.
struct Deferred {
    file: String,
    record: usize,
    day: i32,
    lengths: Vec<usize>,
}

// Receipt key, piece number and a common tag for each file's first count.
type QueuedPiece = (String, usize, Option<usize>);

#[derive(Default)]
struct Delivery {
    frozen_bytes: usize,
    deferred: BTreeMap<String, Deferred>,
    ack: UploadAck,
    queue: Vec<QueuedPiece>,
    owed: BTreeSet<u16>,
    dirty: bool,
}

impl Delivery {
    fn batch(&self, queue: &[QueuedPiece], overhead: usize) -> usize {
        let length = |(key, i, _): &QueuedPiece| match self.deferred.get(key) {
            Some(day) => day.lengths[*i],
            None => self.ack.windows[key].frozen[*i].get().len(),
        };
        let count = batch(queue.iter().map(length), overhead);
        // Move a split first count only if it fits in an empty body.
        if let Some((_, _, Some(tag))) = queue.get(count)
            && queue[count - 1].2 == Some(*tag)
            && let Some(prev) = queue[..count].iter().rposition(|p| p.2 != Some(*tag))
        {
            let file = &queue[prev + 1..];
            let lengths = file.iter().take_while(|p| p.2 == Some(*tag)).map(length);
            let fits = batch(lengths, overhead);
            if file.get(fits).is_none_or(|p| p.2 != Some(*tag)) {
                return prev + 1;
            }
        }
        count
    }
}

struct Projections {
    prior: BTreeMap<String, Receipt>,
    sequence: u64,
    bad_days: BTreeSet<String>,
    owner_conflict: bool,
    held_days: BTreeMap<String, u16>,
    delivery: Delivery,
}

impl Projections {
    fn stage(
        &mut self,
        sender: &Sender<'_>,
        (record_index, record, fallback): (usize, &Record, bool),
        file: &Path,
        key: &str,
        info: &ScopeInfo,
        stats: &mut SourceStats,
    ) {
        let gate = sender.gate;
        let shard = super::scope::shard_id(key);
        let pending_day = record.pending_day();
        let begin = self.delivery.queue.len();
        let mut first_count = record.start == 0 && record.floor == 0;
        let hold_days = if fallback {
            2 * CHARGE_HOLD_DAYS + 1
        } else {
            CHARGE_HOLD_DAYS
        };
        for (&day, &(revision, ref sums)) in &record.units {
            let id = format!("{}/{}/{day}", record.destination, record.generation);
            let prior = self.prior.get(&id);
            first_count &= prior.is_none_or(|a| !a.answered);
            let valid = (1..=i64::MAX as u64).contains(&revision);
            // A previously skipped key may still have another copy elsewhere.
            self.owner_conflict |= prior.is_some_and(|a| {
                a.shard.is_some_and(|owner| owner != shard) || (valid && a.skipped)
            });
            if !valid || self.delivery.ack.windows.contains_key(&id) || self.bad_days.contains(&id)
            {
                // Exclude the first copy too, even if it was in another shard.
                self.delivery.ack.windows.remove(&id);
                self.held_days.remove(&id);
                if self.bad_days.insert(id) {
                    stats.count("bad_day", 1);
                }
                continue;
            }
            let receipt = self
                .delivery
                .ack
                .windows
                .entry(id.clone())
                .or_insert_with(|| prior.cloned().unwrap_or_default());
            receipt.shard = Some(shard);
            if receipt.answered && receipt.revision == revision {
                continue;
            }
            let by_column = gate.by_column();
            let typed = by_column && sums.counted_by_type();
            let waiting = typed && pending_day == Some(day);
            let today = gate.day(&record.destination);
            let age = today.saturating_sub(day);
            let owed = record.destination == gate.current.destination
                && day <= today
                && receipt.owed(revision, sender.build, by_column);
            if !owed || (waiting && age <= hold_days) {
                // Counted only: a day this pass would have sent had the save not failed.
                if owed && age > CHARGE_HOLD_DAYS {
                    stats.count("charge_days_held", 1);
                }
                self.held_days.insert(id, shard);
                continue;
            }
            // A reply crossing midnight can leave only type totals on its
            // last day. Never send an empty replacement in a narrower layout.
            let skills_cache = gate.cache_enabled();
            let sends_cache = skills_cache && sums.cache_counted && !sums.cache.is_empty();
            if !typed && !sums.types.is_empty() && !sums.has_ordinary_counts() && !sends_cache {
                // A later hint can enable these totals only under matching rules.
                if sums.counted_by_type() {
                    self.held_days.insert(id, shard);
                }
                continue;
            }
            let mut next = sender.receipt(
                record,
                file,
                revision,
                self.sequence,
                receipt,
                (by_column, skills_cache),
            );
            next.charge_left_waiting = waiting;
            let Ok((hidden, pieces)) = next.pieces(record, sums, key, info) else {
                stats.count("oversize", 1);
                self.held_days.insert(id, shard);
                continue;
            };
            let count = pieces.len();
            let lengths: Vec<_> = pieces.as_slice().iter().map(Piece::bytes).collect();
            let bytes: usize = lengths.iter().sum();
            if self.delivery.frozen_bytes + bytes <= POST_BYTES {
                let Ok(raw) = pieces
                    .map(|p| to_raw_value(&p))
                    .collect::<serde_json::Result<_>>()
                else {
                    stats.count("oversize", 1);
                    self.held_days.insert(id, shard);
                    continue;
                };
                next.frozen = raw;
                self.delivery.frozen_bytes += bytes;
                #[cfg(test)]
                {
                    assert_eq!(
                        bytes,
                        next.frozen.iter().map(|r| r.get().len()).sum::<usize>()
                    );
                    tests::pieces::observe(self.delivery.frozen_bytes);
                }
            } else {
                self.delivery.deferred.insert(
                    id.clone(),
                    Deferred {
                        file: key.to_owned(),
                        record: record_index,
                        day,
                        lengths,
                    },
                );
            }
            stats.count("nulled", hidden);
            *receipt = next;
            self.delivery
                .queue
                .extend((0..count).map(|i| (id.clone(), i, None)));
        }
        if first_count {
            for (_, _, tag) in &mut self.delivery.queue[begin..] {
                *tag = Some(begin);
            }
        }
    }
}

// The queue follows the scan order, so each deferred shard is loaded
// once against the same manifest. A split day can span several posts.
struct Replay {
    scope: Scope,
    path: PathBuf,
    loaded: Option<u16>,
    pieces: std::vec::IntoIter<Piece>,
}

impl Replay {
    fn piece(&mut self, receipt: &Receipt, day: &Deferred, index: usize) -> Option<Box<RawValue>> {
        if index == 0 {
            let shard = receipt.shard?;
            if self.loaded != Some(shard) {
                self.scope.load_shard(&self.path, shard).ok()?;
                self.loaded = Some(shard);
            }
            let record = self
                .scope
                .files
                .get(&day.file)?
                .parse
                .counts
                .get(day.record)?;
            let (_, sums) = record.units.get(&day.day)?;
            self.pieces = receipt
                .pieces(record, sums, &day.file, &self.scope.info)
                .ok()?
                .1;
        }
        let raw = to_raw_value(&self.pieces.next()?).ok()?;
        (raw.get().len() == day.lengths[index]).then_some(raw)
    }
}

pub(super) struct Sender<'a> {
    gate: &'a Gate,
    build: &'a str,
    folders: Option<crate::snapshot_roots::folders::Page>,
}

/// Post while an account change waits: only if `permitted` still holds, read
/// again under the lock such a change takes first.
fn admit<T>(
    run: &Run,
    source: Source,
    target: &mut UploadTarget,
    permitted: impl FnOnce(Option<&InstallRecord>, &UploadTarget) -> bool,
    post: impl FnOnce(&mut UploadTarget) -> T,
) -> Option<T> {
    let guard = lock(&run.state_dir).ok()?;
    // An unreadable record permits nothing. A missing one is for `permitted`.
    let install = install_path(&run.state_dir, source.label());
    let saved = read_json::<InstallRecord>(&install).ok()?;
    if saved.is_none() && !absent(&install) {
        return None;
    }
    let path = admission_path(&run.state_dir).ok()?;
    let (handle, false) = admission(&path).ok()? else {
        return None;
    };
    let file = handle.file.try_lock().ok()?;
    uninterrupted(|| file.lock_shared()).ok()?;
    let _lease = UploadLease(file);
    if !admission_current(&path, &handle).ok()? || !permitted(saved.as_ref(), target) {
        return None;
    }
    if run.roster.as_ref().is_some_and(|r| !r.current()) {
        return None;
    }
    drop(guard);
    Some(post(target))
}

/// Persist the wire revision before any pieces can be sent.
fn reserve(marker: &Path, sequence: u64, stats: &mut SourceStats) -> Result<(), ()> {
    stats.state_bytes += write_json(marker, &sequence).map_err(|_| ())?;
    stats.count("reservations", 1);
    Ok(())
}

/// Whether this pass is reading the file with that key.
type Busy<'a> = &'a dyn Fn(&str) -> bool;

enum PrepareError {
    Stop,
    Save { settling: bool },
}

impl From<()> for PrepareError {
    fn from(_: ()) -> Self {
        Self::Stop
    }
}

impl Sender<'_> {
    /// Keep the mask and retry count across attempts.
    fn receipt(
        &self,
        record: &Record,
        file: &Path,
        revision: u64,
        wire: u64,
        prior: &Receipt,
        (by_column, skills_cache): (bool, bool),
    ) -> Receipt {
        let gate = self.gate;
        Receipt {
            revision,
            wire_revision: Some(wire.max(revision)),
            claude: gate.claude,
            skills_cache,
            by_column,
            shard: prior.shard,
            withheld: gate.clock_unreadable || record.withheld || prior.withheld,
            folder: self.folders.as_ref().and_then(|p| p.transcript_id(file)),
            // The count outlives each new attempt; only an accepted answer clears it.
            not_applied: prior.not_applied,
            ..Default::default()
        }
    }

    // Visit all selected shards before retiring receipts or reserving a
    // revision. A damaged shard must never look like a removal.
    fn prepare(
        &self,
        run: &Run,
        source: Source,
        id: &str,
        (index, busy, fallback): (&Index, Busy<'_>, bool),
        handed: &mut super::scope::Handed,
        stats: &mut SourceStats,
    ) -> Result<(Delivery, Replay), PrepareError> {
        let path = scope_path(&run.state_dir, source, id);
        let mut scope = super::scope::load_manifest(&path, source, id, false)?.ok_or(())?;
        let file = ack_path(&run.state_dir, source, id);
        let mut ack = match handed.take_ack(id, &file) {
            Some((ack, _)) => {
                stats.count("ack_handed", 1);
                ack
            }
            None => UploadAck::load(&file).map_err(|_| ())?.unwrap_or_default(),
        };
        // Missing coverage or a consent change requires a complete sweep,
        // including answered siblings and their open windows.
        let stamp = self.gate.mask_stamp();
        let mask_changed = index.gate.mask_stamp() != stamp;
        let selected = index
            .owed_shards
            .get(id)
            .filter(|ids| {
                !ids.is_empty()
                    && ids.iter().all(|id| scope.shards.contains_key(id))
                    && index.scope_generations.get(id) == Some(&scope.generation)
                    && ack
                        .windows
                        .values()
                        .all(|a| a.shard.is_some_and(|id| scope.shards.contains_key(&id)))
                    && index.window_masks.get(id) == Some(&stamp)
                    && !mask_changed
            })
            .cloned();
        let mut full_scan = selected.is_none();
        let mut pending = selected.unwrap_or_else(|| {
            stats.count("full_scan", 1);
            scope.shards.keys().copied().collect()
        });
        let mut visited = BTreeSet::new();
        let mut failed = BTreeSet::new();
        // The existing committed marker is a scope-local sequence independent
        // of both the ack and the discovery index. Reserve before publishing
        // new pieces so loss of either cannot reuse a wire revision.
        let marker = path.with_extension("committed");
        let sequence = recount::next_wire(&marker, &file, &ack, scope.generation, stats)?;
        let mut staged = Projections {
            prior: std::mem::take(&mut ack.windows),
            sequence,
            bad_days: BTreeSet::new(),
            owner_conflict: false,
            held_days: BTreeMap::new(),
            delivery: Delivery {
                ack,
                ..Default::default()
            },
        };
        let mut replacement = None;
        let mut settling = false;
        // A retry has no saved projection to carry a clock failure's mask.
        let mut labels = self.gate.clone();
        if labels.clock_unreadable {
            labels.labels_confirmed_at = None;
        }
        while let Some(shard) = pending.pop_first() {
            match scope.load_handed(&path, shard, handed) {
                Ok(true) => stats.count("shard_handed", 1),
                Ok(false) => {}
                Err(()) => {
                    stats.count("shard_failed", 1);
                    failed.insert(shard);
                    continue;
                }
            }
            visited.insert(shard);
            let mut dirty = false;
            stats.peak_accounted_bytes = stats.peak_accounted_bytes.max(scope.accounted_bytes());
            // Borrow the manifest independently to allocate a revision only on the first edit.
            let mut files = std::mem::take(&mut scope.files);
            for (key, cp) in &mut files {
                dirty |= self.gate.erase_parse(&mut cp.parse);
                for record in &mut cp.parse.counts {
                    record.inherit_mask(&staged.prior);
                    if mask_changed && !record.withheld {
                        dirty |= record.apply_labels(&index.gate);
                    }
                    dirty |= record.apply_labels(&labels);
                }
                if !fallback
                    && cp
                        .parse
                        .counts
                        .last()
                        .is_some_and(|r| r.due_to_settle(self, &staged.prior))
                    && !busy(key)
                    && let Some(pin) = index.files.get(key)
                    && cp.can_settle(pin, id)
                {
                    settling = true;
                    let generation = scope
                        .replacement_generation(&path, &mut replacement)
                        .map_err(|()| PrepareError::Save { settling })?;
                    settle(&mut cp.parse.counts, generation);
                    dirty = true;
                }
                for (record_index, record) in cp.parse.counts.iter().enumerate() {
                    staged.stage(
                        self,
                        (record_index, record, fallback),
                        cp.path.as_ref(),
                        key,
                        &scope.info,
                        stats,
                    );
                }
            }
            scope.files = files;
            if staged.owner_conflict && !full_scan {
                full_scan = true;
                stats.count("full_scan", 1);
                pending.extend(
                    scope
                        .shards
                        .keys()
                        .filter(|id| !visited.contains(*id) && !failed.contains(*id)),
                );
            }
            if dirty {
                if run.roster.as_ref().is_some_and(|r| !r.current()) {
                    return Err(PrepareError::Stop);
                }
                // Only replace readable shards. Failed shards keep their references.
                let generation = scope
                    .replacement_generation(&path, &mut replacement)
                    .map_err(|()| PrepareError::Save { settling })?;
                scope
                    .save_shard(&path, shard, generation, stats.shard_write(true))
                    .map_err(|_| PrepareError::Save { settling })?;
            }
        }
        if let Some(generation) = replacement {
            let _guard = if settling {
                #[cfg(test)]
                tests::before_settlement_publish(run);
                let (saved, guard) = Gate::locked(run, source).ok_or(())?;
                if !saved.gate.same_pass(self.gate) || saved.gate.mask_stamp() != stamp {
                    return Err(PrepareError::Stop);
                }
                Some(guard)
            } else {
                None
            };
            if run.roster.as_ref().is_some_and(|r| !r.current()) {
                return Err(PrepareError::Stop);
            }
            scope
                .publish_replacements(&path, source, generation, &mut stats.state_bytes)
                .map_err(|()| PrepareError::Save { settling })?;
        }
        let full = visited.len() == scope.shards.len();
        let mut delivery = staged.delivery;
        delivery.owed.extend(staged.held_days.into_values());
        // Drop placeholders for new held days before restoring unvisited receipts.
        delivery
            .ack
            .windows
            .retain(|_, receipt| receipt.revision != 0);
        for (key, mut prior) in staged.prior {
            if prior.shard.is_some_and(|id| failed.contains(&id)) {
                // If another shard claims this key, wait for both copies
                // before either replacing its receipt or sending it.
                if let Some(other) = delivery.ack.windows.insert(key.clone(), prior) {
                    delivery.owed.extend(other.shard);
                    staged.bad_days.insert(key);
                }
                continue;
            }
            if delivery.ack.windows.contains_key(&key) {
                continue;
            }
            if staged.bad_days.contains(&key) {
                delivery.dirty |= !prior.skipped;
                prior.skipped = true;
                prior.answered = false;
                prior.invalid_build = None;
                prior.folder = None;
                delivery.ack.windows.insert(key, prior);
            } else if full || prior.shard.is_some_and(|id| visited.contains(&id)) {
                delivery.dirty = true;
            } else {
                if !prior.skipped && (!prior.answered || prior.invalid_build.is_some()) {
                    delivery.owed.extend(prior.shard);
                }
                delivery.ack.windows.insert(key, prior);
            }
        }
        delivery.owed.extend(failed);
        if !staged.bad_days.is_empty() {
            delivery
                .queue
                .retain(|(key, ..)| !staged.bad_days.contains(key));
        }
        if !delivery.queue.is_empty() {
            if run.roster.as_ref().is_some_and(|r| !r.current()) {
                return Err(PrepareError::Stop);
            }
            #[cfg(test)]
            if tests::marker::FAIL_MARKER.take() {
                return Err(PrepareError::Save { settling });
            }
            // Only surviving projections can raise the reservation.
            let sequence = delivery
                .queue
                .iter()
                .fold(staged.sequence, |seq, (key, ..)| {
                    seq.max(delivery.ack.windows[key].revision)
                });
            reserve(&marker, sequence, stats).map_err(|()| PrepareError::Save { settling })?;
        }
        scope.files.clear();
        Ok((
            delivery,
            Replay {
                scope,
                path,
                loaded: None,
                pieces: Default::default(),
            },
        ))
    }

    fn admitted<T>(
        &self,
        run: &Run,
        source: Source,
        target: &mut UploadTarget,
        post: impl FnOnce(&mut UploadTarget) -> T,
    ) -> Option<T> {
        let permitted = |saved: Option<&InstallRecord>, target: &UploadTarget| {
            saved.is_some_and(|saved| self.permitted(saved, target))
        };
        admit(run, source, target, permitted, post)
    }

    fn permitted(&self, saved: &InstallRecord, target: &UploadTarget) -> bool {
        saved.gate.same_pass(self.gate)
            && saved.gate.current.labels_on_since == self.gate.current.labels_on_since
            && saved.gate.labels_confirmed_at == self.gate.labels_confirmed_at
            && saved.gate.active()
            && saved.gate.current.folders == self.gate.current.folders
            && self.gate.recent()
            && target
                .uploader
                .binding_current(&self.gate.current.destination)
    }

    /// Start each pass with the header used to size its posts.
    fn body(&self, run: &Run, source: Source, machine_id: &str) -> Option<Value> {
        Some(json!({
            "contract": "context_composition_session_days:v2",
            "agent_source": source.label(),
            "machine_id": machine_id,
            "collector_version": super::COLLECTOR_VERSION,
            "counting_version": if self.gate.by_column() { TYPE_RULES } else { 1 },
            "captured_at": run.now.format(&Rfc3339).ok()?,
            "units": []
        }))
    }
}

pub(super) struct Opened {
    build: String,
    gate: Gate,
    source: Source,
}

impl Opened {
    /// Refresh the hint and check that the pass can still send.
    fn new(
        run: &Run,
        source: Source,
        index: &mut Index,
        target: &mut UploadTarget,
        stats: &mut SourceStats,
    ) -> Option<Self> {
        let pass = &index.gate;
        (pass.counting() && !stats.cut).then_some(())?;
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
        let pass = &index.gate;
        if !gate.same_pass(pass)
            || !gate.fresh_hint
            || !gate.active()
            || !gate.recent()
            || gate.current.folders != pass.current.folders
        {
            stats.count("fenced", 1);
            return None;
        }
        // A same-day hint can be newer in the pass than in the install record.
        gate.current.token_types &= pass
            .latest
            .get(&gate.current.destination)
            .is_none_or(|&at| gate.current.at >= at);
        Some(Self::from_gate(source, gate))
    }

    pub(super) fn from_gate(source: Source, gate: Gate) -> Self {
        let build =
            ottto_core::compiled_build_id().unwrap_or_else(ottto_core::compiled_release_version);
        Self {
            build,
            gate,
            source,
        }
    }

    /// Capture folder assignments once for the pass.
    pub(super) fn sender(&self) -> Option<Sender<'_>> {
        let folders = if self.gate.current.folders {
            let (product, _) = super::harvest::source_order(0)
                .into_iter()
                .find(|p| p.1 == self.source)?;
            let home = crate::snapshot_sync::home_dir().ok()?;
            crate::snapshot_roots::folders::Page::capture(product, &home, &[]).ok()
        } else {
            None
        };
        Some(Sender {
            gate: &self.gate,
            folders,
            build: &self.build,
        })
    }
}

/// Replace text with name positions only for column layouts.
fn encode(body: &mut Value, mut units: Vec<Value>, by_column: bool) -> Option<Vec<u8>> {
    if by_column {
        body["names"] = Value::from(columns::name_positions(&mut units));
    }
    body["units"] = Value::Array(units);
    serde_json::to_vec(body).ok()
}

#[expect(clippy::too_many_arguments, reason = "all state of one pass")]
pub(super) fn send(
    run: &Run,
    source: Source,
    index: &mut Index,
    busy: Busy<'_>,
    target: &mut UploadTarget,
    handed: &mut super::scope::Handed,
    stats: &mut SourceStats,
    mut watch: Option<&mut super::harvest::recount::Journal>,
) -> Option<Gate> {
    let opened = Opened::new(run, source, index, target, stats)?;
    let sender = opened.sender()?;
    let mut body = sender.body(run, source, target.machine_id)?;
    let overhead = body.to_string().len();
    for id in index.owed_windows.clone() {
        if index.quarantined_scopes.contains_key(&id) || index.initializing_windows.contains(&id) {
            continue;
        }
        stats.count("scopes_loaded", 1);
        // Discard all projections from a failed replacement. Only the manifest
        // can tell us which counts are durable.
        let prepared = match sender.prepare(run, source, &id, (index, busy, false), handed, stats) {
            Err(PrepareError::Save { settling: true }) => sender.prepare(
                run,
                source,
                &id,
                (index, busy, true),
                &mut Default::default(),
                stats,
            ),
            result => result,
        };
        let Ok((mut delivery, mut replay)) = prepared else {
            stats.count("scope_failed", 1);
            continue;
        };
        let mut queue = delivery.queue.as_slice();
        let mut results = Vec::new();
        let mut accepted_waiting = 0;
        let mut stop = false;
        'posts: while !queue.is_empty() {
            let (keys, rest) = queue.split_at(delivery.batch(queue, overhead));
            queue = rest;
            let mut units = Vec::with_capacity(keys.len());
            for (key, i, _) in keys {
                let receipt = &delivery.ack.windows[key];
                if let Some(day) = delivery.deferred.get(key) {
                    let Some(raw) = replay.piece(receipt, day, *i) else {
                        stats.count("shard_failed", 1);
                        break 'posts;
                    };
                    #[cfg(test)]
                    tests::pieces::observe(delivery.frozen_bytes + raw.get().len());
                    units.push(json!(raw));
                } else {
                    units.push(json!(receipt.frozen[*i]));
                }
            }
            // Every piece of a pass is staged under one hint, so a body has
            // one layout. Text becomes positions only when every unit says so.
            let by_column = keys
                .iter()
                .all(|(key, ..)| delivery.ack.windows[key].by_column);
            let bytes = encode(&mut body, units, by_column)?;
            #[cfg(test)]
            tests::body_prepared(run);
            let Some(sent) = sender.admitted(run, source, target, |target| {
                if !target.uploader.source_on() {
                    return None;
                }
                let units = keys.iter().filter(|(_, i, _)| *i == 0).count();
                Some(target.post_windows(&bytes, POST_ATTEMPTS, units, keys.len(), stats))
            }) else {
                stats.count("fenced", 1);
                return None;
            };
            // Paused since the last post: this one and the rest stay owed, and
            // the answers so far are saved below.
            let Some(reply) = sent else {
                stats.count("paused", 1);
                stop = true;
                break;
            };
            let Ok(reply) = reply else {
                stop = true;
                break;
            };
            let Some((mut saved, _guard)) =
                Gate::locked(run, source).filter(|(saved, _)| sender.permitted(saved, target))
            else {
                stats.count("fenced", 1);
                return None;
            };
            let before = saved.gate.confirmed;
            match reply {
                Reply::Refused(_) => {
                    stats.count("refused", 1);
                    saved.gate.confirmed = false;
                    stop = true;
                }
                Reply::Answers(words) => {
                    let Some(valid) = answers(&words, keys.len()) else {
                        results.clear();
                        continue;
                    };
                    for ((k, piece, _), (word, answer)) in keys.iter().zip(words.iter().zip(valid))
                    {
                        stats.count(word, 1);
                        let a = delivery.ack.windows.get_mut(k)?;
                        if *piece == 0 {
                            results.clear();
                        }
                        results.push(answer);
                        let pieces = delivery
                            .deferred
                            .get(k)
                            .map_or_else(|| a.frozen.len(), |day| day.lengths.len());
                        if *piece + 1 == pieces && results.len() == pieces {
                            if let Some(journal) = watch.as_deref_mut()
                                && results.iter().all(|word| *word == Answer::Stale)
                            {
                                journal.signal(
                                    run,
                                    source,
                                    sender.gate,
                                    target.machine_id,
                                    k,
                                    stats,
                                )?;
                            }
                            let accepted = a.answer(&results, pieces, sender.build);
                            saved.gate.confirmed |= accepted;
                            if accepted && a.charge_left_waiting {
                                accepted_waiting += 1;
                            }
                            if stale_mixed(&results) {
                                stats.count("stale_mixed", 1);
                            } else if results.contains(&Answer::Invalid) {
                                stats.count("invalid_ended", 1);
                            } else if results.contains(&Answer::NotApplied)
                                && a.not_applied >= Some(NOT_APPLIED_SENDS)
                            {
                                stats.count("not_applied_ended", 1);
                            }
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
        for (key, piece, _) in &delivery.queue {
            let receipt = &delivery.ack.windows[key];
            if *piece == 0 && !receipt.answered {
                delivery.owed.insert(receipt.shard?);
            }
        }
        if delivery.dirty {
            match save_receipts(&delivery.ack, &ack_path(&run.state_dir, source, &id)) {
                Ok(write) => {
                    stats.record_ack(write);
                    if accepted_waiting > 0 {
                        stats.count("charge_left_waiting", accepted_waiting);
                    }
                    #[cfg(test)]
                    tests::marker::UPLOAD_CLOCK
                        .set(tests::marker::UPLOAD_CLOCK.get().map(|t| t + 7000));
                }
                Err(_) => {
                    stats.count("scope_failed", 1);
                    if stop {
                        return None;
                    }
                    continue;
                }
            }
        }
        index
            .window_masks
            .insert(id.clone(), sender.gate.mask_stamp());
        if delivery.owed.is_empty() {
            index.owed_windows.remove(&id);
            index.owed_shards.remove(&id);
        } else {
            index.owed_shards.insert(id, delivery.owed);
        }
        if stop {
            return None;
        }
    }
    Some(opened.gate)
}
#[cfg(test)]
pub(super) mod tests;
