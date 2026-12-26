//! The run: gate, discovery, budgets, reading, commit per scope and upload.
//!
//! After `MIN_UPTIME`, or the first import step on a Mac with no saved run,
//! the loop wakes hourly at utility QoS. It runs once per
//! 8-hour UTC slot (`RUN_SLOT_SECS`) and again on a build change. It allows
//! one follow-up after first install. Activity after the first
//! day imports can bring that hourly pass forward to ten minutes after start.
//! We leave ten minutes for the hourly worker to start in the same slot.
//! A Mac asleep across the slot boundary can still take the ordinary next-slot
//! run after an early pass, up to the run count of an awake hourly schedule.
//! Scheduled starts are saved before reading. First-import advances can also
//! wake an unscheduled pass without taking a slot or a repair grant. New bytes
//! are read without a cap; full reads (files rewritten in place) share
//! `REPAIR_BYTES_PER_DAY` across the day's runs, newest first, each up to its
//! size when granted, and the rest wait for a later day (counted). A run
//! that starts with the day's whole budget admits one file larger than it
//! for a full read (oldest saved modification time first, the agents taking
//! turns by day); while that admission stands, no other full read is
//! admitted that day. A run stops at `RUN_WALL_CAP`; a read it cuts after a
//! committed checkpoint can continue forward from there if the file's prefix
//! is unchanged; each scope commits on its own, so a cut run never counts
//! anything twice.
//!
//! First run (no pins yet) is strictly forward-only: every file it finds,
//! even one still being written, starts at its current size (counted as
//! `install_forward_only`); a later pass can read the pinned prefix of an
//! accepted session with no checkpoint, whole: an import wake by its step, any
//! pass in the index's first `PERIOD_DAYS` for a file changed in them. An
//! install record is saved before any scope commits. If the first run stops
//! before its pins are saved, the next run finds the record without pins and
//! resets the agent the same way (counted). Later, a file with no pin that
//! was born after the last saved scan started is new and read from its
//! start; any other file with no pin (or no known birth time) starts at its
//! current size, counted. A pin an earlier build's install left waiting for a
//! full read starts at its file's current end, counted the same way; its
//! earlier bytes are never counted.
//!
//! Bad state is quarantined and counted. On a later run its files restart
//! at their current ends; no prior generation or transcript history is replayed.
//!
//! Every ordinary wake (even when no run is due) uses the saved harvest setting before
//! reading the linked worktrees of each repository scope from its shared git folder,
//! so a session whose worktree is removed before the next run still counts
//! in its repository.

use super::super::discovery::transcript_copy_key;
use super::super::harvest::{
    agent_source_label, destination_identity, local_harvest_disabled, org_disabled_marker_path,
};
use super::aggregate::{self, day_of, Day};
use super::checkpoint::{
    birth_secs, born_secs, file_identity, prefix_matches, read_json, stamp, write_json, Index, Pin,
    RunRecord, Stamp,
};
use super::file::{new_parse_state_before, LineStats, Source};
use super::health::{HealthEntry, HealthLog, HealthPoster, PostCounts, WorkerCounts};
use super::scope::{linked_worktrees, resolved_missing, GitScopeResolver, ScopeResolver};
use super::upload::{self, DailyNames, UploadTarget, Uploader, DAILY_WAITED};
use super::window_upload::{self, Gate};
use super::{
    KEEP_DAYS, MIN_UPTIME, PERIOD_DAYS, REPAIR_BYTES_PER_DAY, RUN_SLOT_SECS, RUN_WALL_CAP,
    STATE_DIR, STATE_SCHEMA, UPLOAD_STALENESS_SECS, WAKE_INTERVAL,
};
use crate::local_resource_diagnostics::{CodexZstCause, StageWindow};
use crate::snapshot_client::{load_snapshot_device_credentials, SnapshotApiClient};
use crate::snapshots::SnapshotSource;
use crate::upload_policy::{harvest_allowed, saved_harvest_setting, FootprintRules};
use anyhow::{anyhow, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Metadata};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Condvar, LazyLock, Mutex};
use std::time::{Duration, Instant};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

mod client_uploader;
mod commit;
use client_uploader::ClientUploader;
use commit::run_source_inner;

pub(super) fn state_dir(support_dir: &Path) -> PathBuf {
    support_dir.join("context_composition").join(STATE_DIR)
}

// -------------------------------------------------------------------------
// Loop and gate.
// -------------------------------------------------------------------------

const EARLY_FLOOR: Duration = Duration::from_secs(10 * 60);

#[derive(Serialize, Deserialize)]
pub(super) struct Install {
    pub(super) started: i64,
    pub(super) finished_ns: i128,
    pub(super) namespace: String,
    pub(super) sources: Vec<SnapshotSource>,
}

#[derive(Default)]
struct Pending {
    registration: bool,
    history: bool,
    install: Option<Install>,
    early: Option<i64>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Wake {
    Registration,
    History,
    Hourly,
    Early(i64),
}

// A registration during a worker run must survive until the scheduler waits.
// Activity is useful only after the installing worker has replied.
#[derive(Default)]
pub(super) struct RegistrationWake {
    pending: Mutex<Pending>,
    ready: Condvar,
}

static REGISTRATION: LazyLock<RegistrationWake> = LazyLock::new(RegistrationWake::default);

pub(super) fn first_day_imported(support: &Path, namespace: &str, source: SnapshotSource) -> bool {
    crate::backfill::load_backfill_state(support)
        .first_read_tiers
        .get(namespace)
        .is_some_and(|tier| tier.days > 1 && !tier.stopped.contains(source.api_slug()))
}

#[cfg(test)]
thread_local! {
    static HISTORY_WAKES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl crate::LocalDaemon {
    // A later tier offers untouched pins again. After a lost wake an ordinary
    // pass offers those changed in the last `PERIOD_DAYS`; older ones stay unread.
    pub(crate) fn wake_composition_history(&self) {
        #[cfg(test)]
        HISTORY_WAKES.set(HISTORY_WAKES.get() + 1);
        REGISTRATION.history();
    }

    #[cfg(test)]
    pub(crate) fn take_history_wakes(&self) -> usize {
        HISTORY_WAKES.replace(0)
    }

    pub(crate) fn wake_composition_after_registration(&self) {
        REGISTRATION.signal();
    }

    pub(crate) fn composition_activity(
        &self,
        source: SnapshotSource,
        namespace: &str,
        support: &Path,
        newest: impl FnOnce() -> Option<OffsetDateTime>,
    ) {
        REGISTRATION.activity(source, namespace, newest, || {
            first_day_imported(support, namespace, source)
        });
    }
}

impl RegistrationWake {
    pub(super) fn history(&self) {
        self.pending.lock().unwrap().history = true;
        self.ready.notify_one();
    }

    pub(super) fn signal(&self) {
        self.pending.lock().unwrap().registration = true;
        self.ready.notify_one();
    }

    // Convert the install floor to the same monotonic clock as the hourly wake.
    pub(super) fn arm(
        &self,
        install: Install,
        now: OffsetDateTime,
        start: Instant,
    ) -> Option<Instant> {
        // The hourly worker samples its own clock after spawn and lock acquisition.
        let latest = now + WAKE_INTERVAL + EARLY_FLOOR;
        if run_slot(latest.unix_timestamp()) != run_slot(install.started) {
            return None;
        }
        let remaining = install.started + EARLY_FLOOR.as_secs() as i64 - now.unix_timestamp();
        self.pending.lock().unwrap().install = Some(install);
        Some(start + Duration::from_secs(remaining.max(0) as u64))
    }

    pub(super) fn activity(
        &self,
        source: SnapshotSource,
        namespace: &str,
        newest: impl FnOnce() -> Option<OffsetDateTime>,
        imported: impl FnOnce() -> bool,
    ) {
        let pending = self.pending.lock().unwrap();
        let Some(install) = pending.install.as_ref() else {
            return;
        };
        if install.namespace != namespace || !install.sources.contains(&source) {
            return;
        }
        let finished = install.finished_ns;
        drop(pending);
        // Sample the saved tier at the hint. Both the scan and the tier
        // read run outside the wake lock.
        if newest().is_none_or(|at| at.unix_timestamp_nanos() <= finished) || !imported() {
            return;
        }
        let mut pending = self.pending.lock().unwrap();
        if let Some(install) = pending.install.take_if(|i| i.finished_ns == finished) {
            pending.early = Some(install.started);
            self.ready.notify_one();
        }
    }

    // A Mac with no saved run starts at its first import step, not after the
    // uptime wait. The step's wake stays set: the pass that pins runs first.
    pub(super) fn first(&self, dir: &Path, limit: Duration) {
        if !matches!(dir.join("run.json").try_exists(), Ok(false)) {
            return std::thread::sleep(limit);
        }
        let pending = self.pending.lock().unwrap();
        drop(
            self.ready
                .wait_timeout_while(pending, limit, |p| !p.history),
        );
    }

    pub(super) fn wait(&self, dir: &Path, deadline: Instant, floor: Instant) -> Wake {
        let mut pending = self.pending.lock().unwrap();
        let wake = loop {
            if std::mem::take(&mut pending.registration) {
                drop(pending);
                let missing = matches!(dir.join("run.json").try_exists(), Ok(false));
                pending = self.pending.lock().unwrap();
                if missing {
                    break Wake::Registration;
                }
            }
            let now = Instant::now();
            if now >= deadline {
                break Wake::Hourly;
            }
            if std::mem::take(&mut pending.history) {
                return Wake::History;
            }
            let mut next = deadline;
            if let Some(started) = pending.early {
                if now >= floor {
                    break Wake::Early(started);
                }
                next = floor.min(deadline);
            }
            if !pending.registration {
                pending = self.ready.wait_timeout(pending, next - now).unwrap().0;
            }
        };
        // Disarm before dispatch, including on a failed worker start.
        pending.install = None;
        pending.early = None;
        wake
    }
}

pub(in crate::context_composition) fn spawn_v2_sync() -> Result<()> {
    std::thread::Builder::new()
        .name("ottto-context-composition-v2".to_string())
        .spawn(move || {
            set_utility_qos();
            let dir = state_dir(&ottto_core::default_support_dir());
            REGISTRATION.first(&dir, MIN_UPTIME);
            let mut worktrees = WorktreeCache::default();
            let mut dispatch = |reason| {
                worktrees.history = reason == Wake::History;
                worktrees.early = match reason {
                    Wake::Early(started) => Some(started),
                    _ => None,
                };
                if let Err(error) = run_wake(&mut worktrees) {
                    eprintln!(
                        "context composition run skipped: {}",
                        crate::snapshot_sync::safe_error(&error)
                    );
                }
                worktrees.install.take()
            };
            loop {
                // This worker covers any signal received before it starts.
                REGISTRATION.pending.lock().unwrap().registration = false;
                let install = dispatch(Wake::Hourly);
                let start = Instant::now();
                let deadline = start + WAKE_INTERVAL;
                let floor = install
                    .and_then(|i| REGISTRATION.arm(i, OffsetDateTime::now_utc(), start))
                    .unwrap_or(deadline);
                // Extra passes leave both deadlines intact, even on failure.
                while let wake @ (Wake::Early(_) | Wake::History) =
                    REGISTRATION.wait(&dir, deadline, floor)
                {
                    dispatch(wake);
                }
            }
        })
        .map_err(|error| anyhow!("spawn context composition reader: {error}"))?;
    Ok(())
}

fn run_wake(worktrees: &mut WorktreeCache) -> Result<()> {
    let _stage = StageWindow::begin("unknown", "offpass_context_composition");
    // Pin reloads can allocate as much as a scan. Keep both in the worker;
    // only the folder map and optional install notice return.
    let mut command = Command::new(std::env::current_exe()?);
    command.arg("context-composition-worker");
    let result = run_worker_process(&mut command, worktrees);
    let (timeouts, failures, locked) = match result
        .as_ref()
        .err()
        .and_then(|e| e.downcast_ref::<WorkerError>())
    {
        Some(WorkerError::Timeout) => (1, 0, 0),
        Some(WorkerError::Locked) => (0, 0, 1),
        _ if result.is_err() => (0, 1, 0),
        _ => (0, 0, 0),
    };
    // After the worker exited, so its scopes have committed (or it died).
    let health = post_run_health(WorkerCounts { timeouts, failures });
    eprintln!("context_composition_v2_metrics source=parent worker_timeouts={timeouts} worker_failures={failures} worker_lock_busy={locked} health_sent={} health_failed={} health_refused={}", health.sent, health.failed, health.refused);
    *worktrees = result?;
    Ok(())
}

/// Send the last run's health once (see `health`). Credentials are
/// loaded only when a run left an unsent record.
fn post_run_health(worker: WorkerCounts) -> PostCounts {
    let dir = state_dir(&ottto_core::default_support_dir());
    let today = day_of(OffsetDateTime::now_utc().date());
    let Some(record) = take_run_health(&dir, today) else {
        return PostCounts::default();
    };
    let mut poster = match ClientHealthPoster::load() {
        Ok(poster) => poster,
        Err(error) => {
            eprintln!(
                "context composition run health not sent: {}",
                crate::snapshot_sync::safe_error(&error)
            );
            return PostCounts {
                failed: record.entries.len() as u64,
                ..PostCounts::default()
            };
        }
    };
    let (destination, machine_id) = (poster.destination.clone(), poster.machine_id.clone());
    super::health::send(&record, &destination, &machine_id, worker, &mut poster)
}

/// Mark the run's record while holding the state lease, then release it
/// before credentials, DNS or network work can block another worker.
pub(super) fn take_run_health(dir: &Path, today: Day) -> Option<super::health::HealthRecord> {
    // SIGKILL is asynchronous: allow the OS to release the dead worker's
    // lease without turning an optional health report into an unbounded wait.
    let until = Instant::now() + std::time::Duration::from_secs(1);
    let _lease = loop {
        if let Some(lease) = lock_state(dir).ok()? {
            break lease;
        }
        if Instant::now() >= until {
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    super::health::take_pending(dir, today)
}

/// Posts with the composition upload's credentials: a relay token per agent.
struct ClientHealthPoster {
    client: SnapshotApiClient,
    device: ottto_core::LocalDeviceBinding,
    device_secret: String,
    machine_id: String,
    destination: String,
}

impl ClientHealthPoster {
    fn load() -> Result<Self> {
        let (device, device_secret) = load_snapshot_device_credentials()?;
        let Some(machine_id) = crate::snapshot_sync::snapshot_machine_id(&device)? else {
            return Err(anyhow!("machine identity is missing"));
        };
        let api_base_url = crate::snapshot_sync::snapshot_api_base_url()?;
        Ok(Self {
            client: SnapshotApiClient::new(api_base_url.clone()),
            destination: destination_identity(&device, &machine_id, &api_base_url),
            device,
            device_secret,
            machine_id,
        })
    }
}

impl HealthPoster for ClientHealthPoster {
    fn post(&mut self, agent_source: &str, body: &Value) -> Result<()> {
        let source = [SnapshotSource::ClaudeCode, SnapshotSource::Codex]
            .into_iter()
            .find(|source| agent_source_label(*source) == agent_source)
            .ok_or_else(|| anyhow!("unknown agent source"))?;
        let token = self.client.issue_composition_health_relay_token(
            &self.device,
            &self.device_secret,
            source,
            std::time::Duration::from_secs(10),
        )?;
        // Paused since the run: dropped, as when the server refuses it. The
        // next run after Resume reports its own counts.
        if !crate::snapshot_sync::snapshot_source_on(
            &self.device,
            &ottto_core::default_support_dir(),
            source,
        ) {
            return Err(crate::snapshot_client::UploadRefused.into());
        }
        self.client
            .post_context_composition_run_health(&token, body)
            .map(|_| ())
    }
}

// A marker lets the same runner be exercised by the Rust test harness,
// whose own progress lines also go to stdout. The reply contains folder
// metadata only; daily checkpoints and aggregates never cross this pipe.
const WORKER_REPLY: &[u8] = b"composition-worker-v1 ";

pub(super) fn write_worker_reply(reply: &impl Serialize) -> Result<()> {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    out.write_all(b"\n")?;
    out.write_all(WORKER_REPLY)?;
    serde_json::to_writer(&mut out, reply)?;
    out.write_all(b"\n")?;
    Ok(())
}

/// The whole parent/worker exchange is bounded by the scan cap plus a
/// margin. The worker enforces the same cap on itself, so a worker whose
/// parent died still exits and frees the state lock.
pub(super) const WORKER_CAP: std::time::Duration =
    std::time::Duration::from_secs(RUN_WALL_CAP.as_secs() + 5 * 60);

/// Exit status of a worker stopped by its own watchdog.
pub(super) const WORKER_WATCHDOG_EXIT: i32 = 70;

/// Wait for process exit before returning any hourly metadata. System malloc
/// can retain free pages even after thread exit and pressure relief; process
/// teardown releases those pages without changing the daemon's allocator.
pub(super) fn run_worker_process<I: Serialize, O: DeserializeOwned>(
    command: &mut Command,
    input: &I,
) -> Result<O> {
    run_worker_process_timeout(command, input, WORKER_CAP)
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum WorkerError {
    Timeout,
    Failed,
    Locked,
}
impl std::fmt::Display for WorkerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "composition worker {self:?}")
    }
}
impl std::error::Error for WorkerError {}

enum WorkerEvent {
    Wrote(std::io::Result<()>),
    Output(std::io::Result<Vec<u8>>),
    Exited(std::io::Result<std::process::ExitStatus>),
}

pub(super) fn run_worker_process_timeout<I: Serialize, O: DeserializeOwned>(
    command: &mut Command,
    input: &I,
    timeout: std::time::Duration,
) -> Result<O> {
    use std::io::{Read, Write};
    use std::sync::mpsc::RecvTimeoutError;
    let deadline = Instant::now() + timeout;
    let bytes = serde_json::to_vec(input)?;
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let pid = child.id();
    let mut stdin = child.stdin.take().expect("piped worker input");
    let stdout = child.stdout.take().expect("piped worker output");
    let (send, recv) = std::sync::mpsc::channel();
    let send_input = send.clone();
    let writer = std::thread::spawn(move || {
        let result = stdin.write_all(&bytes);
        drop(stdin);
        let _ = send_input.send(WorkerEvent::Wrote(result));
    });
    let send_output = send.clone();
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let result = stdout.take(16 * 1024 * 1024 + 1).read_to_end(&mut bytes);
        let result = result.and_then(|_| {
            if bytes.len() > 16 * 1024 * 1024 {
                Err(std::io::Error::other("worker reply too large"))
            } else {
                Ok(bytes)
            }
        });
        let _ = send_output.send(WorkerEvent::Output(result));
    });
    // The only thread that waits for the worker: a kill never leaves the
    // scheduler blocked on a process stuck in the file system.
    let reaper = std::thread::spawn(move || {
        let _ = send.send(WorkerEvent::Exited(child.wait()));
    });
    let exchange = (|| -> Result<O> {
        let mut status: Option<std::process::ExitStatus> = None;
        let mut wrote: Option<std::io::Result<()>> = None;
        let mut output: Option<std::io::Result<Vec<u8>>> = None;
        loop {
            // The exit status decides first: a worker that found the lock
            // busy exits before reading its input, so the write may fail.
            if let Some(status) = &status {
                if status.code() == Some(75) {
                    return Err(WorkerError::Locked.into());
                }
                if !status.success() {
                    return Err(WorkerError::Failed.into());
                }
                match (&wrote, &output) {
                    (Some(Err(_)), _) | (_, Some(Err(_))) => return Err(WorkerError::Failed.into()),
                    (Some(Ok(())), Some(Ok(bytes))) => {
                        let reply = bytes
                            .split(|b| *b == b'\n')
                            .rev()
                            .find_map(|line| line.strip_prefix(WORKER_REPLY))
                            .ok_or(WorkerError::Failed)?;
                        return serde_json::from_slice(reply)
                            .map_err(|_| WorkerError::Failed.into());
                    }
                    _ => {}
                }
            }
            let left = deadline.saturating_duration_since(Instant::now());
            match recv.recv_timeout(left) {
                Ok(WorkerEvent::Wrote(result)) => wrote = Some(result),
                Ok(WorkerEvent::Output(result)) => output = Some(result),
                Ok(WorkerEvent::Exited(result)) => {
                    status = Some(result.map_err(|_| WorkerError::Failed)?)
                }
                Err(RecvTimeoutError::Timeout) => return Err(WorkerError::Timeout.into()),
                Err(RecvTimeoutError::Disconnected) => return Err(WorkerError::Failed.into()),
            }
        }
    })();
    if exchange.is_ok() {
        let _ = writer.join();
        let _ = reader.join();
        let _ = reaper.join();
        return exchange;
    }
    // Kill the private process group as well: a child holding a pipe must
    // not keep either I/O thread alive. The reaper thread collects the
    // worker; none of these threads is joined here.
    #[cfg(unix)]
    // SAFETY: this child was started in its own process group.
    unsafe {
        libc::kill(-(pid as i32), libc::SIGKILL);
    }
    #[cfg(not(unix))]
    let _ = pid;
    drop((writer, reader, reaper));
    exchange
}

/// Stop this worker after `cap` even when its scan is stuck, so an orphaned
/// worker cannot hold the state lock forever.
pub(super) fn start_watchdog(cap: std::time::Duration) {
    let _ = std::thread::Builder::new()
        .name("ottto-context-composition-watchdog".to_string())
        .spawn(move || {
            std::thread::sleep(cap);
            eprintln!("context_composition_v2_metrics source=worker worker_watchdog=1");
            std::process::exit(WORKER_WATCHDOG_EXIT);
        });
}

/// The OS releases this exclusive lease even if the parent or worker dies.
/// It covers hourly mapping and the saved-slot check as well as the scan.
pub(super) fn lock_state(dir: &Path) -> std::io::Result<Option<File>> {
    super::checkpoint::create_dir_durable(dir)?;
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join("worker.lock"))?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: flock operates on this live file descriptor.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(error);
        }
    }
    #[cfg(not(unix))]
    return Err(std::io::Error::other("worker locking is unsupported"));
    #[cfg(unix)]
    Ok(Some(lock))
}

/// Private service entry point. It starts neither the daemon nor any other
/// collector.
#[doc(hidden)]
pub fn run_context_composition_worker() -> Result<()> {
    // The MCP tool-name catalog belongs to the daemon: this process never
    // reads its hint fields or writes its record.
    crate::mcp_inventory::tool_catalog::off_in_this_process();
    set_utility_qos();
    let support_dir = ottto_core::default_support_dir();
    let Some(_lease) = lock_state(&state_dir(&support_dir))? else {
        eprintln!("context_composition_v2_metrics source=worker worker_lock_busy=1");
        std::process::exit(75);
    };
    start_watchdog(WORKER_CAP);
    let mut worktrees = WorktreeCache::read_request(std::io::stdin().lock())?;
    let home = crate::snapshot_sync::home_dir()?;
    if let Err(error) = window_upload::PassClock::run(
        |clock| run_if_due(&home, &support_dir, &mut worktrees, clock),
        |line| eprintln!("{line}"),
    ) {
        eprintln!(
            "context composition run skipped: {}",
            crate::snapshot_sync::safe_error(&error)
        );
    }
    write_worker_reply(&worktrees)
}

/// Background work: let the system run it on efficiency cores and behind
/// interactive work.
fn set_utility_qos() {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
        }
        const QOS_CLASS_UTILITY: u32 = 0x11;
        // SAFETY: sets the calling thread's own QoS class; no pointers.
        let _ = unsafe { pthread_set_qos_class_self_np(QOS_CLASS_UTILITY, 0) };
    }
}

/// CPU time (user+system) of the calling thread, in microseconds: one clock read.
/// `None` where unsupported, on error, or for an out-of-range value.
pub(crate) fn thread_cpu_micros() -> Option<u64> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let mut spec = std::mem::MaybeUninit::<libc::timespec>::uninit();
        // SAFETY: clock_gettime initializes the struct on success.
        if unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, spec.as_mut_ptr()) } != 0 {
            return None;
        }
        // SAFETY: the call above succeeded.
        let spec = unsafe { spec.assume_init() };
        timespec_micros(spec.tv_sec, spec.tv_nsec)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    None
}

/// Whole microseconds of a clock reading; `None` for a negative or out-of-range part.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn timespec_micros(secs: libc::time_t, nanos: libc::c_long) -> Option<u64> {
    let nanos = u64::try_from(nanos)
        .ok()
        .filter(|nanos| *nanos < 1_000_000_000)?;
    u64::try_from(secs)
        .ok()?
        .checked_mul(1_000_000)?
        .checked_add(nanos / 1_000)
}

/// The run slot of a moment: 8-hour UTC slots counted from the epoch.
pub(super) fn run_slot(unix: i64) -> i64 {
    unix.div_euclid(RUN_SLOT_SECS)
}

/// The order the sources read in during `slot`. It alternates by slot, so
/// runs in consecutive slots that the wall cap cuts do not always cut the
/// same source.
pub(super) fn source_order(slot: i64) -> [(SnapshotSource, Source); 2] {
    let claude = (SnapshotSource::ClaudeCode, Source::Claude);
    let codex = (SnapshotSource::Codex, Source::Codex);
    if slot.rem_euclid(2) == 0 {
        [claude, codex]
    } else {
        [codex, claude]
    }
}

/// Whose file larger than the whole budget a run may read: the day's agent
/// (the agents take turns by UTC day), when the run starts with the day's
/// whole budget.
pub(super) fn large_turn(today: Day, repair_used: u64) -> Option<Source> {
    (repair_used == 0).then(|| source_order(today.into())[0].1)
}

/// A missing account can never authorize the extra pass. Ordinary composition
/// keeps its existing device-based gate.
fn followup_binding(device_id: &str, machine_id: &str, api: &str) -> Option<String> {
    let account = ottto_core::FileAccountStore::default().load().ok()?;
    let (org, user) = account.organization.zip(account.user)?;
    Some(crate::context_footprint::sha256_hex(&[
        &org.id, &user.id, api, device_id, machine_id,
    ]))
}

fn run_if_due(
    home: &Path,
    support_dir: &Path,
    worktrees: &mut WorktreeCache,
    clock: &window_upload::PassClock,
) -> Result<()> {
    if local_harvest_disabled(support_dir) {
        return Ok(());
    }
    run_for_device(
        home,
        support_dir,
        worktrees,
        clock,
        ottto_core::FileDeviceStore::default().load()?,
    )
}

/// The saved state a pass reads its start from. A link to nothing opens as
/// "no file", but something was saved here: the reader's one open decides
/// that, and the start is then unclear.
pub(super) fn saved_state_for_pass(support_dir: &Path) -> crate::backfill::BackfillState {
    crate::backfill::load_backfill_state_for_send(support_dir)
}

pub(super) fn run_for_device(
    home: &Path,
    support_dir: &Path,
    worktrees: &mut WorktreeCache,
    clock: &window_upload::PassClock,
    device: Option<ottto_core::LocalDeviceBinding>,
) -> Result<()> {
    // Only local metadata before reservation. No binding or a Pi-only
    // grant leaves the entire slot available for registration.
    let Some(device) = device else {
        return Ok(());
    };
    let enabled = crate::snapshot_sync::enabled_snapshot_sources_in(&device, support_dir);
    if !source_order(0)
        .iter()
        .any(|(source, _)| enabled.contains(source))
    {
        return Ok(());
    }
    let Some(machine_id) = crate::snapshot_sync::snapshot_machine_id(&device)? else {
        return Err(anyhow!("machine identity is missing"));
    };
    let api_base_url = crate::snapshot_sync::snapshot_api_base_url()?;
    let binding = followup_binding(&device.device_id, &machine_id, &api_base_url);
    let destination = destination_identity(&device, &machine_id, &api_base_url);
    let now = OffsetDateTime::now_utc();
    let dir = state_dir(support_dir);
    let today = day_of(now.date());
    let slot = run_slot(now.unix_timestamp());
    let Some(mut reservation) =
        worktrees.reserve_or_map(&dir, now, clock, binding.as_deref(), |cache| {
            map_worktrees(support_dir, &destination, &enabled, today, cache);
        })?
    else {
        return Ok(());
    };
    // Persist attempts before root discovery, identity-state loading or network
    // setup. A worker killed there must still leave a report for the parent.
    let mut health = begin_run_health(support_dir, &dir, &destination, &enabled, now);
    map_worktrees(support_dir, &destination, &enabled, today, worktrees);
    let (current_device, device_secret) = load_snapshot_device_credentials()?;
    if current_device != device {
        return Err(anyhow!("relay device binding changed during setup"));
    }
    // Account metadata governs only the extra pass. Losing it during
    // credential loading must not discard an already reserved run.
    if reservation.first_binding.is_some()
        && reservation.first_binding
            != followup_binding(&device.device_id, &machine_id, &api_base_url)
    {
        reservation.first_binding = None;
    }
    let client = SnapshotApiClient::new(api_base_url.clone());
    let mut resolver = GitScopeResolver;
    let namespace =
        crate::snapshot_sync::snapshot_upload_destination_namespace(&device, &device_secret);
    let start_destination =
        crate::snapshots::start_verdict_store::destination(&namespace, &api_base_url, &machine_id);
    let backfill = saved_state_for_pass(support_dir);
    let history = worktrees.history.then_some(&backfill);
    let account = ottto_core::FileAccountStore::default().load().ok();
    let user = account.and_then(|account| account.user).map(|user| user.id);
    let start = saved_start(&backfill, user.as_deref());
    let repair_used = reservation.record.repair_used;
    let mut run = Run {
        clock,
        roster: None,
        start_verdicts: crate::snapshots::start_verdict_store::load(
            support_dir,
            &start_destination,
            now.unix_timestamp(),
        ),
        state_dir: dir.clone(),
        now,
        deadline: Instant::now() + RUN_WALL_CAP,
        resolver: &mut resolver,
        repair_left: REPAIR_BYTES_PER_DAY.saturating_sub(repair_used),
        repair_budget: REPAIR_BYTES_PER_DAY,
        large_turn: large_turn(today, repair_used),
        large_set_aside: None,
    };
    for (n, (snapshot_source, source)) in source_order(slot).into_iter().enumerate() {
        // The day's agent read first without taking its turn: the other may.
        if n == 1 && run.large_turn.is_some() {
            run.large_turn = Some(source);
        }
        if !enabled.contains(&snapshot_source) {
            continue;
        }
        if Instant::now() >= run.deadline {
            reservation.first_binding = None;
            continue;
        }
        let Ok(roster) =
            crate::snapshot_roots::confirmed::Scope::capture(support_dir, home, snapshot_source)
        else {
            reservation.first_binding = None;
            continue;
        };
        let mut roots = match crate::snapshot_roots::registered_scan_roots(snapshot_source, home) {
            Ok(roots) => roots,
            Err(error) => {
                reservation.first_binding = None;
                // A partial root list would start missing transcripts over.
                eprintln!(
                    "context composition run skipped for {}: {}",
                    agent_source_label(snapshot_source),
                    crate::snapshot_sync::safe_error(&error)
                );
                continue;
            }
        };
        roster.append(&mut roots);
        run.roster = Some(roster);
        // The shared context-harvest activity gate (org opt-out, labels).
        let relay_token = client
            .issue_relay_token(&device, &device_secret, snapshot_source)
            .ok();
        let marker = org_disabled_marker_path(support_dir, snapshot_source);
        let fetched = match relay_token.as_deref() {
            Some(token) => client_uploader::fetch_hint(&dir, clock, snapshot_source, || {
                crate::snapshot_sync::small_source_upload(snapshot_source, || {
                    client.get_activity_hint(token)
                })
            }),
            None => None,
        };
        if !harvest_allowed(
            &marker,
            &destination,
            fetched
                .as_ref()
                .map(|hint| hint.context_footprint_harvest_enabled),
        ) {
            let mut stats = SourceStats::default();
            if let Some(hint) = fetched {
                Gate::disable(&run, source, &hint.server_time, &mut stats);
            } else if saved_harvest_setting(&marker, &destination).is_none() {
                stats.count(DAILY_WAITED, 1);
            }
            clock.finish_source(&mut stats);
            eprintln!("{}", stats.session_days(source));
            health.remove(agent_source_label(snapshot_source));
            continue;
        }
        let rules = FootprintRules::for_pass(support_dir, &destination, fetched.as_ref());
        let details_enabled = fetched.as_ref().is_some_and(|hint| {
            super::upload::details_enabled(hint.context_composition_details_contract.as_deref())
        });
        let daily_names = DailyNames::answered(fetched.as_ref());
        let no_target = relay_token.is_none();
        let mut uploader = relay_token.map(|token| ClientUploader {
            clock,
            state_dir: &dir,
            support_dir,
            source: snapshot_source,
            first: Some(fetched),
            daily_names,
            device: Some(&device),
            client: &client,
            relay_token: token,
        });
        let target = uploader.as_mut().map(|uploader| UploadTarget {
            uploader: uploader as &mut dyn Uploader,
            machine_id: &machine_id,
            destination: &destination,
            policy: rules.policy,
            details_enabled,
            names_withheld: rules.names_withheld,
            start,
        });
        let agent = agent_source_label(snapshot_source);
        health.set(HealthEntry::started(agent, OffsetDateTime::now_utc()));
        let ready = history_cutoff(&backfill, &namespace, snapshot_source);
        let cutoff = history.and(ready);
        // Refusals from before this source's pass belong to no pass.
        crate::composition_kinds::names::take_refused();
        let _ = crate::context_counter::files::take_limits();
        let mut stats = run_with_import(&mut run, source, &roots, target, cutoff, ready);
        for (key, n) in crate::context_counter::files::take_limits() {
            if n > 0 {
                stats.count(key, n);
            }
        }
        (stats.server_names_ambiguous, stats.names_refused) =
            crate::composition_kinds::names::take_refused();
        if no_target {
            stats.count(DAILY_WAITED, 1);
        }
        // A pass that could not upload at all still says which start it had.
        stats.upload_start = start;
        clock.finish_source(&mut stats);
        reservation.source_finished(snapshot_source, &stats);
        let growth_days = reservation
            .record
            .backlog
            .entry(source.label().to_string())
            .or_default()
            .record(today, stats.full_read_backlog_bytes);
        health.set(HealthEntry::finished(
            agent,
            &stats,
            growth_days,
            OffsetDateTime::now_utc(),
        ));
        print_metrics(source, &stats, now);
    }
    reservation.record.repair_used = REPAIR_BYTES_PER_DAY.saturating_sub(run.repair_left);
    match reservation.finish(&dir, namespace) {
        Ok(install) => worktrees.install = install,
        Err(error) => eprintln!(
            "context composition final run.json save failed: {}",
            error.kind()
        ),
    }
    Ok(())
}

pub(super) fn history_cutoff(
    state: &crate::backfill::BackfillState,
    namespace: &str,
    source: SnapshotSource,
) -> Option<Stamp> {
    let slug = source.api_slug();
    let (full, ready) = state.first_read_cutoffs(namespace, slug);
    let cutoff = if state.destination_completed(slug, namespace) {
        full
    } else {
        ready
    }?;
    let at = OffsetDateTime::parse(&cutoff, &Rfc3339).ok()?;
    Some((at.unix_timestamp(), at.nanosecond()))
}

pub(super) struct Reservation {
    pub(super) record: RunRecord,
    save: bool,
    // Only the worker that created run.json can arm a follow-up.
    first_binding: Option<String>,
    installed: Vec<SnapshotSource>,
}

impl Reservation {
    // At least one source must run, and every source that runs must
    // complete a first install. A later success cannot undo a failure.
    pub(super) fn source_finished(&mut self, source: SnapshotSource, stats: &SourceStats) {
        if !stats.first_install_finished() {
            self.first_binding = None;
        } else if self.first_binding.is_some() {
            self.installed.push(source);
        }
    }

    pub(super) fn finish(
        mut self,
        dir: &Path,
        namespace: String,
    ) -> std::io::Result<Option<Install>> {
        if !self.save {
            return Ok(None);
        }
        if !self.installed.is_empty() {
            self.record.first_followup = self.first_binding;
        }
        write_json(&dir.join("run.json"), &self.record)?;
        if self.record.first_followup.is_none() {
            return Ok(None);
        }
        eprintln!("context_composition_v2_followup event=armed");
        Ok(Some(Install {
            started: self.record.last_run_started.expect("reserved run"),
            finished_ns: OffsetDateTime::now_utc().unix_timestamp_nanos(),
            namespace,
            sources: self.installed,
        }))
    }
}

/// Seed enabled attempts in the run's source order, excluding the
/// destination's known organization opt-outs.
pub(super) fn begin_run_health(
    support_dir: &Path,
    dir: &Path,
    destination: &str,
    enabled: &[SnapshotSource],
    now: OffsetDateTime,
) -> HealthLog {
    let mut entries = Vec::new();
    for (source, _) in source_order(run_slot(now.unix_timestamp())) {
        if enabled.contains(&source)
            && saved_harvest_setting(&org_disabled_marker_path(support_dir, source), destination)
                != Some(false)
        {
            entries.push(HealthEntry::started(agent_source_label(source), now));
        }
    }
    HealthLog::begin_attempts(dir, day_of(now.date()), destination, entries)
}

#[cfg(test)]
pub(super) fn begin_run(
    dir: &Path,
    now: OffsetDateTime,
    clock: &window_upload::PassClock,
) -> Result<Option<RunRecord>> {
    Ok(begin_run_for_binding(dir, now, clock, None, None)?.map(|reservation| reservation.record))
}

/// Reserve a due pass. The start is saved
/// before any reading, with the day's whole full-read budget marked spent;
/// that stands until the run's end writes the budget it granted, so a run
/// that dies first leaves the day's later runs no full reads. With no record
/// the run starts fresh; a record that does not read or has another schema
/// counts the day's budget as spent. `last_run_day` is still written, so a
/// build with the once-a-day gate runs no more that day.
pub(super) fn begin_run_for_binding(
    dir: &Path,
    now: OffsetDateTime,
    clock: &window_upload::PassClock,
    binding: Option<&str>,
    early: Option<i64>,
) -> Result<Option<Reservation>> {
    let build =
        ottto_core::compiled_build_id().unwrap_or_else(ottto_core::compiled_release_version);
    begin_run_for_build(dir, now, clock, binding, early, build)
}

pub(super) fn begin_run_for_build(
    dir: &Path,
    now: OffsetDateTime,
    clock: &window_upload::PassClock,
    binding: Option<&str>,
    early: Option<i64>,
    build: String,
) -> Result<Option<Reservation>> {
    let today = day_of(now.date());
    let path = dir.join("run.json");
    let saved = read_json::<RunRecord>(&path);
    let first_run = matches!(saved, Ok(None));
    let mut record = match saved {
        Ok(None) => RunRecord::default(),
        Ok(Some(record)) if record.schema == STATE_SCHEMA => record,
        // A record that does not read may hold today's spend: count the
        // day's budget as spent rather than grant a second one.
        _ => RunRecord {
            repair_day: today,
            repair_used: REPAIR_BYTES_PER_DAY,
            ..RunRecord::default()
        },
    };
    let slot = run_slot(now.unix_timestamp());
    // An early request is never authority for an ordinary run, even if
    // the file disappeared or a sleep took us across a slot boundary.
    let (minimum, used) = match early {
        Some(start) if record.last_run_started != Some(start) || run_slot(start) != slot => {
            return Ok(None)
        }
        Some(_) => (EARLY_FLOOR, "used trigger=early"),
        None => (WAKE_INTERVAL, "used trigger=hourly"),
    };
    // Consume the exception in both the working copy and its reservation.
    // Only an ordinary wake can reopen the current slot after an update.
    // A pending first follow-up still checks its binding and minimum delay.
    let pending = record.first_followup.take();
    let after_update =
        early.is_none() && pending.is_none() && record.last_run_build.as_ref() != Some(&build);
    if let Some(started) = record.last_run_started.filter(|&start| {
        let previous = run_slot(start);
        previous > slot || (previous == slot && !after_update)
    }) {
        if pending.is_none() {
            return Ok(None);
        }
        if pending.as_deref() != binding {
            write_json(&path, &record)?;
            eprintln!("context_composition_v2_followup event=cleared reason=mismatch");
            return Ok(None);
        }
        if run_slot(started) != slot || now.unix_timestamp() - started < minimum.as_secs() as i64 {
            return Ok(None);
        }
    }
    record.schema = STATE_SCHEMA;
    record.last_run_day = Some(today);
    let previous_start = record.last_run_started;
    record.last_run_started = Some(now.unix_timestamp());
    record.last_run_build = Some(build);
    super::checkpoint::create_dir_durable(dir)?;
    clock.sample_clock(dir, now);
    if record.repair_day != today {
        record.repair_day = today;
        record.repair_used = 0;
    }
    let reserved = RunRecord {
        repair_used: REPAIR_BYTES_PER_DAY,
        ..record.clone()
    };
    write_json(&path, &reserved)
        .map_err(|error| anyhow!("save composition run day failed: {error}"))?;
    if pending.is_some() {
        // A rollback returns above. A missing start leaves no slot to compare.
        let event = match previous_start {
            Some(start) if run_slot(start) == slot => used,
            Some(_) => "cleared reason=newer_slot",
            None => "cleared reason=clock",
        };
        eprintln!("context_composition_v2_followup event={event}");
    }
    Ok(Some(Reservation {
        record,
        save: true,
        installed: Vec::new(),
        first_binding: if first_run {
            binding.map(str::to_owned)
        } else {
            None
        },
    }))
}

impl SourceStats {
    /// The start date as the pass line shows it, when there is a clear one.
    pub(super) fn start_day(&self) -> Option<String> {
        let day = super::upload::ymd(self.upload_start?);
        (!day.is_empty()).then_some(day)
    }

    /// What the daily upload did under the account's start date, for the pass
    /// line: counts and the start day, nothing else.
    pub(super) fn send_fields(&self) -> String {
        let unclear = self.upload_start.is_some() && self.start_day().is_none();
        let mut fields = format!(
            "upload_sent={} upload_left_no_day={} upload_start_unclear={}",
            self.uploaded,
            self.upload_left_no_day,
            u8::from(unclear)
        );
        if let Some(day) = self.start_day() {
            fields.push_str(&format!(" upload_start_day={day}"));
        }
        fields
    }
}

fn print_metrics(source: Source, stats: &SourceStats, now: OffsetDateTime) {
    let at = now.format(&Rfc3339).unwrap_or_default();
    let lines = &stats.lines;
    crate::local_resource_diagnostics::start_tokens::report_composition_meter(&at, source.label());
    eprintln!("{}", stats.session_days(source));
    eprintln!(
        "context_composition_v2_metrics at={at} source={} bytes_new={} bytes_repair={} bytes_head={} bytes_failed={} files_read={} files_failed={} quarantined={} new_files={} dormant_found={} install_forward_only={} verdict_deferred={} lines={} prefix_skipped={} classifier_skipped={} bad_lines={} unanswered_calls={} dropped_items={} unnamed_files={} name_paths_checked={} name_lookups_skipped={} names_refused={} server_names_ambiguous={} web_search_in_call={} replay_suspect_requests={} replay_suspect_reread={} scan_errors={} repair_waiting={} repair_waiting_bytes={} cold_compacted={} cold_restarted={} bad_state={} agent_resets={} scopes_quarantined={} files_quarantined={} checkpoint_restarts={} pins_rebuilt={} moved={} switched={} archived={} archived_unpinned={} duplicates={} unscoped={} scopes_committed={} scopes_failed={} uploaded={} upload_unchanged={} upload_failed={} upload_dropped_non_v2={} upload_dropped_unsafe={} upload_payload_bytes={} upload_rows_written={} files_checked={} full_read_waiting_files={} full_read_backlog_bytes={} bytes_read={} cut={} cpu_ms={} wall_ms={} peak_accounted_bytes={} state_bytes={} {}",
        source.label(),
        stats.bytes_new,
        stats.bytes_repair,
        stats.bytes_head,
        stats.bytes_failed,
        stats.files_read,
        stats.files_failed,
        stats.quarantined,
        stats.new_files,
        stats.dormant_found,
        stats.install_forward_only,
        stats.verdict_deferred,
        lines.lines,
        lines.prefix_skipped,
        lines.classifier_skipped,
        lines.bad_lines,
        lines.unanswered_calls,
        lines.dropped_items,
        lines.unnamed_files,
        stats.name_paths_checked,
        stats.name_lookups_skipped,
        stats.names_refused,
        stats.server_names_ambiguous,
        lines.web_search_in_call,
        lines.replay_suspect_requests,
        stats.replay_suspect_reread,
        stats.scan_errors,
        stats.repair_waiting,
        stats.repair_waiting_bytes,
        stats.cold_compacted,
        stats.cold_restarted,
        stats.bad_state,
        stats.agent_resets,
        stats.scopes_quarantined,
        stats.files_quarantined,
        stats.checkpoint_restarts,
        stats.pins_rebuilt,
        stats.moved,
        stats.switched,
        stats.archived,
        stats.archived_unpinned,
        stats.duplicates,
        stats.unscoped,
        stats.scopes_committed,
        stats.scopes_failed,
        stats.uploaded,
        stats.upload_unchanged,
        stats.upload_failed,
        stats.upload_dropped_non_v2,
        stats.upload_dropped_unsafe,
        stats.upload_payload_bytes,
        stats.upload_rows_written,
        stats.files_checked,
        stats.full_read_waiting_files,
        stats.full_read_backlog_bytes,
        stats.bytes_new + stats.bytes_repair + stats.bytes_head + stats.bytes_failed,
        stats.cut,
        stats.cpu_micros / 1000,
        stats.wall_micros / 1000,
        stats.peak_accounted_bytes,
        stats.state_bytes,
        stats.send_fields(),
    );
    // The alarm: any run, so any day, above zero. Claude Code history written
    // into its transcript again counts its requests twice (`replay`). Full
    // re-reads of old history (`replay_suspect_reread`) never raise it.
    if lines.replay_suspect_requests > 0 {
        eprintln!(
            "context_composition_v2_alarm at={at} source={} replay_suspect_requests={}",
            source.label(),
            lines.replay_suspect_requests,
        );
    }
}

// -------------------------------------------------------------------------
// Worktree map (every wake).
// -------------------------------------------------------------------------

/// What the last wake saw of one agent's pins, so a wake with nothing new
/// reads only the shared git folders, never the pins.
#[derive(Default, Serialize, Deserialize)]
pub(super) struct WorktreeCache {
    seen: BTreeMap<Source, SeenIndex>,
    #[serde(default)]
    history: bool,
    // The early request carries the expected start second. The reply may arm once.
    early: Option<i64>,
    install: Option<Install>,
}

impl WorktreeCache {
    pub(super) fn read_request(input: impl std::io::Read) -> Result<Self> {
        let mut request: Self = serde_json::from_reader(input)?;
        request.install = None;
        Ok(request)
    }

    pub(super) fn reserve_or_map(
        &mut self,
        dir: &Path,
        now: OffsetDateTime,
        clock: &window_upload::PassClock,
        binding: Option<&str>,
        map: impl FnOnce(&mut Self),
    ) -> Result<Option<Reservation>> {
        if self.history {
            clock.sample_clock(dir, now);
            // Keep the health streak in memory. This pass never writes run.json
            // and has neither a repair balance nor an oversized turn.
            let Ok(Some(mut record)) = read_json::<RunRecord>(&dir.join("run.json")) else {
                return Ok(None);
            };
            record.repair_used = REPAIR_BYTES_PER_DAY;
            return Ok(Some(Reservation {
                record,
                save: false,
                first_binding: None,
                installed: Vec::new(),
            }));
        }
        let early = self.early.take();
        let reservation = begin_run_for_binding(dir, now, clock, binding, early)?;
        if early.is_none() && reservation.is_none() {
            map(self);
        }
        Ok(reservation)
    }
}

#[derive(Serialize, Deserialize)]
struct SeenIndex {
    /// Size and modification time of the pins file when read.
    witness: (u64, Stamp),
    /// Live repository scopes and their shared git folders.
    repositories: Vec<(String, PathBuf)>,
    known: BTreeSet<String>,
}

impl SeenIndex {
    fn new(index: &Index, witness: (u64, Stamp), today: Day) -> Self {
        Self {
            witness,
            repositories: index
                .scope_info
                .iter()
                .filter(|(scope, _)| !scope_retired(index, scope, today))
                .filter_map(|(scope, info)| {
                    Some((scope.clone(), PathBuf::from(info.common_dir.as_deref()?)))
                })
                .collect(),
            known: index.cwd_scopes.keys().cloned().collect(),
        }
    }
}

fn index_witness(path: &Path) -> Option<(u64, Stamp)> {
    let metadata = fs::metadata(path).ok()?;
    Some((metadata.len(), stamp(&metadata)))
}

/// Record every linked worktree of each live repository scope in the pins'
/// folder map. Returns the folders added.
pub(super) fn map_worktrees(
    support_dir: &Path,
    destination: &str,
    enabled: &[SnapshotSource],
    today: Day,
    cache: &mut WorktreeCache,
) -> u64 {
    let dir = state_dir(support_dir);
    let mut added = 0;
    for (snapshot_source, source) in source_order(0) {
        if !enabled.contains(&snapshot_source)
            || !harvest_allowed(
                &org_disabled_marker_path(support_dir, snapshot_source),
                destination,
                None,
            )
        {
            continue;
        }
        let path = index_path(&dir, source);
        let Some(witness) = index_witness(&path) else {
            cache.seen.remove(&source);
            continue;
        };
        if cache.seen.get(&source).map(|seen| seen.witness) != Some(witness) {
            let Ok(Some(index)) = read_json::<Index>(&path) else {
                cache.seen.remove(&source);
                continue;
            };
            if index.schema != STATE_SCHEMA {
                continue;
            }
            cache
                .seen
                .insert(source, SeenIndex::new(&index, witness, today));
        }
        let Some(seen) = cache.seen.get(&source) else {
            continue;
        };
        let mut new: Vec<(String, String)> = Vec::new();
        for (scope, common_dir) in &seen.repositories {
            for worktree in linked_worktrees(common_dir) {
                let key = worktree.to_string_lossy().into_owned();
                if !seen.known.contains(&key) {
                    new.push((key, scope.clone()));
                }
            }
        }
        if new.is_empty() {
            continue;
        }
        let Ok(Some(mut index)) = read_json::<Index>(&path) else {
            continue;
        };
        for (folder, scope) in new {
            if let std::collections::btree_map::Entry::Vacant(entry) =
                index.cwd_scopes.entry(folder)
            {
                entry.insert(scope);
                added += 1;
            }
        }
        if write_json(&path, &index).is_ok() {
            if let Some(witness) = index_witness(&path) {
                cache
                    .seen
                    .insert(source, SeenIndex::new(&index, witness, today));
            }
        }
    }
    added
}

/// A scope no pin has named for `KEEP_DAYS`: its rows have all left the
/// window, so it is neither refreshed nor mapped any more.
fn scope_retired(index: &Index, scope: &str, today: Day) -> bool {
    index
        .scope_last_pinned
        .get(scope)
        .is_some_and(|day| *day < today - KEEP_DAYS)
}

// -------------------------------------------------------------------------
// One run.
// -------------------------------------------------------------------------

/// The first day this account takes, when another one used this Mac before
/// and its history stays behind: the first whole UTC day after the saved time.
/// The day itself cannot be split. A start that was saved but cannot be read,
/// or was not saved for `user` (the signed-in one), is `Day::MAX`, which no day
/// reaches. This narrows uploads only: what is read and kept here is the same.
pub(crate) fn saved_start(
    state: &crate::backfill::BackfillState,
    user: Option<&str>,
) -> Option<Day> {
    let saved = state.backfill_cutoff_at.as_deref();
    let owner = state.backfill_cutoff_user_id.as_deref();
    // An owner or destination without a time is what is left of a start.
    let traces = owner.is_some() || state.backfill_cutoff_destination_namespace.is_some();
    if saved.is_none() && !traces && !state.prior_history_unverified {
        return None;
    }
    let known = saved
        .filter(|_| user.is_some() && owner == user)
        .and_then(|at| OffsetDateTime::parse(at, &Rfc3339).ok())
        // A time past the last UTC date is no date.
        .and_then(|at| at.checked_to_offset(time::UtcOffset::UTC));
    Some(known.map_or(Day::MAX, |at| day_of(at.date()) + 1))
}

pub(super) struct Run<'a> {
    pub(super) clock: &'a window_upload::PassClock,
    pub(super) roster: Option<crate::snapshot_roots::confirmed::Scope>,
    pub(super) state_dir: PathBuf,
    pub(super) now: OffsetDateTime,
    pub(super) deadline: Instant,
    pub(super) resolver: &'a mut dyn ScopeResolver,
    /// Full-read bytes left today (shared by the sources).
    pub(super) repair_left: u64,
    /// The whole day's full-read budget.
    pub(super) repair_budget: u64,
    /// The agent that may still read a file larger than the whole budget
    /// this run (`large_turn`, then the other agent if the day's agent read
    /// first and took none); none once one is granted.
    pub(super) large_turn: Option<Source>,
    /// While a file larger than the budget is admitted: the balance its
    /// grant set aside, given back only if that read is canceled.
    pub(super) large_set_aside: Option<u64>,
    pub(super) start_verdicts: crate::snapshots::start_verdict_store::Verdicts,
}

#[derive(Debug, Default, Clone)]
#[cfg_attr(test, derive(Serialize, Deserialize))]
pub(super) struct SourceStats {
    #[cfg_attr(test, serde(skip))]
    pub(super) first_install_saved_in_time: bool,
    pub(super) windows: BTreeMap<String, usize>,
    pub(super) session_writes: window_upload::SessionWrites,
    pub(super) bytes_new: u64,
    pub(super) bytes_repair: u64,
    /// Head reads: scoping new files, fixing a new checkpoint's identity,
    /// and the tail before a forward Claude read (`replay`).
    pub(super) bytes_head: u64,
    /// Bytes read by reads that then failed (their lines did not count).
    pub(super) bytes_failed: u64,
    /// Transcripts the walk found (one per copy key and copy).
    pub(super) files_checked: u64,
    /// Files waiting for a full read at the end of the run, and their bytes.
    pub(super) full_read_waiting_files: u64,
    pub(super) full_read_backlog_bytes: u64,
    pub(super) files_read: u64,
    pub(super) files_failed: u64,
    /// Files quarantined in this run (failed twice in a row).
    pub(super) quarantined: u64,
    pub(super) new_files: u64,
    pub(super) dormant_found: u64,
    /// Files an install or agent reset started at their current end, and
    /// pins an earlier build's install left waiting (missing files included;
    /// a lost index save counts them again): their earlier bytes are never
    /// counted. Retiring those pins lowers the full-read backlog without
    /// repair bytes.
    pub(super) install_forward_only: u64,
    /// Fresh openings left unread while their snapshot verdict is pending.
    pub(super) verdict_deferred: u64,
    pub(super) moved: u64,
    /// A larger copy holding the same read bytes took over a pin.
    pub(super) switched: u64,
    pub(super) archived: u64,
    /// Codex archives (`.jsonl.zst`) found this run with no plain copy and no
    /// pin: never read while plain, or read and then forgotten after
    /// `KEEP_DAYS`. Composition never decodes an archive
    /// (`CompressedCompositionUnsupported`).
    pub(super) archived_unpinned: u64,
    pub(super) duplicates: u64,
    pub(super) unscoped: u64,
    pub(super) scan_errors: u64,
    pub(super) repair_waiting: u64,
    pub(super) repair_waiting_bytes: u64,
    /// Checkpoints made cold this run (see `Checkpoint::compact`).
    pub(super) cold_compacted: u64,
    /// Cold files rewritten: restarted at their end, not read again.
    pub(super) cold_restarted: u64,
    pub(super) bad_state: u64,
    pub(super) agent_resets: u64,
    /// Scopes set aside because their state cannot be used.
    pub(super) scopes_quarantined: u64,
    /// Files in scopes set aside because their state cannot be used.
    pub(super) files_quarantined: u64,
    /// Checkpoints naming ids this build does not know: restarted at their
    /// end, their counted history kept.
    pub(super) checkpoint_restarts: u64,
    pub(super) pins_rebuilt: u64,
    pub(super) scopes_committed: u64,
    pub(super) scopes_failed: u64,
    pub(super) uploaded: u64,
    pub(super) upload_unchanged: u64,
    pub(super) upload_failed: u64,
    /// Folders the daily upload looked at and left out: no day since the
    /// account's start. Stays 0 until the start's first day has come.
    pub(super) upload_left_no_day: u64,
    /// The first day the daily upload takes, when the account has a start.
    /// A day that is no date is an unclear start: nothing goes.
    pub(super) upload_start: Option<Day>,
    /// Folders whose daily upload waits because the account's start is lost.
    /// `None` when the pass did not look at every folder: an unclear start, a
    /// day before the start's first, a folder list or receipt it cannot read.
    pub(super) uploads_start_lost: Option<u64>,
    /// A folder's receipts could not be read, so whether it waits is not known.
    pub(super) receipt_unread: bool,
    pub(super) upload_dropped_non_v2: u64,
    pub(super) upload_dropped_unsafe: u64,
    /// Request bytes of the uploads sent, and the daily rows the server
    /// reported written for them.
    pub(super) upload_payload_bytes: u64,
    pub(super) upload_rows_written: u64,
    /// File paths looked up on disk: for their repository, and outside it for
    /// being there (a path met again is not, while the cache holds it).
    pub(super) name_paths_checked: u64,
    /// Lookups of a file's checkout not made because the scan was at its
    /// limit of checkouts (such a file keeps at most its bare name, for good).
    pub(super) name_lookups_skipped: u64,
    /// Tool, server, agent and skill names and instruction file paths the
    /// name rules refused in this pass, once per use: each went unsent. Counted only. Those of a server
    /// whose own name holds a double underscore are counted apart.
    #[cfg_attr(test, serde(default))]
    pub(super) names_refused: u64,
    #[cfg_attr(test, serde(default))]
    pub(super) server_names_ambiguous: u64,
    pub(super) lines: LineStats,
    /// Replay suspects found by full re-reads (repair reads): old history
    /// read again, not a new event, so kept out of
    /// `lines.replay_suspect_requests` and of the alarm.
    pub(super) replay_suspect_reread: u64,
    pub(super) cut: bool,
    pub(super) cpu_micros: u64,
    pub(super) wall_micros: u64,
    pub(super) peak_accounted_bytes: usize,
    pub(super) state_bytes: u64,
}

impl SourceStats {
    pub(super) fn first_install_finished(&self) -> bool {
        self.first_install_saved_in_time
            && !self.cut
            && self.scan_errors == 0
            && self.scopes_failed == 0
            && self.files_failed == 0
    }
}

/// A transcript found on disk.
#[derive(Debug, Clone)]
struct Found {
    path: PathBuf,
    identity: (u64, u64),
    size: u64,
    stamp: Stamp,
    /// Birth time, else modification time: orders a scope's reads.
    birth: i64,
    /// Birth time where the file system records one: decides whether a
    /// file with no pin is new.
    born: Option<i64>,
    // Installation boundary, or zero for a new archive requiring an answer.
    history: Option<u64>,
}

impl Found {
    fn compressed(&self) -> bool {
        self.path.extension().is_some_and(|e| e == "zst")
    }

    fn plain(&self) -> String {
        let path = self.path.to_string_lossy();
        path.trim_end_matches(".zst").to_owned()
    }

    fn read_error(&self, stats: &mut SourceStats, error: &std::io::Error) {
        if self.compressed() {
            stats.count("compressed_refused", 1);
            let cause = error
                .get_ref()
                .and_then(|e| e.downcast_ref::<CodexZstCause>());
            if let Some(cause) = cause {
                stats.count(&format!("compressed_{cause}"), 1);
            }
        }
    }

    fn new(path: PathBuf, metadata: &Metadata) -> Self {
        Self {
            path,
            identity: file_identity(metadata),
            size: metadata.len(),
            stamp: stamp(metadata),
            birth: birth_secs(metadata),
            born: born_secs(metadata),
            history: None,
        }
    }
}

/// How a file is read this run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    /// From its checkpoint (or its pin's start).
    Forward,
    /// From its start, replacing its earlier contribution.
    Full,
    /// From its current end, keeping its earlier contribution.
    RestartAtEnd,
}

pub(super) fn index_path(dir: &Path, source: Source) -> PathBuf {
    dir.join(format!("index-{}.json", source.label()))
}

/// A pin keeps the key it was stored under, with its checkpoint: a file whose
/// copy key an earlier key rule spelled differently is found under its pin's
/// key. Only pins whose own copy key has no pin are listed.
fn stored_keys_by_copy_key(index: &Index) -> BTreeMap<String, String> {
    index
        .files
        .iter()
        .filter(|(_, pin)| !pin.path.is_empty())
        .filter_map(|(key, pin)| {
            let copy_key = transcript_copy_key(Path::new(&pin.path));
            (copy_key != *key && !index.files.contains_key(&copy_key))
                .then(|| (copy_key, key.clone()))
        })
        .collect()
}

impl Pin {
    /// This archive was already read or turned down. Only a changed one is opened again.
    fn settled(&self, file: &Found) -> bool {
        self.done && (self.dev, self.ino) == file.identity && self.mtime == file.stamp
    }

    fn settle(&mut self, file: &Found) {
        (self.dev, self.ino) = file.identity;
        self.mtime = file.stamp;
        self.done = true;
    }

    fn blocked(&self) -> bool {
        self.unscoped || self.waiting || self.restart_at_end || self.quarantined
    }

    fn unread_install(&self, created: i64, identity: (u64, u64)) -> bool {
        !self.done
            && !self.blocked()
            && self.head.len == 0
            && self.first_seen == created
            && self.start > 0
            && self.start == self.size
            && (self.dev, self.ino) == identity
    }
}

// Only recent archives can start without a checkpoint.
const ARCHIVE_DAYS: i64 = 30;

/// Files needing work, compressed files a pass may open, and the hashed keys
/// of plain files.
type Walked = (
    BTreeMap<String, Vec<Found>>,
    BTreeMap<String, Found>,
    BTreeSet<u64>,
);

/// Stream directory entries. Unchanged files update their pin in place;
/// only files needing work retain a path/metadata row after the visit.
fn walk(
    roster: Option<&crate::snapshot_roots::confirmed::Scope>,
    source: Source,
    roots: &[PathBuf],
    index: &mut Index,
    today: Day,
    cutoff: Option<Stamp>,
    stats: &mut SourceStats,
) -> Walked {
    fn visit(dir: &Path, callback: &mut impl FnMut(PathBuf, Metadata, bool)) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if metadata.is_dir() {
                visit(&path, callback);
                continue;
            }
            if !metadata.is_file() {
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.ends_with(".jsonl") {
                callback(path, metadata, false);
            } else if name.ends_with(".jsonl.zst") {
                callback(
                    path.with_file_name(name.trim_end_matches(".zst")),
                    metadata,
                    true,
                );
            }
        }
    }
    let stored_keys = stored_keys_by_copy_key(index);
    let mut found: BTreeMap<String, Vec<Found>> = BTreeMap::new();
    let mut archived = BTreeMap::new();
    // Archives no pass opens keep only their hashed key, not their path. Of the
    // archives under one key the last visited stands, whatever its age.
    let mut old = BTreeSet::new();
    let oldest = aggregate::date_of(today - ARCHIVE_DAYS as i32)
        .map(|day| day.midnight().assume_utc().unix_timestamp());
    let mut seen = BTreeSet::new();
    // An ordinary pass offers a file this counter never read, so a lost wake
    // or a restart leaves no gap. An older index keeps the forward-only rule.
    let recent = aggregate::date_of(today - (PERIOD_DAYS - 1))
        .map(|day| (day.midnight().assume_utc().unix_timestamp(), 0))
        .filter(|&(since, _)| {
            index.gate.counting() && index.gate.epoch == 1 && index.created >= since
        });
    let mut callback = |path: PathBuf, metadata: Metadata, compressed: bool| {
        if source == Source::Claude
            && crate::snapshots::claude_transcript_excluded_from_snapshots(&path)
        {
            return;
        }
        let key = transcript_copy_key(&path);
        let key = stored_keys.get(&key).cloned().unwrap_or(key);
        let hash = super::aggregate::stable_hash(key.as_bytes());
        if compressed {
            if oldest.is_some_and(|day| stamp(&metadata).0 < day) && !index.files.contains_key(&key)
            {
                archived.remove(&key);
                old.insert(hash);
            } else {
                old.remove(&hash);
                archived.insert(key, Found::new(path.with_extension("jsonl.zst"), &metadata));
            }
            return;
        }
        if !seen.insert(hash) {
            stats.duplicates += 1;
        }
        let mut history = None;
        if let Some(pin) = index.files.get_mut(&key) {
            let identity = file_identity(&metadata);
            // Check the saved path before an alias can move the install pin.
            let admitted = roster.is_none_or(|r| r.admits_pin(roots, Path::new(&pin.path)));
            if cutoff.is_some() && !admitted && (pin.dev, pin.ino) == identity {
                return;
            }
            pin.last_seen = today;
            let elsewhere = (pin.dev, pin.ino) == identity && pin.path != path.to_string_lossy();
            // A never-read pin keeps its first-seen path while that path still names
            // the file, and for good once it is outside the confirmed folders.
            let stays = elsewhere
                && pin.head.len == 0
                && (!admitted
                    || fs::metadata(&pin.path).is_ok_and(|old| file_identity(&old) == identity));
            if elsewhere && !stays {
                pin.path = path.to_string_lossy().into_owned();
                stats.moved += 1;
            }
            if let Some(since) = cutoff.or(recent.filter(|_| admitted))
                && stamp(&metadata) >= since
                && pin.unread_install(index.created, identity)
                && metadata.len() >= pin.start
            {
                history = Some(pin.start);
            }
            if history.is_none()
                && (pin.dev, pin.ino) == identity
                && metadata.len() == pin.size
                && (stamp(&metadata) == pin.mtime || (pin.unscoped && pin.start == 0))
                && !pin.waiting
                && !pin.restart_at_end
                && (pin.start >= metadata.len() || pin.unscoped || pin.done || pin.quarantined)
            {
                return;
            }
            // The pinned copy wins unless this candidate is larger and
            // still contains the committed prefix (checked below).
            if (pin.dev, pin.ino) != identity
                && pin.path != path.to_string_lossy()
                && admitted
                && Path::new(&pin.path).is_file()
            {
                let larger = metadata.len() > pin.size
                    && File::open(&path)
                        .is_ok_and(|file| prefix_matches(&file, pin.start, pin.head, pin.tail));
                if !larger {
                    return;
                }
                stats.switched += 1;
            }
        }
        let mut file = Found::new(path, &metadata);
        file.history = history;
        found.entry(key).or_default().push(file);
    };
    for root in roots {
        visit(root, &mut callback);
    }
    let old = old.difference(&seen).count();
    if old > 0 {
        stats.archived_unpinned += old as u64;
        stats.count("compressed_not_opened", old);
    }
    (found, archived, seen)
}

/// A pin with no scope is never waiting. A full read an earlier build's
/// install left waiting starts at the end of the file found under its key
/// instead (a missing file keeps its last size), counted as
/// `install_forward_only`; its earlier bytes are never counted. Nothing is
/// written before the run's index save: if that save is lost, the next run
/// retires the pin again at the file's end then.
fn retire_install_backlog(
    index: &mut Index,
    present: &BTreeMap<String, Found>,
    stats: &mut SourceStats,
) {
    for (key, pin) in index
        .files
        .iter_mut()
        .filter(|(_, pin)| pin.waiting && pin.scope.is_none())
    {
        pin.waiting = false;
        match present.get(key) {
            Some(file) => {
                pin.path = file.path.to_string_lossy().into_owned();
                (pin.dev, pin.ino) = file.identity;
                pin.start = file.size;
                pin.size = file.size;
                pin.mtime = file.stamp;
            }
            None => pin.start = pin.start.max(pin.size),
        }
        stats.install_forward_only += 1;
    }
}

#[cfg(test)]
pub(super) fn run_source(
    run: &mut Run,
    source: Source,
    roots: &[PathBuf],
    target: Option<UploadTarget>,
    cutoff: Option<Stamp>,
) -> SourceStats {
    run_with_import(run, source, roots, target, cutoff, cutoff.or(Some((0, 0))))
}

/// Every index, shard, name cache and upload buffer belongs to this source
/// invocation. Allocator relief runs once after the worker process has exited.
fn run_with_import(
    run: &mut Run,
    source: Source,
    roots: &[PathBuf],
    target: Option<UploadTarget>,
    cutoff: Option<Stamp>,
    ready: Option<Stamp>,
) -> SourceStats {
    let _read_window = crate::local_resource_diagnostics::StageWindow::begin_jsonl(
        match source {
            Source::Claude => "claude_code",
            Source::Codex => "codex",
        },
        "context_composition_read",
    );
    let started = Instant::now();
    let cpu_started = thread_cpu_micros();
    // One counter for the whole pass, dropped before its report.
    let meter = crate::start_token_meter::PassMeter::open();
    let mut stats = run_source_inner(run, source, roots, target, cutoff, ready);
    drop(meter);
    finish(&mut stats, started, cpu_started);
    stats
}

/// A copy of the pinned transcript that is larger than the pinned one and
/// still holds the bytes read so far (the session went on in another
/// folder): the largest such copy takes over.
fn larger_copy(copies: &[Found], pinned: usize, pin: &Pin) -> Option<usize> {
    let pinned_size = copies[pinned].size;
    let mut larger: Vec<usize> = (0..copies.len())
        .filter(|index| *index != pinned && copies[*index].size > pinned_size)
        .collect();
    larger.sort_by_key(|index| std::cmp::Reverse(copies[*index].size));
    larger.into_iter().find(|index| {
        File::open(&copies[*index].path)
            .is_ok_and(|file| prefix_matches(&file, pin.start, pin.head, pin.tail))
    })
}

enum Scoping {
    Found(String),
    /// The first lines establish neither a scope nor a deleted folder.
    Unscoped,
    /// The folder could not be resolved now.
    Failed,
}

static OTHER_FOLDERS: LazyLock<String> =
    LazyLock::new(|| crate::context_footprint::sha256_hex(&["composition", "other-folders"]));

/// A deleted folder has only NotFound errors up to a real parent.
/// Check links themselves so a dangling link at any level stops the search.
fn folder_gone(path: &Path) -> bool {
    let path: PathBuf = path.components().collect();
    if !path.is_absolute() {
        return false;
    }
    for folder in path.ancestors() {
        match folder.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Ok(_) => return folder != path && folder.is_dir(),
            Err(_) => return false,
        }
    }
    false
}

/// The scope of a transcript from the folders its first lines name: the
/// first one that exists (resolved once per folder), or a folder that is
/// gone but known (a recorded worktree, or below a repository folder).
/// If all named folders are gone and unknown, use Other folders.
fn find_scope(
    resolver: &mut dyn ScopeResolver,
    index: &mut Index,
    cwds: &[String],
    today: Day,
) -> Scoping {
    for cwd in cwds {
        if Path::new(cwd).is_dir() {
            if let Some(scope) = index.cwd_scopes.get(cwd) {
                return Scoping::Found(scope.clone());
            }
            let Some((scope, info)) = resolver.resolve(Path::new(cwd)) else {
                return Scoping::Failed;
            };
            index.cwd_scopes.insert(cwd.clone(), scope.clone());
            // First sight wins: the saved key never changes.
            index.scope_info.entry(scope.clone()).or_insert(info);
            index.scope_last_pinned.insert(scope.clone(), today);
            return Scoping::Found(scope);
        }
        if let Some(scope) = known_scope(index, cwd) {
            return Scoping::Found(scope);
        }
    }
    // Pin only the transcript. A new session can use a restored folder.
    if !cwds.is_empty() && cwds.iter().all(|cwd| folder_gone(Path::new(cwd))) {
        return Scoping::Found(OTHER_FOLDERS.clone());
    }
    Scoping::Unscoped
}

/// The scope of a folder that no longer exists: an exact entry of the folder
/// map, or the nearest parent entry that is a repository scope.
fn known_scope(index: &Index, cwd: &str) -> Option<String> {
    let path = PathBuf::from(cwd);
    let resolved = resolved_missing(&path);
    for candidate in std::iter::once(path).chain(resolved) {
        for (depth, folder) in candidate.ancestors().enumerate() {
            let Some(scope) = folder.to_str().and_then(|text| index.cwd_scopes.get(text)) else {
                continue;
            };
            let repository = index
                .scope_info
                .get(scope)
                .is_some_and(|info| info.identity.repository_hash.is_some());
            if depth == 0 || repository {
                return Some(scope.clone());
            }
        }
    }
    None
}

/// End of a run: note the scopes pins still name, and drop folder entries
/// nothing needs any more (their scope has no pins, or the folder is gone
/// and no file waits to be scoped).
fn tidy_index(index: &mut Index, today: Day, pending_openings: bool) {
    let Index {
        files,
        cwd_scopes,
        scope_last_pinned,
        ..
    } = index;
    let mut pinned: BTreeSet<&str> = BTreeSet::new();
    let mut waiting_for_scope = false;
    for pin in files.values() {
        match pin.scope.as_deref() {
            Some(scope) => {
                pinned.insert(scope);
            }
            None => {
                waiting_for_scope |=
                    !pin.unscoped && !pin.done && !pin.quarantined && pin.start < pin.size;
            }
        }
    }
    for scope in &pinned {
        scope_last_pinned.insert((*scope).to_string(), today);
    }
    // Deferred openings have no pins yet. Retain cached worktree mappings
    // until they can be scoped, including worktrees deleted before reading.
    if pending_openings {
        return;
    }
    cwd_scopes.retain(|folder, scope| {
        pinned.contains(scope.as_str()) && (waiting_for_scope || Path::new(folder).is_dir())
    });
}

fn finish(stats: &mut SourceStats, started: Instant, cpu_started: Option<u64>) {
    stats.wall_micros = started.elapsed().as_micros() as u64;
    stats.cpu_micros = match (cpu_started, thread_cpu_micros()) {
        (Some(start), Some(end)) => end.saturating_sub(start),
        _ => 0,
    };
}

/// Grant a full read from the budget: read it now or wait. A file larger
/// than the whole day's budget is admitted when its agent has the run's turn
/// (`Run::large_turn`), even after smaller grants; while that admission
/// stands no other positive-size full read is admitted that day, and
/// canceling it (`cancel_grant`) reopens the turn.
pub(super) fn grant(run: &mut Run, stats: &mut SourceStats, source: Source, size: u64) -> Mode {
    if size <= run.repair_left {
        run.repair_left -= size;
        return Mode::Full;
    }
    if size > run.repair_budget && run.large_turn == Some(source) {
        run.large_turn = None;
        run.large_set_aside = Some(run.repair_left);
        run.repair_left = 0;
        return Mode::Full;
    }
    stats.repair_waiting += 1;
    stats.repair_waiting_bytes += size;
    Mode::Forward
}

/// Give back a full read granted `size` bytes that is canceled before it
/// reads. A file larger than the budget gives back its agent's turn and the
/// balance it set aside; once one is admitted, the run gives no other full
/// read back, so the day stays spent.
pub(super) fn cancel_grant(run: &mut Run, source: Source, size: u64) {
    if size > run.repair_budget {
        run.repair_left += run.large_set_aside.take().unwrap_or(0);
        run.large_turn = Some(source);
    } else if run.large_set_aside.is_none() {
        run.repair_left += size;
    }
}

/// Wait only before an opening is first classified. A missing verdict may
/// delay it for less than six hours from birth, never from its last deferral.
/// Once counted, later verdict transitions do not reconcile contributions:
/// the reader moves forward and never rereads history for a verdict change.
fn opening_verdict_pending(
    run: &Run,
    source: Source,
    file: &Found,
    stats: &mut SourceStats,
) -> Option<bool> {
    let now = run.now.unix_timestamp();
    if !file
        .born
        .is_some_and(|born| born <= now && now - born < 6 * 3600)
    {
        return Some(false);
    }
    probe_opening(run, source, file, stats).map(|accepted| !accepted)
}

fn probe_opening(run: &Run, source: Source, file: &Found, stats: &mut SourceStats) -> Option<bool> {
    let (state, bytes) = match new_parse_state_before(source, &file.path, run.deadline) {
        Ok(head) => head,
        Err(error) => {
            file.read_error(stats, &error);
            if error.kind() == std::io::ErrorKind::TimedOut {
                stats.cut = true;
            } else {
                stats.scan_errors += 1;
            }
            return None;
        }
    };
    stats.bytes_head += bytes;
    Some(
        run.start_verdicts
            .lookup(source.label(), &state.session, run.now.unix_timestamp())
            .is_some(),
    )
}

#[cfg(test)]
pub(super) mod tests {
    use std::cell::{Cell, RefCell};
    use std::path::{Path, PathBuf};

    /// [regress] Valid clock readings convert exactly as before the range checks;
    /// negative, out-of-range and overflowing readings are `None`.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn thread_clock_conversion_is_unchanged_for_valid_readings() {
        let valid = [
            (0, 0),
            (0, 999),
            (0, 1_000),
            (1, 999_999_999),
            (12_345, 678_901_234),
            (i64::MAX / 1_000_000, 999_999_999),
        ];
        for (secs, nanos) in valid {
            let before = secs as u64 * 1_000_000 + nanos as u64 / 1_000;
            assert_eq!(
                super::timespec_micros(secs, nanos),
                Some(before),
                "{secs}.{nanos}"
            );
        }
        for (secs, nanos) in [(-1, 0), (0, -1), (0, 1_000_000_000), (i64::MAX, 0)] {
            assert_eq!(super::timespec_micros(secs, nanos), None, "{secs}.{nanos}");
        }
    }

    thread_local! {
        pub(in super::super) static FAIL_SCOPE_ENTRY: Cell<bool> = const { Cell::new(false) };
        static FAIL_SCOPE_COMMIT: Cell<bool> = const { Cell::new(false) };
        static CUT_READ: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
        static FAIL_READ: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
        static CRASH_AFTER: Cell<Option<u64>> = const { Cell::new(None) };
        static AFTER_FIRST_SCOPE: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
        static GROW: RefCell<Option<(PathBuf, Vec<u8>)>> = const { RefCell::new(None) };
    }

    /// Simulate a crash (no pins write) once `commits` scopes committed.
    pub(in super::super) fn set_crash_after(commits: Option<u64>) {
        CRASH_AFTER.with(|cell| cell.set(commits));
    }

    /// Run `change` once, between the first scope's upload and the next scope.
    pub(in super::super) fn set_after_first_scope(change: Box<dyn FnOnce()>) {
        AFTER_FIRST_SCOPE.with(|cell| *cell.borrow_mut() = Some(change));
    }

    pub(super) fn crash_now(committed: u64) -> bool {
        if let Some(change) = AFTER_FIRST_SCOPE.with(|cell| cell.borrow_mut().take()) {
            change();
        }
        CRASH_AFTER.with(|cell| cell.get().is_some_and(|after| committed >= after))
    }

    /// Append `bytes` to `path` once, between discovery and its open.
    pub(in super::super) fn set_grow_before_open(path: &Path, bytes: Vec<u8>) {
        GROW.with(|cell| *cell.borrow_mut() = Some((path.to_path_buf(), bytes)));
    }

    pub(super) fn before_open(path: &Path) {
        let grow = GROW.with(|cell| {
            let mut cell = cell.borrow_mut();
            if cell.as_ref().is_some_and(|(grow, _)| grow == path) {
                cell.take()
            } else {
                None
            }
        });
        if let Some((path, bytes)) = grow {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
            file.write_all(&bytes).unwrap();
        }
    }

    pub(in super::super) fn cut_read(path: &Path) {
        CUT_READ.with(|cell| *cell.borrow_mut() = Some(path.to_path_buf()));
    }

    pub(super) fn read_deadline(path: &Path, deadline: std::time::Instant) -> std::time::Instant {
        if CUT_READ.with(|cell| cell.borrow_mut().take_if(|p| p.as_path() == path).is_some()) {
            std::time::Instant::now()
        } else {
            deadline
        }
    }

    /// Simulate a read error after the lines of `path` were counted.
    pub(in super::super) fn set_fail_read(path: Option<&Path>) {
        FAIL_READ.with(|cell| *cell.borrow_mut() = path.map(Path::to_path_buf));
    }

    pub(super) fn fail_read(path: &Path) -> bool {
        FAIL_READ.with(|cell| cell.borrow().as_deref() == Some(path))
    }

    /// Simulate a crash between the pins write and the scope commit.
    pub(in super::super) fn set_fail_scope_commit(fail: bool) {
        FAIL_SCOPE_COMMIT.with(|cell| cell.set(fail));
    }

    pub(super) fn fail_scope_commit() -> bool {
        FAIL_SCOPE_COMMIT.with(Cell::get)
    }
}
