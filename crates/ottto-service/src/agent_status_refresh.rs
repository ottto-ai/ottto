//! One collection/upload owner per source, independent of transcript scans.
//! Provider adapters still own acquisition budgets and observation timestamps.
use crate::agent_status::{
    claude_next_reset_read_at, collect_agent_status_collection,
    collect_agent_status_collection_reusing, AgentStatusCollection, ClaudeDesktopMetadataCache,
    CodexHomeBinding,
};
use crate::local_resource_diagnostics::StageWindow;
use crate::snapshot_sync;
use crate::snapshots::{PerSource, SnapshotSource};
use crate::{LocalApiError, LocalDaemon};
use ottto_protocol::SourceKind;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use time::{format_description::well_known::Rfc3339, Duration as TimeDuration, OffsetDateTime};

const INTERVAL: Duration = Duration::from_secs(300);
const RETRY_DELAY: Duration = Duration::from_secs(60);
const EVENT_MIN_INTERVAL: Duration = Duration::from_secs(60);
const MANUAL_COALESCE: Duration = Duration::from_secs(1);
/// The timer period after a saved provider reading: the next reading comes
/// one provider interval (5 min) plus its read time later and starts the pass
/// itself, before this timer. Without it the timer wins by the read time and
/// that reading, then too recent to start a pass, waits for the next timer.
const READING_PERIOD: Duration =
    Duration::from_secs(INTERVAL.as_secs() + EVENT_MIN_INTERVAL.as_secs());
/// A saved reading starts a pass only when none started this long ago or
/// sooner: the timer's interval less the whole-second rounding of the
/// reading's own 5-minute schedule. Reading-started passes are thus at most
/// one per 290 s (12.4/h); with several logins due at different times the
/// first reading in that window goes out at once and the others with the next
/// pass, as before.
const READING_MIN_GAP: Duration = Duration::from_secs(INTERVAL.as_secs() - 10);
/// A reset-read pass starts this long after the read falls due, so the
/// binding's own due check (wall clock) has passed by then.
const RESET_READ_MARGIN: Duration = Duration::from_secs(5);
static OWNER: Mutex<Option<Arc<Owner>>> = Mutex::new(None);

struct Owner {
    lanes: PerSource<Arc<StatusLane>>,
}

/// All times are elapsed monotonic durations. A late tick performs one pass,
/// never a catch-up burst. Completion cannot add another five minutes to a
/// normal pass; overruns/failures leave a bounded recovery wait.
#[derive(Default)]
struct StatusSchedule {
    next_due: Duration,
    retry_not_before: Duration,
    last_started: Option<Duration>,
    /// Start of the last pass that uploads, an app's included
    /// ([`StatusSchedule::start_app_pass`]): events keep
    /// [`EVENT_MIN_INTERVAL`] from it.
    last_upload_started: Option<Duration>,
    pending: bool,
    /// A provider reading was saved since the last fresh start
    /// ([`StatusLane::request_after_reading`]): the next start waits
    /// [`READING_PERIOD`], so the reading that follows it lands first.
    follows_reading: bool,
    /// The timer period the last fresh start set; zero before the first.
    last_period: Duration,
}
impl StatusSchedule {
    fn deadline(&self) -> Duration {
        let due = if self.pending {
            self.last_upload_started
                .map(|at| at + EVENT_MIN_INTERVAL)
                .unwrap_or_default()
                .min(self.next_due)
        } else {
            self.next_due
        };
        due.max(self.retry_not_before)
    }
    fn start(&mut self, now: Duration) {
        self.pending = false;
        self.last_started = Some(now);
        self.last_upload_started = Some(now);
        self.last_period = if std::mem::take(&mut self.follows_reading) {
            READING_PERIOD
        } else {
            INTERVAL
        };
        self.next_due = now + self.last_period;
    }
    /// Start a pass that only an app's or CLI's request runs. It collects and
    /// uploads, so it answers a pending event and holds the next one off, but
    /// the timer and the reading gap ([`READING_MIN_GAP`]) keep counting from
    /// the lane's own last pass. An app that asks every 5 minutes would
    /// otherwise leave every saved reading waiting for its next request.
    ///
    /// Returns `follows_reading` and clears it, so that at the end
    /// ([`Self::finish_app_pass`]) it tells a reading saved while the pass ran.
    fn start_app_pass(&mut self, now: Duration) -> bool {
        self.pending = false;
        self.last_upload_started = Some(now);
        std::mem::take(&mut self.follows_reading)
    }
    /// Settle a pass [`Self::start_app_pass`] began at `began`. It may have
    /// collected before a reading saved meanwhile, so that one still gets its
    /// own pass. A failed pass becomes the lane's own last one, so the retry
    /// sends its exact body.
    fn finish_app_pass(&mut self, began: Duration, followed: bool, now: Duration, success: bool) {
        let saved_meanwhile = std::mem::replace(&mut self.follows_reading, followed);
        // A wake meanwhile (`last_started` is gone) restarted the schedule and
        // called the collection stale: a failure leaves both so.
        if !success && self.last_started.is_some() {
            let pending = self.pending;
            self.start(began);
            self.pending = pending;
        }
        self.follows_reading |= saved_meanwhile;
        if success {
            self.pending |= saved_meanwhile && !self.recent(now);
        } else {
            self.finish(now, false);
        }
    }
    /// Whether the lane's own last pass is too recent for a reading to start
    /// one at `now`.
    fn recent(&self, now: Duration) -> bool {
        self.last_started
            .is_some_and(|at| now < at + READING_MIN_GAP)
    }
    /// The timer period of the last fresh start: an automatic caller reuses
    /// its collection that long, so it cannot take the pass a reading is due
    /// to start, and a transport retry keeps that timer.
    fn period(&self) -> Duration {
        self.last_period.max(INTERVAL)
    }
    fn finish(&mut self, now: Duration, success: bool) {
        if self.next_due <= now {
            self.next_due = now + RETRY_DELAY;
        }
        if !success {
            self.retry_not_before = now + RETRY_DELAY;
            self.next_due = self.next_due.min(self.retry_not_before);
        } else {
            self.retry_not_before = Duration::ZERO;
        }
    }
}
#[derive(Default)]
struct LaneState {
    schedule: StatusSchedule,
    started: bool,
    running: bool,
    collecting: bool,
    collection_failed: bool,
    manual: bool,
    /// Start of the last saved-only pass an app's request ran
    /// ([`StatusLane::app_passes_saved_only`]); the schedule ignores it.
    last_app_pass: Option<Duration>,
    /// The lane ran its first provider-reading pass since daemon start.
    /// Unlike `schedule.last_started`, a wake never clears it.
    startup_pass_ran: bool,
    stopped: bool,
    generation: u64,
    collection: Option<Arc<AgentStatusCollection>>,
    /// The account the last collection started for
    /// ([`crate::account_nicknames::account_epoch`]).
    read_for: Option<u64>,
}
impl LaneState {
    /// Whether the last collection is `account`'s: only then is it served
    /// again or its upload retried.
    fn is_for(&self, account: Option<u64>) -> bool {
        account.is_some() && self.read_for == account
    }
    /// Whether a caller at `now` is served the last collection instead of
    /// waiting for a pass: an automatic caller for the timer's period, a
    /// manual one for [`MANUAL_COALESCE`].
    fn serves_cached(&self, now: Duration, manual: bool) -> bool {
        let age = self
            .schedule
            .last_upload_started
            .max(self.last_app_pass)
            .map(|at| now.saturating_sub(at));
        let window = if manual {
            MANUAL_COALESCE
        } else {
            self.schedule.period()
        };
        !self.collecting
            && !self.collection_failed
            && (self.running && !manual || age.is_some_and(|age| age < window))
    }
}
struct StatusLane {
    origin: Instant,
    /// Claude: a pass an app's request starts serves stored provider readings
    /// and uploads nothing. Provider reads come from the lane's own passes,
    /// which run only while the source is enabled.
    app_passes_saved_only: bool,
    state: Mutex<LaneState>,
    changed: Condvar,
    /// Shared by the lane's full and saved-only passes, which never overlap;
    /// only the collector locks it.
    desktop_metadata: Mutex<ClaudeDesktopMetadataCache>,
    /// The account of this lane alone: tests run beside others that change it.
    #[cfg(test)]
    test_account: std::sync::atomic::AtomicU64,
}
impl StatusLane {
    fn new() -> Self {
        Self {
            origin: Instant::now(),
            app_passes_saved_only: false,
            state: Mutex::new(LaneState::default()),
            changed: Condvar::new(),
            desktop_metadata: Mutex::default(),
            #[cfg(test)]
            test_account: Default::default(),
        }
    }
    fn account(&self) -> Option<u64> {
        #[cfg(test)]
        {
            Some(self.test_account.load(std::sync::atomic::Ordering::SeqCst))
        }
        #[cfg(not(test))]
        {
            crate::account_nicknames::account_epoch()
        }
    }
    fn for_source(source: &SourceKind) -> Self {
        Self {
            app_passes_saved_only: *source == SourceKind::ClaudeCode,
            ..Self::new()
        }
    }
    // Workers cannot acquire or publish until every source has spawned.
    fn wait_started(&self) -> bool {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = self
            .changed
            .wait_while(state, |state| !state.started && !state.stopped)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        !state.stopped
    }
    fn request(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state.stopped {
            state.schedule.pending = true;
            self.changed.notify_all();
        }
    }
    /// A provider reading was saved: start a pass for it unless one of the
    /// lane's own started within [`READING_MIN_GAP`] or is running, or an
    /// upload retry is waiting (it sends its exact body). A running app's pass
    /// comes first. Either way the next fresh start waits [`READING_PERIOD`],
    /// so the following reading starts its own pass.
    /// Wakes the worker only when this sets `pending`, so a disabled lane's
    /// grant recheck is not postponed by every reading.
    fn request_after_reading(&self, now: Duration) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.stopped {
            return;
        }
        let running = state.running;
        let schedule = &mut state.schedule;
        schedule.follows_reading = true;
        if !schedule.recent(now)
            && !running
            && schedule.retry_not_before == Duration::ZERO
            && !schedule.pending
        {
            schedule.pending = true;
            self.changed.notify_all();
        }
    }
    fn request_now(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state.stopped {
            // An active collection may have read the old registry. Keep one
            // trailing pass rather than sharing that collection.
            state.manual = true;
            self.changed.notify_all();
        }
    }
    fn wake_if_stale(&self, now: Duration, wall_now: OffsetDateTime) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.stopped {
            return;
        }
        let period = state.schedule.period();
        let stale = state
            .collection
            .as_ref()
            .and_then(|collection| {
                OffsetDateTime::parse(&collection.source_health_snapshot.captured_at, &Rfc3339).ok()
            })
            .map_or(true, |captured| {
                wall_now - captured >= TimeDuration::seconds(period.as_secs() as i64)
            });
        if stale {
            // macOS monotonic clocks can pause during suspend. Use the real
            // collection clock only to detect overdue work; never rewrite it.
            state.schedule.next_due = now;
            state.schedule.last_started = None;
            state.schedule.last_upload_started = None;
            state.schedule.pending = true;
            self.changed.notify_all();
        }
    }
    /// Bring the next pass forward to a Claude reset read due `due_in` from
    /// `now`, when that is sooner than the regular interval. Callers pass only
    /// a read still ahead, so an unread reset never turns into back-to-back
    /// passes; failure delays still apply through `deadline`.
    fn run_by(&self, now: Duration, due_in: Duration) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let at = now + due_in + RESET_READ_MARGIN;
        if at < state.schedule.next_due {
            state.schedule.next_due = at;
        }
    }
    fn stop(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.stopped = true;
        self.changed.notify_all();
    }
    /// A pure peek: never wait for a pass, notify a worker, or acquire evidence.
    fn cached(&self) -> Option<Arc<AgentStatusCollection>> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.stopped {
            None
        } else {
            state.collection.clone()
        }
    }
    fn collection(&self, manual: bool) -> Result<Arc<AgentStatusCollection>, LocalApiError> {
        self.collection_at(self.origin.elapsed(), manual)
    }
    fn collection_at(
        &self,
        now: Duration,
        manual: bool,
    ) -> Result<Arc<AgentStatusCollection>, LocalApiError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.stopped {
            return Err(LocalApiError::LocalOperationFailed(
                "agent status refresh stopped".into(),
            ));
        }
        // Automatic scans must not promote a failed scheduled acquisition to
        // a manual refresh that bypasses its failure delay. An explicit manual
        // caller can still request recovery, and callers share an active pass.
        if !manual
            && state.collection_failed
            && !state.collecting
            && now < state.schedule.retry_not_before
        {
            return Err(LocalApiError::LocalOperationFailed(
                "agent status acquisition failed".into(),
            ));
        }
        let account = self.account();
        if state.is_for(account) && state.serves_cached(now, manual) {
            if let Some(collection) = &state.collection {
                return Ok(collection.clone());
            }
        }
        // Concurrent callers share the in-flight collection. No new thread,
        // unbounded request queue or independent uploader is created. One that
        // started for another account is not shared: wait for the next.
        let shared = state.collecting && state.read_for == account;
        let wanted = state.generation + if state.collecting && !shared { 2 } else { 1 };
        if !shared {
            state.manual = true;
            self.changed.notify_all();
        }
        while !state.stopped && state.generation < wanted {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        if state.stopped {
            return Err(LocalApiError::LocalOperationFailed(
                "agent status refresh stopped".into(),
            ));
        }
        if state.collection_failed {
            return Err(LocalApiError::LocalOperationFailed(
                "agent status acquisition failed".into(),
            ));
        }
        Ok(state.collection.as_ref().unwrap().clone())
    }
    /// Production worker and deterministic tests execute this same ownership
    /// boundary. Collection results are visible before the bounded HTTP upload.
    fn pass(
        &self,
        now: Duration,
        automatic_enabled: bool,
        collect: impl FnOnce() -> AgentStatusCollection,
        publish: impl FnOnce(&AgentStatusCollection) -> bool,
        finished_at: impl FnOnce() -> Duration,
    ) -> bool {
        let (reused, app_only, app_upload, first_pass) = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let due = automatic_enabled && state.schedule.deadline() <= now;
            if state.stopped || state.running || !(state.manual || due) {
                return false;
            }
            // Only an app's request: saved readings, and the timer keeps its
            // time. A request that meets a due pass is that pass.
            let app_only = self.app_passes_saved_only && !due;
            // Any other app's request uploads and keeps the timer too, unless
            // it stands in for a waiting retry or the lane has no pass of its
            // own to count from.
            let keeps_timer = !app_only
                && !due
                && state.schedule.retry_not_before == Duration::ZERO
                && state.schedule.last_started.is_some();
            let mut followed = false;
            // Transport retries reuse the exact collected body until the next
            // normal acquisition. A lost response cannot multiply provider
            // reads or change observed_at/captured_at on the retried body.
            let account = self.account();
            let reuse = state.is_for(account)
                && !state.collection_failed
                && !state.manual
                && !state.schedule.pending
                && state.schedule.retry_not_before != Duration::ZERO
                && state
                    .schedule
                    .last_started
                    .is_some_and(|at| now < at + INTERVAL);
            let reused = if reuse {
                state.collection.clone()
            } else {
                None
            };
            state.manual = false;
            state.running = true;
            state.collecting = reused.is_none();
            if reused.is_none() {
                state.read_for = account;
            }
            let first_pass = !app_only && !state.startup_pass_ran;
            state.startup_pass_ran |= first_pass;
            if app_only {
                state.last_app_pass = Some(now);
            } else if keeps_timer {
                followed = state.schedule.start_app_pass(now);
            } else if reused.is_none() {
                state.schedule.start(now);
            } else {
                state.schedule.next_due =
                    state.schedule.last_started.unwrap() + state.schedule.period();
                state.schedule.retry_not_before = Duration::ZERO;
            }
            (
                reused,
                app_only,
                keeps_timer.then_some(followed),
                first_pass,
            )
        };
        let settle =
            |schedule: &mut StatusSchedule, finished: Duration, success: bool| match app_upload {
                Some(followed) => schedule.finish_app_pass(now, followed, finished, success),
                None => schedule.finish(finished, success),
            };
        let _stage = StageWindow::begin("unknown", "offpass_agent_status");
        let collection = if let Some(collection) = reused {
            collection
        } else {
            let started_at = u64::try_from(OffsetDateTime::now_utc().unix_timestamp()).unwrap_or(0);
            let collect = || {
                let collect =
                    || crate::agent_status::with_claude_pass(app_only, started_at, collect);
                // The provider calls of the first pass after daemon start
                // are its startup burst, not its steady cadence.
                if first_pass {
                    crate::provider_calls::with_trigger(
                        crate::provider_calls::Trigger::Startup,
                        collect,
                    )
                } else {
                    collect()
                }
            };
            let collection = match catch_unwind(AssertUnwindSafe(collect)) {
                Ok(collection) => Arc::new(collection),
                Err(_) => {
                    let mut state = self
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    state.running = false;
                    state.collecting = false;
                    state.collection_failed = true;
                    // Release this acquisition's waiters without replacing or
                    // re-dating the last good collection. The existing worker
                    // reacquires after the ordinary failure delay.
                    state.generation += 1;
                    if !app_only {
                        settle(&mut state.schedule, finished_at(), false);
                    }
                    self.changed.notify_all();
                    eprintln!("agent status acquisition panicked; retry deferred");
                    return true;
                }
            };
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.collection = Some(collection.clone());
            state.collection_failed = false;
            state.generation += 1;
            state.collecting = false;
            if app_only {
                // Served to the app; the lane's own passes upload.
                state.running = false;
                self.changed.notify_all();
                return true;
            }
            self.changed.notify_all();
            collection
        };
        let stopped = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stopped;
        // A publication unwind has the same uncertain outcome as a lost
        // response: retain this exact body and use the existing transport retry.
        let success =
            !stopped && catch_unwind(AssertUnwindSafe(|| publish(&collection))).unwrap_or(false);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.running = false;
        settle(&mut state.schedule, finished_at(), success);
        self.changed.notify_all();
        true
    }
}
fn index(source: &SourceKind) -> usize {
    snapshot_sync::snapshot_source_of_kind(source).slot()
}

pub fn start(daemon: LocalDaemon) -> anyhow::Result<()> {
    start_with(&OWNER, |lane, source| {
        let daemon = daemon.clone();
        std::thread::Builder::new()
            .name(format!("ottto-status-{}", index(&source)))
            .spawn(move || run(lane, source, daemon))
    })
}
fn start_with(
    slot: &Mutex<Option<Arc<Owner>>>,
    mut spawn: impl FnMut(Arc<StatusLane>, SourceKind) -> std::io::Result<std::thread::JoinHandle<()>>,
) -> anyhow::Result<()> {
    // Serialize concurrent startup and publish only a fully started owner.
    // A failed attempt leaves standalone callers and a later start available.
    let mut installed = slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if installed.is_some() {
        return Ok(());
    }
    let owner = Arc::new(Owner {
        lanes: SnapshotSource::ALL
            .map(snapshot_sync::source_kind)
            .map(|source| Arc::new(StatusLane::for_source(&source))),
    });
    let mut workers = Vec::new();
    for source in SnapshotSource::ALL.map(snapshot_sync::source_kind) {
        let lane = owner.lanes[index(&source)].clone();
        match spawn(lane, source) {
            Ok(worker) => workers.push(worker),
            Err(error) => {
                for lane in &owner.lanes {
                    lane.stop();
                }
                // Started threads are still at their startup gate. Reap them
                // before permitting a retry to create any replacement worker.
                for worker in workers {
                    let _ = worker.join();
                }
                return Err(error.into());
            }
        }
    }
    *installed = Some(owner.clone());
    for lane in &owner.lanes {
        let mut state = lane
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.started = true;
        lane.changed.notify_all();
    }
    Ok(())
}
fn owner() -> Option<Arc<Owner>> {
    OWNER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

fn run(lane: Arc<StatusLane>, source: SourceKind, daemon: LocalDaemon) {
    if !lane.wait_started() {
        return;
    }
    // Of the last collected status: a retry sends that one again.
    let left_out = std::cell::Cell::new((0, 0));
    loop {
        // Re-read ordinary device grants and the source pause each pass; a
        // disabled or paused source is not polled automatically, Claude's
        // quota schedule included. Manual diagnostics retain their old behavior.
        let enabled = crate::snapshot_sync::agent_status_source_enabled(&source);
        let began = Instant::now();
        // Taken before the lane's own look, so a change between the two sends
        // nothing.
        let account = crate::account_nicknames::account_epoch();
        lane.pass(lane.origin.elapsed(), enabled,
            || {
                // A collection that panicked may have left counts behind.
                let _ = crate::agent_status::take_plan_readings_left_out();
                let captured = OffsetDateTime::now_utc();
                let collection = collect_agent_status_collection_reusing(&source,
                    captured.format(&Rfc3339).unwrap_or_default(),
                    (captured + TimeDuration::minutes(15)).format(&Rfc3339).unwrap_or_default(),
                    &mut lane.desktop_metadata.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
                left_out.set(crate::agent_status::take_plan_readings_left_out());
                let _ = daemon.record_agent_status_health(collection.source_health_snapshot.clone());
                collection
            },
            |collection| {
                if !enabled {
                    return true;
                }
                let result = crate::snapshot_sync::upload_agent_status_snapshots(&collection.snapshots, account);
                let (outcome, keeps_time) = crate::snapshot_sync::status_round_outcome(&result);
                let (left_out, with_account) = left_out.get();
                eprintln!("agent status refresh: source={source:?} outcome={outcome} duration_ms={} snapshots={} \
                     plan_readings_left_out={left_out} plan_readings_left_out_with_account={with_account}",
                    began.elapsed().as_millis(), collection.snapshots.len());
                if let (Err(error), false) = (&result, keeps_time) {
                    eprintln!("agent status refresh skipped: {}", crate::snapshot_sync::safe_error(error));
                }
                keeps_time
            }, || lane.origin.elapsed());
        if source == SourceKind::ClaudeCode {
            let collection = lane
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .collection
                .clone();
            if let Some(due_in) = collection.as_deref().and_then(|collection| {
                let now = u64::try_from(OffsetDateTime::now_utc().unix_timestamp()).ok()?;
                Some(claude_next_reset_read_at(collection, now)? - now)
            }) {
                lane.run_by(lane.origin.elapsed(), Duration::from_secs(due_in));
            }
        }
        let mut state = lane
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if state.stopped {
                return;
            }
            if state.manual {
                break;
            }
            // Recheck grants at most once a minute while unavailable. The wait
            // is interruptible by manual refresh, wake, registry changes, stop.
            let wait = if enabled {
                state
                    .schedule
                    .deadline()
                    .saturating_sub(lane.origin.elapsed())
            } else {
                RETRY_DELAY
            };
            if wait.is_zero() {
                break;
            }
            let (next, timeout) = lane
                .changed
                .wait_timeout(state, wait)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state = next;
            if timeout.timed_out() {
                break;
            }
        }
    }
}
/// Process memory only. In particular, do not call `collection`: its no-owner
/// path acquires from disk, and a running owner may schedule a manual pass.
pub(crate) fn cached(source: Option<&SourceKind>) -> Vec<ottto_protocol::AgentStatusSnapshot> {
    cached_from_owner(owner().as_deref(), source)
}

fn cached_from_owner(
    owner: Option<&Owner>,
    source: Option<&SourceKind>,
) -> Vec<ottto_protocol::AgentStatusSnapshot> {
    let Some(owner) = owner else {
        return Vec::new();
    };
    SnapshotSource::ALL
        .map(snapshot_sync::source_kind)
        .iter()
        .filter(|candidate| source.map_or(true, |source| source == *candidate))
        .filter_map(|source| owner.lanes[index(source)].cached())
        .flat_map(|collection| collection.snapshots.clone())
        .map(crate::agent_status::withheld_limits_filter())
        .collect::<Vec<_>>()
}

/// Use the existing scan's full collection (including all account/home bindings)
/// without starting an additional acquisition path. Standalone native callers
/// without daemon workers keep their original, upload-free collection behavior.
pub(crate) fn collection(
    source: &SourceKind,
    captured_at: String,
    expires_at: String,
    manual: bool,
) -> Result<Arc<AgentStatusCollection>, LocalApiError> {
    #[cfg(test)]
    if let Some(collection) = SCOPED_COLLECTION.with(|slot| slot.borrow().clone()) {
        return Ok(collection);
    }
    if manual && *source == SourceKind::Pi {
        crate::command_env::provider_env_with_refresh(true);
    }
    match owner() {
        Some(owner) => owner.lanes[index(source)].collection(manual),
        None => Ok(Arc::new(collect_agent_status_collection(
            source,
            captured_at,
            expires_at,
        ))),
    }
    .map(crate::agent_status::collection_without_withheld_limits)
}
/// The setup scan's status row for `source`: the row the upload selected for
/// the default login in the lane's collection (warm, shared in flight, or one
/// pass of the existing owner), redacted for the backend. An acquisition error,
/// no selected row or an account change during the read omits it; cached data
/// keeps its own timestamps.
pub(crate) fn setup_snapshot(
    source: &SourceKind,
    captured_at: String,
    expires_at: String,
) -> Option<ottto_protocol::AgentStatusSnapshot> {
    let account = crate::account_nicknames::account_epoch()?;
    setup_snapshot_of(collection(source, captured_at, expires_at, false))
        .filter(|_| crate::account_nicknames::account_epoch() == Some(account))
}

fn setup_snapshot_of(
    collection: Result<Arc<AgentStatusCollection>, LocalApiError>,
) -> Option<ottto_protocol::AgentStatusSnapshot> {
    crate::snapshot_sync::backend_agent_status_rows(std::slice::from_ref(
        collection.ok()?.setup_snapshot()?,
    ))
    .pop()
}

/// A footprint may consult the last collection but never wake the owner.
pub(crate) fn cached_codex_collection() -> Option<Arc<AgentStatusCollection>> {
    owner()?.lanes[index(&SourceKind::Codex)].cached()
}

/// Revalidate the existing local auth-file witness immediately before binding
/// scanned sessions. A cached provider reading cannot attest a later login.
/// Missing/changed witnesses withhold new ownership; persisted session ownership
/// remains with ScanIndex. No provider read or parser change is involved.
pub(crate) fn current_codex_home_bindings(
    collection: &AgentStatusCollection,
) -> Vec<CodexHomeBinding> {
    collection
        .codex_home_bindings
        .iter()
        .filter(|binding| {
            std::fs::metadata(binding.home.join("auth.json"))
                .and_then(|metadata| metadata.modified())
                .is_ok_and(|at| at == binding.auth_modified_at)
        })
        .map(|binding| CodexHomeBinding {
            home: binding.home.clone(),
            account_identifier_hash: binding.account_identifier_hash.clone(),
            workspace_identifier_hash: binding.workspace_identifier_hash.clone(),
            auth_modified_at: binding.auth_modified_at,
        })
        .collect()
}

/// Preserve exact session and lineage evidence in the status input while
/// withholding only a current-login fallback whose home witness changed.
pub(crate) fn status_for_reconciliation(
    status: &ottto_protocol::AgentStatusSnapshot,
    current_homes: &[CodexHomeBinding],
    login_changed: bool,
) -> ottto_protocol::AgentStatusSnapshot {
    let mut status = status.clone();
    let still_current = status.account.as_ref().is_some_and(|account| {
        current_homes.iter().any(|home| {
            account.account_identifier_hash.as_deref()
                == Some(home.account_identifier_hash.as_str())
                && account.organization_identifier_hash.as_deref()
                    == Some(home.workspace_identifier_hash.as_str())
        })
    });
    if login_changed && !still_current {
        status.account = None;
    }
    status
}

pub(crate) fn active() -> bool {
    owner().is_some()
}

#[cfg(test)]
thread_local! {
    static TEST_REQUESTS_NOW: std::cell::RefCell<Option<Vec<SourceKind>>> =
        const { std::cell::RefCell::new(None) };
}

/// Record this thread's `request_now` sources instead of reaching the owner.
#[cfg(test)]
pub(crate) fn with_test_requests_now<T>(run: impl FnOnce() -> T) -> (T, Vec<SourceKind>) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_REQUESTS_NOW.with(|slot| *slot.borrow_mut() = None);
        }
    }
    TEST_REQUESTS_NOW.with(|slot| *slot.borrow_mut() = Some(Vec::new()));
    let _reset = Reset;
    let value = run();
    let requested = TEST_REQUESTS_NOW.with(|slot| slot.borrow_mut().take().unwrap_or_default());
    (value, requested)
}

#[cfg(test)]
thread_local! {
    static SCOPED_COLLECTION: std::cell::RefCell<Option<Arc<AgentStatusCollection>>> =
        const { std::cell::RefCell::new(None) };
}

/// Scoped input for an isolated, synchronous snapshot cycle. Serve never installs
/// it. Keep the production owner/provider fallback below `collection` unchanged.
#[cfg(test)]
pub(crate) fn with_collection<T>(collection: AgentStatusCollection, run: impl FnOnce() -> T) -> T {
    struct Reset(Option<Arc<AgentStatusCollection>>);
    impl Drop for Reset {
        fn drop(&mut self) {
            SCOPED_COLLECTION.with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }
    let _reset = Reset(SCOPED_COLLECTION.with(|slot| slot.replace(Some(Arc::new(collection)))));
    run()
}

#[cfg(test)]
pub(crate) fn with_test_collection<T>(
    collection: AgentStatusCollection,
    run: impl FnOnce() -> T,
) -> T {
    with_collection(collection, run)
}
pub fn request(source: &SourceKind) {
    if let Some(owner) = owner() {
        owner.lanes[index(source)].request();
    }
}
#[cfg(test)]
thread_local! {
    static TEST_READING_REQUESTS: std::cell::RefCell<Option<Vec<SourceKind>>> =
        const { std::cell::RefCell::new(None) };
}
/// Record this thread's `request_after_reading` sources instead of reaching
/// the owner.
#[cfg(test)]
pub(crate) fn with_test_reading_requests<T>(run: impl FnOnce() -> T) -> (T, Vec<SourceKind>) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_READING_REQUESTS.with(|slot| *slot.borrow_mut() = None);
        }
    }
    TEST_READING_REQUESTS.with(|slot| *slot.borrow_mut() = Some(Vec::new()));
    let _reset = Reset;
    let value = run();
    let requested = TEST_READING_REQUESTS.with(|slot| slot.borrow_mut().take().unwrap_or_default());
    (value, requested)
}
/// A provider reading of `source` was saved: upload it now when the lane's
/// budget allows ([`StatusLane::request_after_reading`]).
pub(crate) fn request_after_reading(source: &SourceKind) {
    #[cfg(test)]
    if TEST_READING_REQUESTS.with(|slot| {
        slot.borrow_mut()
            .as_mut()
            .map(|requests| requests.push(source.clone()))
            .is_some()
    }) {
        return;
    }
    if let Some(owner) = owner() {
        let lane = &owner.lanes[index(source)];
        lane.request_after_reading(lane.origin.elapsed());
    }
}
/// Request a fresh pass without waiting for collection or the event gap.
pub fn request_now(source: &SourceKind) {
    #[cfg(test)]
    if TEST_REQUESTS_NOW.with(|slot| {
        slot.borrow_mut()
            .as_mut()
            .map(|requests| requests.push(source.clone()))
            .is_some()
    }) {
        return;
    }
    if let Some(owner) = owner() {
        owner.lanes[index(source)].request_now();
    }
}
pub fn request_all() {
    if let Some(owner) = owner() {
        for lane in &owner.lanes {
            lane.wake_if_stale(lane.origin.elapsed(), OffsetDateTime::now_utc());
        }
    }
}
pub(crate) fn stop() {
    if let Some(owner) = owner() {
        for lane in &owner.lanes {
            lane.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ottto_protocol::{AgentStatusCollectionMethod, AgentStatusSnapshot, AgentStatusState};
    use std::sync::mpsc;

    pub(super) fn specimen(source: SourceKind) -> AgentStatusCollection {
        let snapshot = AgentStatusSnapshot {
            source,
            status: AgentStatusState::Available,
            collection_method: AgentStatusCollectionMethod::ManualFallback,
            captured_at: "2026-10-05T00:00:00Z".into(),
            expires_at: "2026-10-05T00:15:00Z".into(),
            account: None,
            model: None,
            quota_windows: Vec::new(),
            credit_balances: Vec::new(),
            context: None,
            capabilities: Vec::new(),
            plan_observations: Vec::new(),
            diagnostics: Vec::new(),
            runtime_defaults: None,
        };
        AgentStatusCollection {
            codex_status_counts: None,
            snapshots: vec![snapshot.clone()],
            source_health_snapshot: snapshot,
            codex_scan_homes: Vec::new(),
            codex_home_bindings: Vec::new(),
            setup_snapshot_index: Some(0),
        }
    }
    fn seconds(n: u64) -> Duration {
        Duration::from_secs(n)
    }
    fn pass(lane: &StatusLane, at: u64, end: u64, success: bool) -> bool {
        lane.pass(
            seconds(at),
            true,
            || specimen(SourceKind::Codex),
            |_| success,
            || seconds(end),
        )
    }
    #[test]
    fn app_absent_twenty_minute_scan_does_not_delay_status() {
        // Hold the actual lock used by sync_once for the entire fake-clock
        // twenty-minute window. The production lane pass never needs it.
        let _scan = crate::snapshot_sync::status_test_scan_lock();
        let lane = StatusLane::new();
        let mut starts = Vec::new();
        for now in 0..=1200 {
            if pass(&lane, now, now + 7, true) {
                starts.push(now);
            }
        }
        assert_eq!(starts, vec![0, 300, 600, 900, 1200]);
        assert_eq!(lane.state.lock().unwrap().generation, 5);
        assert_eq!(lane.state.lock().unwrap().schedule.next_due, seconds(1500));
    }
    /// Claude: a pass only an app's request starts serves stored readings
    /// (no provider call), uploads nothing and leaves the timer alone, so
    /// the daemon's own 5-min passes, which may read the provider, keep
    /// their time however often the app asks.
    #[test]
    fn claude_app_passes_serve_stored_readings_and_keep_the_timer() {
        let lane = StatusLane::for_source(&SourceKind::ClaudeCode);
        let uploads = std::cell::Cell::new(0);
        let run = |at: u64, saved_only: bool| {
            lane.pass(
                seconds(at),
                true,
                || {
                    assert_eq!(
                        crate::agent_status::claude_pass_saved_only(),
                        saved_only,
                        "pass at {at}"
                    );
                    specimen(SourceKind::ClaudeCode)
                },
                |_| {
                    uploads.set(uploads.get() + 1);
                    true
                },
                || seconds(at + 2),
            )
        };
        assert!(run(0, false));
        assert_eq!(uploads.get(), 1);
        for at in [120, 250, 299] {
            lane.state.lock().unwrap().manual = true;
            assert!(run(at, true));
        }
        assert_eq!(uploads.get(), 1, "app passes upload nothing");
        assert_eq!(lane.state.lock().unwrap().schedule.next_due, seconds(300));
        assert_eq!(lane.state.lock().unwrap().generation, 4);
        assert!(!crate::agent_status::claude_pass_saved_only());
        // The timer pass reads; an app request that meets it is that pass.
        lane.state.lock().unwrap().manual = true;
        assert!(run(300, false));
        assert_eq!(uploads.get(), 2);
        assert_eq!(lane.state.lock().unwrap().schedule.next_due, seconds(600));
        // An app request right after a pass shares it.
        let shared = lane.collection_at(seconds(300), true).unwrap();
        assert_eq!(lane.state.lock().unwrap().generation, 5);
        drop(shared);
    }
    fn app_pass(lane: &StatusLane, at: u64, end: u64, success: bool) -> bool {
        lane.state.lock().unwrap().manual = true;
        pass(lane, at, end, success)
    }
    /// Codex and Pi: a pass only an app's request starts uploads and leaves
    /// the timer and the reading gap alone, but an event still keeps 60 s from
    /// it. A person's request does not wait for that gap.
    #[test]
    fn app_passes_upload_keep_the_timer_and_hold_events_off() {
        for source in [SourceKind::Codex, SourceKind::Pi] {
            let lane = StatusLane::for_source(&source);
            assert!(pass(&lane, 0, 2, true));
            let uploads = std::cell::Cell::new(0);
            lane.state.lock().unwrap().manual = true;
            assert!(lane.pass(
                seconds(120),
                true,
                || specimen(source.clone()),
                |_| {
                    uploads.set(uploads.get() + 1);
                    true
                },
                || seconds(122),
            ));
            assert_eq!(uploads.get(), 1);
            assert_eq!(lane.state.lock().unwrap().schedule.next_due, seconds(300));
            lane.request();
            assert!(!pass(&lane, 179, 179, true), "event right after an upload");
            assert!(app_pass(&lane, 179, 180, true), "a person's request");
            assert!(!pass(&lane, 299, 299, true), "that pass answered the event");
            assert!(pass(&lane, 300, 301, true));
        }
    }
    /// A reading saved after or during an app's pass gets its own pass 60 s
    /// after that upload: the app's pass may have collected before the save.
    #[test]
    fn a_reading_near_an_app_pass_still_gets_its_own_pass() {
        for during in [false, true] {
            let lane = StatusLane::new();
            lane.request_after_reading(seconds(0));
            assert!(pass(&lane, 0, 1, true)); // The timer is at 360.
            lane.state.lock().unwrap().manual = true;
            assert!(lane.pass(
                seconds(295),
                true,
                || specimen(SourceKind::Codex),
                |_| {
                    if during {
                        lane.request_after_reading(seconds(296));
                    }
                    true
                },
                || seconds(297),
            ));
            if !during {
                lane.request_after_reading(seconds(298));
            }
            assert!(!pass(&lane, 354, 354, true));
            assert!(pass(&lane, 355, 356, true));
            assert_eq!(lane.state.lock().unwrap().schedule.next_due, seconds(715));
        }
    }
    /// A failed app upload is resent with its exact body, as a timer pass's
    /// is, and an app's request while that retry waits collects afresh and
    /// restarts the timer, as before.
    #[test]
    fn a_failed_app_upload_retries_its_exact_body() {
        let lane = StatusLane::new();
        assert!(pass(&lane, 0, 1, true));
        assert!(app_pass(&lane, 250, 252, false));
        let original = lane.state.lock().unwrap().collection.clone().unwrap();
        assert!(!pass(&lane, 311, 311, true));
        let sent = std::cell::Cell::new(false);
        assert!(lane.pass(
            seconds(312),
            true,
            || panic!("a retry must reuse its body"),
            |collection| {
                sent.set(std::ptr::eq(collection, &*original));
                false
            },
            || seconds(313),
        ));
        assert!(sent.get(), "the retry sent the kept body");
        assert_eq!(lane.state.lock().unwrap().generation, 2);
        assert!(app_pass(&lane, 320, 321, true));
        let state = lane.state.lock().unwrap();
        assert_eq!(state.generation, 3);
        assert_eq!(state.schedule.retry_not_before, Duration::ZERO);
        assert_eq!(state.schedule.next_due, seconds(620));
    }
    /// A failed app upload counts its timer from its start, 5 minutes, even
    /// when a reading was saved while it ran: that reading keeps the longer
    /// timer for the next fresh pass, which uploads it.
    #[test]
    fn a_reading_saved_during_a_failed_app_upload_is_not_put_off() {
        let lane = StatusLane::new();
        assert!(pass(&lane, 0, 1, true));
        lane.state.lock().unwrap().manual = true;
        assert!(lane.pass(
            seconds(290),
            true,
            || specimen(SourceKind::Codex),
            |_| {
                lane.request_after_reading(seconds(291));
                false
            },
            || seconds(292),
        ));
        assert!(lane.pass(
            seconds(352),
            true,
            || panic!("a retry must reuse its body"),
            |_| true,
            || seconds(353),
        ));
        assert_eq!(lane.state.lock().unwrap().schedule.next_due, seconds(590));
        assert!(!pass(&lane, 589, 589, true));
        assert!(pass(&lane, 590, 591, true));
        assert_eq!(lane.state.lock().unwrap().schedule.next_due, seconds(950));
    }
    /// A wake check that finds the collection stale while an app's upload runs
    /// still holds when that upload fails: automatic callers are not served
    /// it, and the retry collects afresh.
    #[test]
    fn a_wake_during_a_failed_app_upload_still_collects_afresh() {
        let lane = StatusLane::new();
        assert!(pass(&lane, 0, 1, true));
        lane.state.lock().unwrap().manual = true;
        assert!(lane.pass(
            seconds(100),
            true,
            || specimen(SourceKind::Codex),
            |_| {
                let wall = OffsetDateTime::parse("2026-10-05T01:00:00Z", &Rfc3339).unwrap();
                lane.wake_if_stale(seconds(101), wall);
                false
            },
            || seconds(102),
        ));
        assert!(!lane
            .state
            .lock()
            .unwrap()
            .serves_cached(seconds(103), false));
        assert!(!pass(&lane, 161, 161, true));
        assert!(pass(&lane, 162, 163, true));
        assert_eq!(lane.state.lock().unwrap().generation, 3);
    }
    /// An app's pass whose collection panics defers the lane's next one by the
    /// ordinary failure delay.
    #[test]
    fn a_panicked_app_pass_retries_after_the_failure_delay() {
        let lane = StatusLane::new();
        assert!(pass(&lane, 0, 1, true));
        lane.state.lock().unwrap().manual = true;
        assert!(lane.pass(
            seconds(100),
            true,
            || panic!("synthetic acquisition panic"),
            |_| true,
            || seconds(101),
        ));
        assert!(!pass(&lane, 160, 160, true));
        assert!(pass(&lane, 161, 162, true));
    }
    /// With the Mac app open (a request every 307.5 s), one or five logins in
    /// use and up to four Refresh clicks an hour (an event and an app's request
    /// together), the lane uploads at most 10% more than before readings started
    /// passes, when an app's request restarted the timer and a reading waited
    /// for the next pass, and most of one login's readings upload at once. More clicks than that all day can add more;
    /// the worst pattern found, five logins and a click every 320 s, stays at
    /// 33 an hour (24 before).
    #[test]
    fn an_open_app_adds_no_uploads_and_readings_do_not_wait_for_it() {
        const HOURS: u64 = 24;
        // Irregular but repeatable (SplitMix64).
        let random = |now: u64| {
            let z = now.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        // Uploads, and each reading's wait for the next one.
        let simulate = |before: bool, logins: u64, click: &dyn Fn(u64) -> bool| {
            let lane = StatusLane::new();
            let (mut uploads, mut waiting, mut waits) = (0_u32, Vec::new(), Vec::new());
            let mut next_app = 400; // Half seconds.
            for now in 0..HOURS * 3600 {
                if (0..logins).any(|login| now % 302 == 37 + 61 * login) {
                    waiting.push(now);
                    if !before {
                        lane.request_after_reading(seconds(now));
                    }
                }
                let clicked = click(now);
                if clicked {
                    lane.request();
                }
                let asked = now * 2 >= next_app;
                if asked {
                    next_app += 615;
                }
                if clicked || asked {
                    let mut state = lane.state.lock().unwrap();
                    state.manual = true;
                    if before {
                        // As a pass of the lane's own.
                        state.schedule.next_due = seconds(now);
                    }
                }
                if pass(&lane, now, now, true) {
                    uploads += 1;
                    waits.extend(waiting.drain(..).map(|at| now - at));
                }
            }
            waits.sort_unstable();
            (uploads, waits)
        };
        for logins in [1, 5] {
            for clicks in [0, 1, 4] {
                let click = |now: u64| random(now) % 3600 < clicks;
                let (today, _) = simulate(true, logins, &click);
                let (uploads, waits) = simulate(false, logins, &click);
                assert!(
                    uploads * 10 <= today * 11,
                    "{logins} logins, {clicks} clicks/h: {uploads} uploads, {today} before"
                );
                assert!(waits.last().is_some_and(|wait| *wait <= 360));
            }
        }
        let (worst, _) = simulate(false, 5, &|now| now % 320 == 11);
        assert!(u64::from(worst) <= 33 * HOURS, "worst pattern: {worst}");
        let median = |waits: &[u64]| waits[waits.len() / 2];
        assert!(median(&simulate(true, 1, &|_| false).1) >= 120);
        assert_eq!(median(&simulate(false, 1, &|_| false).1), 0);
    }
    /// With the Mac app open, a network change every minute starts no upload of
    /// its own: the collection it checks is younger than the timer's period.
    /// After a longer sleep (the monotonic clock stood still) the first check
    /// starts one, and the next finds it fresh.
    #[test]
    fn network_checks_add_no_uploads_while_an_app_asks_and_catch_up_after_sleep() {
        let start = OffsetDateTime::parse("2026-10-05T00:00:00Z", &Rfc3339).unwrap();
        // `slept`: wall-clock time the monotonic clock did not count.
        let run = |lane: &StatusLane, at: u64, slept: u64| {
            lane.pass(
                seconds(at),
                true,
                || {
                    let mut collection = specimen(SourceKind::Codex);
                    collection.source_health_snapshot.captured_at =
                        (start + seconds(at + slept)).format(&Rfc3339).unwrap();
                    collection
                },
                |_| true,
                || seconds(at),
            )
        };
        let day = |checks: bool| {
            let lane = StatusLane::new();
            let mut starts = Vec::new();
            for now in 0..6 * 3600 {
                if now % 302 == 37 {
                    lane.request_after_reading(seconds(now));
                }
                if checks && now % 60 == 59 {
                    lane.wake_if_stale(seconds(now), start + seconds(now));
                }
                if now % 307 == 200 {
                    lane.state.lock().unwrap().manual = true;
                }
                if run(&lane, now, 0) {
                    starts.push(now);
                }
            }
            (lane, starts)
        };
        let (lane, checked) = day(true);
        assert_eq!(checked, day(false).1);
        let (now, slept) = (checked.last().unwrap() + 1, 1200);
        assert!(!run(&lane, now, 0));
        // The app asked just before the sleep: automatic callers were served
        // that collection, and are not once the check finds it stale.
        lane.state.lock().unwrap().manual = true;
        assert!(run(&lane, now, 0));
        let now = now + 1;
        let serves = |at| lane.state.lock().unwrap().serves_cached(seconds(at), false);
        assert!(serves(now));
        lane.wake_if_stale(seconds(now), start + seconds(now + slept));
        assert!(!serves(now));
        assert!(run(&lane, now, slept));
        lane.wake_if_stale(seconds(now + 1), start + seconds(now + 1 + slept));
        assert!(!run(&lane, now + 1, slept));
    }
    /// The provider calls of a lane's first pass after daemon start are
    /// labelled `startup`; an app-only pass before it does not count, and
    /// later passes, including the first one after a wake, keep their
    /// callers' labels.
    #[test]
    fn first_lane_pass_is_the_startup_trigger() {
        use crate::provider_calls::{current_trigger, Trigger};
        let lane = StatusLane::for_source(&SourceKind::ClaudeCode);
        let seen = std::cell::RefCell::new(Vec::new());
        let run = |at: u64| {
            lane.pass(
                seconds(at),
                true,
                || {
                    seen.borrow_mut().push(current_trigger());
                    specimen(SourceKind::ClaudeCode)
                },
                |_| true,
                || seconds(at + 2),
            )
        };
        lane.state.lock().unwrap().schedule.next_due = seconds(60);
        lane.state.lock().unwrap().manual = true;
        assert!(run(10));
        assert!(run(60));
        assert!(run(360));
        // A wake with a stale collection restarts the schedule, not the daemon.
        let wall = OffsetDateTime::parse("2026-10-05T01:00:00Z", &Rfc3339).unwrap();
        lane.wake_if_stale(seconds(370), wall);
        assert!(lane.state.lock().unwrap().schedule.last_started.is_none());
        assert!(run(370));
        assert_eq!(*seen.borrow(), [None, Some(Trigger::Startup), None, None]);
    }
    #[test]
    fn claude_reset_read_brings_the_next_pass_forward_only() {
        let lane = StatusLane::new();
        assert!(pass(&lane, 0, 7, true));
        lane.run_by(seconds(7), seconds(60));
        assert_eq!(lane.state.lock().unwrap().schedule.next_due, seconds(72));
        // A later reset read never pushes the regular pass back.
        lane.run_by(seconds(8), seconds(600));
        assert_eq!(lane.state.lock().unwrap().schedule.next_due, seconds(72));
        assert!(!pass(&lane, 71, 71, true));
        assert!(pass(&lane, 72, 79, true));
        assert_eq!(lane.state.lock().unwrap().schedule.next_due, seconds(372));
    }
    #[test]
    fn slow_provider_and_upload_do_not_block_another_source() {
        let slow = Arc::new(StatusLane::new());
        let fast = StatusLane::new();
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let worker = slow.clone();
        let handle = std::thread::spawn(move || {
            worker.pass(
                Duration::ZERO,
                true,
                || {
                    started_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    specimen(SourceKind::ClaudeCode)
                },
                |_| false,
                || seconds(1200),
            )
        });
        started_rx.recv_timeout(seconds(2)).unwrap();
        for now in [0, 300, 600, 900, 1200] {
            assert!(pass(&fast, now, now + 3, true));
        }
        assert!(!pass(&slow, 1200, 1200, true), "one flight per source");
        release_tx.send(()).unwrap();
        assert!(handle.join().unwrap());
        assert_eq!(fast.state.lock().unwrap().generation, 5);
        assert_eq!(slow.state.lock().unwrap().generation, 1);
    }
    #[test]
    fn manual_and_timer_share_collection_and_upload() {
        let lane = Arc::new(StatusLane::new());
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let worker = lane.clone();
        let handle = std::thread::spawn(move || {
            worker.pass(
                Duration::ZERO,
                true,
                || {
                    started_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    specimen(SourceKind::Codex)
                },
                |_| true,
                || seconds(7),
            )
        });
        started_rx.recv_timeout(seconds(2)).unwrap();
        let manual_lane = lane.clone();
        let manual = std::thread::spawn(move || manual_lane.collection(true).unwrap());
        assert!(!pass(&lane, 0, 0, true));
        release_tx.send(()).unwrap();
        let observed = manual.join().unwrap();
        assert!(handle.join().unwrap());
        let again = lane.collection(true).unwrap();
        assert!(Arc::ptr_eq(&observed, &again));
        assert_eq!(lane.state.lock().unwrap().generation, 1);
        assert!(!lane.state.lock().unwrap().manual);
    }
    /// [regress] Removing a saved account needs a fresh collection before
    /// the event gap expires, including when automatic refresh is paused.
    #[test]
    fn request_now_collects_fresh_before_event_gap_even_when_paused() {
        for automatic_enabled in [true, false] {
            let lane = StatusLane::for_source(&SourceKind::Codex);
            assert!(pass(&lane, 0, 0, true));
            let old = lane.cached().unwrap();
            lane.request();
            assert!(!pass(&lane, 1, 1, true));
            lane.request_now();
            assert!(lane.pass(
                seconds(1),
                automatic_enabled,
                || {
                    let mut fresh = specimen(SourceKind::Codex);
                    fresh.source_health_snapshot.captured_at = "2026-10-05T00:00:01Z".into();
                    fresh
                },
                |_| true,
                || seconds(1),
            ));
            let fresh = lane.cached().unwrap();
            assert!(!Arc::ptr_eq(&old, &fresh));
            assert_eq!(
                fresh.source_health_snapshot.captured_at,
                "2026-10-05T00:00:01Z"
            );
            assert!(!pass(&lane, 2, 2, true));
        }
    }
    /// [regress] A removal during collection queues exactly one trailing
    /// collection because the active pass may have read the removed account.
    #[test]
    fn request_now_during_collection_queues_one_fresh_trailing_pass() {
        let lane = StatusLane::for_source(&SourceKind::Codex);
        assert!(lane.pass(
            Duration::ZERO,
            true,
            || {
                lane.request_now();
                lane.request_now();
                specimen(SourceKind::Codex)
            },
            |_| true,
            || seconds(1),
        ));
        let old = lane.cached().unwrap();
        assert!(lane.pass(
            seconds(1),
            true,
            || {
                let mut fresh = specimen(SourceKind::Codex);
                fresh.source_health_snapshot.captured_at = "2026-10-05T00:00:01Z".into();
                fresh
            },
            |_| true,
            || seconds(2),
        ));
        let fresh = lane.cached().unwrap();
        assert!(!Arc::ptr_eq(&old, &fresh));
        assert_eq!(
            fresh.source_health_snapshot.captured_at,
            "2026-10-05T00:00:01Z"
        );
        assert_eq!(lane.state.lock().unwrap().generation, 2);
        assert!(!pass(&lane, 2, 2, true));
    }
    /// [regress] A Claude removal during a timer pass queues one trailing
    /// pass that serves saved readings, uploads nothing and keeps the timer.
    #[test]
    fn claude_request_now_during_collection_queues_one_saved_only_pass() {
        let lane = StatusLane::for_source(&SourceKind::ClaudeCode);
        let uploads = std::cell::Cell::new(0);
        let run = |at: u64, saved_only: bool, removal: bool| {
            lane.pass(
                seconds(at),
                true,
                || {
                    assert_eq!(
                        crate::agent_status::claude_pass_saved_only(),
                        saved_only,
                        "pass at {at}"
                    );
                    if removal {
                        lane.request_now();
                        lane.request_now();
                    }
                    specimen(SourceKind::ClaudeCode)
                },
                |_| {
                    uploads.set(uploads.get() + 1);
                    true
                },
                || seconds(at + 1),
            )
        };
        assert!(run(0, false, true));
        assert_eq!(uploads.get(), 1);
        assert!(run(1, true, false));
        assert_eq!(uploads.get(), 1, "the trailing pass uploads nothing");
        assert_eq!(lane.state.lock().unwrap().generation, 2);
        assert_eq!(lane.state.lock().unwrap().schedule.next_due, seconds(300));
        assert!(!run(2, true, false));
    }
    #[test]
    fn event_storm_is_one_trailing_pass_and_wake_is_interruptible() {
        let lane = StatusLane::new();
        assert!(pass(&lane, 0, 7, true));
        for _ in 0..10000 {
            lane.request();
        }
        assert!(!pass(&lane, 59, 59, true));
        assert!(pass(&lane, 60, 67, true));
        assert!(!pass(&lane, 68, 68, true));
        // A wake after a long suspend needs one ordinary pass, no missed-tick
        // replay. The monotonic deadline and existing provider budget survive.
        lane.request();
        assert!(pass(&lane, 3600, 3607, true));
        assert!(!pass(&lane, 3608, 3608, true));
    }
    /// Codex: a reading saved 4 s after the startup pass waits for the timer
    /// and makes the pass after it wait 6 minutes; from then on every reading
    /// (5 min + a 4 s read apart) starts its own pass the second it is saved,
    /// and the timer never runs in between: no more passes than the timer's.
    #[test]
    fn saved_readings_start_their_own_pass_without_adding_passes() {
        let lane = StatusLane::new();
        let readings = (0..12).map(|k| 4 + 304 * k).collect::<Vec<u64>>();
        let mut starts = Vec::new();
        for now in 0..=3800 {
            if readings.contains(&now) {
                lane.request_after_reading(seconds(now));
            }
            if pass(&lane, now, now + 1, true) {
                starts.push(now);
            }
        }
        let mut expected = vec![0, 300];
        expected.extend(&readings[2..]);
        // The last reading's pass waits 6 minutes for a reading that never comes.
        expected.push(readings[11] + 360);
        assert_eq!(starts, expected);
        assert_eq!(starts.iter().filter(|at| **at < 3600).count(), 12);
    }
    /// A burst of saved readings (every second, as from many homes) starts
    /// at most one pass per 290 s, so never more than one a minute.
    #[test]
    fn a_burst_of_saved_readings_starts_at_most_one_pass_per_290_seconds() {
        let lane = StatusLane::new();
        let mut starts = Vec::new();
        for now in 0..=1800 {
            lane.request_after_reading(seconds(now));
            if pass(&lane, now, now + 1, true) {
                starts.push(now);
            }
        }
        assert_eq!(starts, vec![0, 290, 580, 870, 1160, 1450, 1740]);
        assert!(starts
            .windows(2)
            .all(|pair| seconds(pair[1] - pair[0]) >= READING_MIN_GAP));
    }
    /// Five logins in use, each read every 305 s and due 61 s apart: a
    /// reading every 61 s. Passes stay at the timer's rate, every hour.
    #[test]
    fn staggered_logins_do_not_raise_the_pass_rate() {
        let lane = StatusLane::new();
        let mut starts = Vec::new();
        for now in 0..4 * 3600 {
            if now % 61 == 0 {
                lane.request_after_reading(seconds(now));
            }
            if pass(&lane, now, now + 1, true) {
                starts.push(now);
            }
        }
        for hour in 0..4 {
            let in_hour = starts
                .iter()
                .filter(|at| (hour * 3600..(hour + 1) * 3600).contains(*at))
                .count();
            assert!(in_hour <= 12, "hour {hour}: {in_hour} passes");
        }
        // Each pass is a reading's own, the second it is saved.
        assert!(starts.iter().all(|at| at % 61 == 0), "{starts:?}");
    }
    /// A reading saved while an upload retry waits starts no fresh
    /// collection, even past the 290 s gap: the retry sends the exact body it
    /// kept.
    #[test]
    fn a_saved_reading_keeps_the_retry_body() {
        let lane = StatusLane::new();
        // A slow failed upload, then a failed retry: the next retry is at 295.
        assert!(pass(&lane, 0, 175, false));
        assert!(lane.pass(
            seconds(235),
            true,
            || panic!("a retry must reuse its body"),
            |_| false,
            || seconds(235)
        ));
        lane.request_after_reading(seconds(292));
        assert!(!pass(&lane, 294, 294, true));
        let original = lane.state.lock().unwrap().collection.clone().unwrap();
        let sent = std::cell::Cell::new(false);
        assert!(lane.pass(
            seconds(295),
            true,
            || panic!("a retry must reuse its body"),
            |collection| {
                sent.set(std::ptr::eq(collection, &*original));
                // A reading saved while the retry runs starts no pass after it.
                lane.request_after_reading(seconds(295));
                true
            },
            || seconds(296)
        ));
        assert!(sent.get(), "the retry sent the kept body");
        assert_eq!(lane.state.lock().unwrap().generation, 1);
        assert!(!pass(&lane, 297, 297, true));
        assert!(pass(&lane, 300, 301, true));
    }
    /// A reading's pass whose upload fails keeps its 6-minute timer through
    /// the retry that resends its body.
    #[test]
    fn a_retry_keeps_a_readings_timer() {
        let lane = StatusLane::new();
        lane.request_after_reading(seconds(0));
        assert!(pass(&lane, 0, 5, false));
        assert!(lane.pass(
            seconds(65),
            true,
            || panic!("a retry must reuse its body"),
            |_| true,
            || seconds(66)
        ));
        assert_eq!(lane.state.lock().unwrap().schedule.next_due, seconds(360));
    }
    /// After a reading's pass an automatic caller (a transcript scan) is
    /// served that collection until the 6-minute timer, so it cannot take the
    /// pass the next reading is due to start; after an ordinary pass, 5
    /// minutes as before. A manual caller still coalesces for 1 s only.
    #[test]
    fn a_readings_pass_is_served_to_automatic_callers_until_its_timer() {
        let lane = StatusLane::new();
        lane.request_after_reading(seconds(0));
        assert!(pass(&lane, 0, 1, true));
        {
            let state = lane.state.lock().unwrap();
            assert!(state.serves_cached(seconds(359), false));
            assert!(!state.serves_cached(seconds(360), false));
            assert!(state.serves_cached(Duration::from_millis(999), true));
            assert!(!state.serves_cached(seconds(1), true));
        }
        assert!(pass(&lane, 360, 361, true));
        let state = lane.state.lock().unwrap();
        assert!(state.serves_cached(seconds(659), false));
        assert!(!state.serves_cached(seconds(660), false));
    }
    #[test]
    fn frozen_monotonic_sleep_catches_up_once_on_wall_clock_wake() {
        let lane = StatusLane::new();
        assert!(pass(&lane, 0, 7, true));
        let wall = OffsetDateTime::parse("2026-10-05T00:30:00Z", &Rfc3339).unwrap();
        lane.wake_if_stale(seconds(10), wall);
        assert!(pass(&lane, 10, 17, true));
        assert!(!pass(&lane, 18, 18, true));
        assert_eq!(lane.state.lock().unwrap().generation, 2);
    }
    #[test]
    fn transport_retry_keeps_body_and_acquisition_budget() {
        let lane = StatusLane::new();
        assert!(pass(&lane, 0, 15, false));
        let original = lane.state.lock().unwrap().collection.clone().unwrap();
        assert!(lane.pass(
            seconds(75),
            true,
            || panic!("transport retry must not poll provider"),
            |collection| {
                assert_eq!(
                    serde_json::to_value(&collection.snapshots).unwrap(),
                    serde_json::to_value(&original.snapshots).unwrap()
                );
                false
            },
            || seconds(90)
        ));
        assert!(lane.pass(
            seconds(150),
            true,
            || panic!("lost-response retry must reuse body"),
            |_| true,
            || seconds(157)
        ));
        assert_eq!(lane.state.lock().unwrap().generation, 1);
        assert!(pass(&lane, 300, 307, true));
        assert_eq!(lane.state.lock().unwrap().generation, 2);
    }
    /// [behaviour] A retry and the setup scan use the last reading only for the
    /// account it was read for; for another one the lane reads again.
    #[test]
    fn a_reading_is_used_only_for_the_account_it_was_read_for() {
        let lane = StatusLane::new();
        assert!(pass(&lane, 0, 15, false));
        assert!(setup_snapshot_of(lane.collection_at(seconds(16), false)).is_some());
        let first = lane.state.lock().unwrap().collection.clone().unwrap();
        lane.test_account
            .store(1, std::sync::atomic::Ordering::SeqCst);
        assert!(!lane.state.lock().unwrap().is_for(lane.account()));
        assert!(pass(&lane, 75, 80, true));
        let state = lane.state.lock().unwrap();
        assert_eq!(state.generation, 2);
        assert!(!Arc::ptr_eq(state.collection.as_ref().unwrap(), &first));
        assert!(state.is_for(lane.account()));
    }
    /// [behaviour] A scan that comes after an account change does not get the
    /// warm reading: it waits for the next one.
    #[test]
    fn a_scan_after_a_change_does_not_get_the_warm_reading() {
        let lane = Arc::new(StatusLane::new());
        assert!(pass(&lane, 0, 5, true));
        let first = lane.collection_at(seconds(6), false).unwrap();
        lane.test_account
            .store(1, std::sync::atomic::Ordering::SeqCst);
        let requester = lane.clone();
        let scan = std::thread::spawn(move || requester.collection_at(seconds(6), false).unwrap());
        let state = lane.state.lock().unwrap();
        let (state, timeout) = lane
            .changed
            .wait_timeout_while(state, seconds(2), |state| !state.manual)
            .unwrap();
        assert!(!timeout.timed_out());
        drop(state);
        assert!(pass(&lane, 7, 8, true));
        assert!(!Arc::ptr_eq(&scan.join().unwrap(), &first));
    }
    /// [behaviour] A caller that comes after an account change waits for a
    /// reading that starts after it.
    #[test]
    fn a_caller_after_a_change_does_not_share_the_reading_in_flight() {
        let lane = Arc::new(StatusLane::new());
        let caller = std::cell::RefCell::new(None);
        assert!(lane.pass(
            Duration::ZERO,
            true,
            || {
                lane.test_account
                    .store(1, std::sync::atomic::Ordering::SeqCst);
                let requester = lane.clone();
                *caller.borrow_mut() = Some(std::thread::spawn(move || {
                    requester.collection_at(seconds(1), false).unwrap()
                }));
                let state = lane.state.lock().unwrap();
                let (state, timeout) = lane
                    .changed
                    .wait_timeout_while(state, seconds(2), |state| !state.manual)
                    .unwrap();
                assert!(!timeout.timed_out());
                drop(state);
                specimen(SourceKind::Codex)
            },
            |_| true,
            || seconds(2),
        ));
        let first = lane.state.lock().unwrap().collection.clone().unwrap();
        assert!(pass(&lane, 3, 4, true));
        let served = caller.into_inner().unwrap().join().unwrap();
        assert!(!Arc::ptr_eq(&served, &first));
        assert!(lane.state.lock().unwrap().is_for(Some(1)));
    }
    /// [behaviour] Claude's automatic passes acquire only while the source is
    /// granted and not paused: a pause or a missing grant reads no provider
    /// and records no health; once resumed, the lane acquires again.
    #[test]
    fn claude_automatic_status_acquisition_stops_while_source_paused() {
        use crate::snapshots::SnapshotSource;
        let support = crate::test_scratch::canonical_private_dir("status-pause");
        let granted = ottto_core::LocalDeviceBinding {
            device_id: "device".into(),
            machine_id: Some("otm_test".into()),
            sources: vec!["claude_code".into()],
        };
        let ungranted = ottto_core::LocalDeviceBinding {
            sources: vec!["codex".into()],
            ..granted.clone()
        };
        let enabled = |device: &ottto_core::LocalDeviceBinding| {
            crate::snapshot_sync::agent_status_source_enabled_in(
                device,
                &support,
                &SourceKind::ClaudeCode,
            )
        };
        let lane = StatusLane::for_source(&SourceKind::ClaudeCode);
        let collected = std::cell::Cell::new(0);
        let run = |automatic: bool| {
            lane.pass(
                seconds(0),
                automatic,
                || {
                    collected.set(collected.get() + 1);
                    specimen(SourceKind::ClaudeCode)
                },
                |_| true,
                || seconds(1),
            )
        };
        assert!(enabled(&granted), "positive control");
        crate::snapshot_sync::disable_snapshot_source(&support, SnapshotSource::ClaudeCode)
            .unwrap();
        assert!(!run(enabled(&granted)), "paused");
        assert!(!run(enabled(&ungranted)), "no grant");
        assert_eq!(collected.get(), 0, "no provider read while off");
        crate::snapshot_sync::reconnect_snapshot_source(&support, SnapshotSource::ClaudeCode)
            .unwrap();
        crate::snapshot_sync::resume_reconnected_sources(&support);
        assert!(run(enabled(&granted)), "resumed");
        assert_eq!(collected.get(), 1);
        let _ = std::fs::remove_dir_all(support);
    }
    #[test]
    fn disabled_source_is_not_polled_and_shutdown_cancels_waiters() {
        let lane = Arc::new(StatusLane::new());
        assert!(!lane.pass(
            Duration::ZERO,
            false,
            || panic!("disabled collection"),
            |_| panic!("disabled upload"),
            || seconds(1)
        ));
        let pending = lane.clone();
        let waiter = std::thread::spawn(move || pending.collection(true));
        lane.stop();
        assert!(waiter.join().unwrap().is_err());
        assert!(!pass(&lane, 300, 307, true));
    }
    #[test]
    fn stop_during_collection_prevents_upload() {
        let lane = Arc::new(StatusLane::new());
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let publications = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let published = publications.clone();
        let worker = lane.clone();
        let handle = std::thread::spawn(move || {
            worker.pass(
                Duration::ZERO,
                true,
                || {
                    started_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    specimen(SourceKind::Pi)
                },
                |_| {
                    published.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    true
                },
                || seconds(5),
            )
        });
        started_rx.recv_timeout(seconds(2)).unwrap();
        lane.stop();
        release_tx.send(()).unwrap();
        assert!(handle.join().unwrap());
        assert_eq!(publications.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(lane.collection(true).is_err());
    }

    #[test]
    fn cached_account_switch_withholds_old_binding_and_keeps_other_home() {
        let root = crate::test_scratch::ScratchDir::new("status-auth-switch");
        let home_a = root.join("a");
        let home_c = root.join("c");
        std::fs::create_dir(&home_a).unwrap();
        std::fs::create_dir(&home_c).unwrap();
        let binding = |home: &std::path::Path, account: &str| {
            let auth = home.join("auth.json");
            std::fs::write(&auth, account).unwrap();
            CodexHomeBinding {
                home: home.into(),
                account_identifier_hash: account.into(),
                workspace_identifier_hash: format!("{account}-workspace"),
                auth_modified_at: std::fs::metadata(auth).unwrap().modified().unwrap(),
            }
        };
        let mut collection = specimen(SourceKind::Codex);
        collection.codex_home_bindings =
            vec![binding(&home_a, "account-a"), binding(&home_c, "account-c")];
        assert_eq!(current_codex_home_bindings(&collection).len(), 2);
        std::thread::sleep(Duration::from_millis(2));
        std::fs::write(home_a.join("auth.json"), "account-b").unwrap();
        let valid = current_codex_home_bindings(&collection);
        assert_eq!(valid.len(), 1);
        assert_eq!(valid[0].account_identifier_hash, "account-c");
        std::fs::remove_file(home_c.join("auth.json")).unwrap();
        assert!(current_codex_home_bindings(&collection).is_empty());
    }
    #[test]
    fn startup_reconfirm_after_cold_collection_requests_new_generation() {
        let lane = Arc::new(StatusLane::new());
        assert!(lane.pass(
            Duration::ZERO,
            true,
            || {
                let mut cold = specimen(SourceKind::Codex);
                cold.source_health_snapshot.status = AgentStatusState::NotInstalled;
                cold
            },
            |_| true,
            || seconds(1)
        ));
        let requester = lane.clone();
        let result = std::thread::spawn(move || requester.collection_at(seconds(2), true).unwrap());
        let state = lane.state.lock().unwrap();
        let (state, timeout) = lane
            .changed
            .wait_timeout_while(state, seconds(2), |state| !state.manual)
            .unwrap();
        assert!(!timeout.timed_out());
        drop(state);
        assert!(pass(&lane, 2, 3, true));
        assert_eq!(
            result.join().unwrap().source_health_snapshot.status,
            AgentStatusState::Available
        );
        assert_eq!(lane.state.lock().unwrap().generation, 2);
    }
    #[test]
    fn aged_manual_request_during_upload_queues_one_fresh_collection() {
        let lane = Arc::new(StatusLane::new());
        let (uploaded_tx, uploaded_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let worker = lane.clone();
        let handle = std::thread::spawn(move || {
            worker.pass(
                Duration::ZERO,
                true,
                || specimen(SourceKind::Codex),
                |_| {
                    uploaded_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    true
                },
                || seconds(7),
            )
        });
        uploaded_rx.recv_timeout(seconds(2)).unwrap();
        let requester = lane.clone();
        let request =
            std::thread::spawn(move || requester.collection_at(seconds(2), true).unwrap());
        let state = lane.state.lock().unwrap();
        let (state, timeout) = lane
            .changed
            .wait_timeout_while(state, seconds(2), |state| !state.manual)
            .unwrap();
        assert!(!timeout.timed_out());
        drop(state);
        release_tx.send(()).unwrap();
        assert!(handle.join().unwrap());
        assert!(pass(&lane, 8, 15, true));
        assert_eq!(
            request.join().unwrap().source_health_snapshot.status,
            AgentStatusState::Available
        );
        assert_eq!(lane.state.lock().unwrap().generation, 2);
        assert!(!pass(&lane, 16, 16, true));
    }
    #[test]
    fn failed_start_reaps_partial_workers_and_allows_retry() {
        for fail_at in 0..3 {
            let slot = Mutex::new(None);
            let (tx, rx) = mpsc::channel();
            let mut attempts = 0;
            assert!(start_with(&slot, |lane, _| {
                let at = attempts;
                attempts += 1;
                if at == fail_at {
                    return Err(std::io::Error::other("synthetic spawn failure"));
                }
                let tx = tx.clone();
                Ok(std::thread::spawn(move || {
                    tx.send(lane.wait_started()).unwrap()
                }))
            })
            .is_err());
            assert!(slot.lock().unwrap().is_none());
            assert_eq!(attempts, fail_at + 1);
            for _ in 0..fail_at {
                assert!(
                    !rx.recv_timeout(seconds(2)).unwrap(),
                    "partial worker must not acquire"
                );
            }
            let mut retry_spawns = 0;
            start_with(&slot, |lane, _| {
                retry_spawns += 1;
                let tx = tx.clone();
                Ok(std::thread::spawn(move || {
                    tx.send(lane.wait_started()).unwrap()
                }))
            })
            .unwrap();
            assert_eq!(retry_spawns, 3);
            for _ in 0..3 {
                assert!(rx.recv_timeout(seconds(2)).unwrap());
            }
            start_with(&slot, |_, _| panic!("installed owner must not spawn again")).unwrap();
            for lane in &slot.lock().unwrap().as_ref().unwrap().lanes {
                assert!(lane.state.lock().unwrap().started);
                lane.stop();
            }
        }
    }
    #[test]
    fn concurrent_starts_install_exactly_one_worker_per_source() {
        let slot = Arc::new(Mutex::new(None));
        let (tx, rx) = mpsc::channel();
        let mut starts = Vec::new();
        for _ in 0..2 {
            let slot = slot.clone();
            let tx = tx.clone();
            starts.push(std::thread::spawn(move || {
                start_with(&slot, |lane, source| {
                    let tx = tx.clone();
                    Ok(std::thread::spawn(move || {
                        if lane.wait_started() {
                            tx.send(index(&source)).unwrap();
                        }
                    }))
                })
                .unwrap()
            }));
        }
        for start in starts {
            start.join().unwrap();
        }
        drop(tx);
        let mut sources = (0..3)
            .map(|_| rx.recv_timeout(seconds(2)).unwrap())
            .collect::<Vec<_>>();
        assert!(matches!(
            rx.recv_timeout(seconds(2)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
        sources.sort_unstable();
        assert_eq!(sources, vec![0, 1, 2]);
    }
    #[test]
    fn acquisition_panic_releases_waiter_and_reacquires_preserving_last_good() {
        let lane = Arc::new(StatusLane::new());
        assert!(pass(&lane, 0, 7, true));
        let last_good = lane.state.lock().unwrap().collection.clone().unwrap();
        let requester = lane.clone();
        let (tx, rx) = mpsc::channel();
        let waiter = std::thread::spawn(move || {
            tx.send(requester.collection_at(seconds(300), true))
                .unwrap()
        });
        let state = lane.state.lock().unwrap();
        let (state, timeout) = lane
            .changed
            .wait_timeout_while(state, seconds(2), |state| !state.manual)
            .unwrap();
        assert!(!timeout.timed_out());
        drop(state);
        let mut publications = 0;
        assert!(lane.pass(
            seconds(300),
            true,
            || panic!("synthetic acquisition panic"),
            |_| {
                publications += 1;
                true
            },
            || seconds(307)
        ));
        // Stop even if the regression returns, so a broken waiter never leaks
        // into later tests or leaves this synthetic test process hanging.
        let result = rx.recv_timeout(seconds(2));
        if result.is_err() {
            lane.stop();
        }
        waiter.join().unwrap();
        assert!(result.unwrap().is_err());
        assert_eq!(publications, 0);
        {
            let state = lane.state.lock().unwrap();
            assert!(!state.running && !state.collecting);
            assert!(Arc::ptr_eq(state.collection.as_ref().unwrap(), &last_good));
        }
        assert!(lane.collection_at(seconds(308), false).is_err());
        assert!(
            !lane.state.lock().unwrap().manual,
            "automatic caller must preserve backoff"
        );
        assert!(!pass(&lane, 308, 308, true));
        assert!(!pass(&lane, 366, 366, true));
        let mut acquisitions = 0;
        assert!(lane.pass(
            seconds(367),
            true,
            || {
                acquisitions += 1;
                specimen(SourceKind::Codex)
            },
            |_| true,
            || seconds(374)
        ));
        assert_eq!(
            acquisitions, 1,
            "acquisition failure cannot reuse stale last-good as a transport retry"
        );
        assert_eq!(lane.state.lock().unwrap().generation, 3);
        assert!(!Arc::ptr_eq(
            &lane.collection_at(seconds(375), false).unwrap(),
            &last_good
        ));
        assert_eq!(
            last_good.source_health_snapshot.captured_at,
            "2026-10-05T00:00:00Z"
        );
    }
    #[test]
    fn upload_panic_releases_lane_and_retries_the_exact_collection() {
        let lane = StatusLane::new();
        assert!(lane.pass(
            Duration::ZERO,
            true,
            || specimen(SourceKind::Pi),
            |_| panic!("synthetic upload panic"),
            || seconds(7)
        ));
        let original = lane.collection_at(seconds(8), false).unwrap();
        assert!(!lane.state.lock().unwrap().running);
        assert!(!pass(&lane, 66, 66, true));
        let mut acquisitions = 0;
        let mut retried = None;
        assert!(lane.pass(
            seconds(67),
            true,
            || {
                acquisitions += 1;
                specimen(SourceKind::Pi)
            },
            |collection| {
                retried = Some(serde_json::to_value(&collection.snapshots).unwrap());
                true
            },
            || seconds(74)
        ));
        assert_eq!(acquisitions, 0);
        assert_eq!(
            retried.unwrap(),
            serde_json::to_value(&original.snapshots).unwrap()
        );
        assert!(Arc::ptr_eq(
            &lane.collection_at(seconds(75), false).unwrap(),
            &original
        ));
        assert_eq!(lane.state.lock().unwrap().generation, 1);
        assert_eq!(lane.state.lock().unwrap().schedule.next_due, seconds(300));
    }
    /// The setup scan omits its status row when the lane's acquisition failed
    /// or stopped, or the collection selected no row; no retry, no fallback.
    #[test]
    fn setup_scan_omits_status_on_lane_error_or_no_selected_row() {
        let mut unselected = specimen(SourceKind::Pi);
        unselected.setup_snapshot_index = None;
        assert!(setup_snapshot_of(Ok(Arc::new(unselected))).is_none());
        let lane = StatusLane::new();
        assert!(lane.pass(
            Duration::ZERO,
            true,
            || panic!("synthetic acquisition panic"),
            |_| false,
            || seconds(7)
        ));
        assert!(setup_snapshot_of(lane.collection_at(seconds(8), false)).is_none());
        lane.stop();
        assert!(setup_snapshot_of(lane.collection_at(seconds(9), false)).is_none());
    }
    #[test]
    fn explicit_manual_refresh_can_recover_acquisition_during_backoff() {
        let lane = Arc::new(StatusLane::new());
        assert!(lane.pass(
            Duration::ZERO,
            true,
            || panic!("synthetic acquisition panic"),
            |_| false,
            || seconds(7)
        ));
        assert!(lane.collection_at(seconds(8), false).is_err());
        let requester = lane.clone();
        let (tx, rx) = mpsc::channel();
        let waiter =
            std::thread::spawn(move || tx.send(requester.collection_at(seconds(8), true)).unwrap());
        let state = lane.state.lock().unwrap();
        let (state, timeout) = lane
            .changed
            .wait_timeout_while(state, seconds(2), |state| !state.manual)
            .unwrap();
        assert!(!timeout.timed_out());
        drop(state);
        assert!(pass(&lane, 8, 15, true));
        let result = rx.recv_timeout(seconds(2));
        if result.is_err() {
            lane.stop();
        }
        waiter.join().unwrap();
        assert!(result.unwrap().is_ok());
        assert_eq!(lane.state.lock().unwrap().generation, 2);
    }
}

#[cfg(test)]
mod cached_tests {
    use super::*;

    #[test]
    fn cached_status_never_refreshes_waits_or_falls_back() {
        assert!(cached_from_owner(None, Some(&SourceKind::ClaudeCode)).is_empty());
        let owner = Owner {
            lanes: std::array::from_fn(|_| Arc::new(StatusLane::new())),
        };
        let lane = &owner.lanes[index(&SourceKind::ClaudeCode)];
        assert!(cached_from_owner(Some(&owner), None).is_empty());
        assert!(!lane.state.lock().unwrap().manual);
        let collection = super::tests::specimen(SourceKind::ClaudeCode);
        {
            let mut state = lane.state.lock().unwrap();
            state.collection = Some(Arc::new(collection));
            state.collecting = true; // a refresh waiter would block indefinitely
            state.collection_failed = true;
            state.generation = 12;
        }
        for _ in 0..2 {
            assert_eq!(
                cached_from_owner(Some(&owner), Some(&SourceKind::ClaudeCode)).len(),
                1
            );
            assert!(cached_from_owner(Some(&owner), Some(&SourceKind::Codex)).is_empty());
        }
        let mut state = lane.state.lock().unwrap();
        assert!(!state.manual);
        assert!(!state.schedule.pending);
        assert_eq!(state.schedule.last_started, None);
        assert_eq!(state.generation, 12);
        assert!(state.collecting && state.collection_failed);
        state.stopped = true;
        drop(state);
        assert!(cached_from_owner(Some(&owner), None).is_empty());
    }
}
