//! Counts, bytes and times only. Reuse local diagnostics and their bounded process sampler.
//!
//! Every value has one owner: the source whose prepare scope or route tag is
//! active when it is recorded, else `unknown`. Each owner keeps its sticky
//! gauges (latest values, distributions, RSS) in one process-wide record and
//! its pass (windows, decoded counts, Tail totals, baselines) in this
//! thread's record, so a row for one source serializes only that source's
//! values, however passes of different sources interleave.
//!
//! A thread's record collects only under a live measurement holder: a
//! `StateV2Pass` (an ordinary prepare's frame or a continuation page) or one
//! standalone bound load (`Load`). Without one, each measurement prints its
//! own row and nothing stays behind.
use super::*;
use crate::local_resource_diagnostics::stage_memory;
pub(super) use crate::local_resource_diagnostics::stage_memory::Checkpoint;
use crate::snapshots::SnapshotSource;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime};

/// A record's owner: a source, or `None` for work no source owns.
type Owner = Option<SnapshotSource>;
/// One record per source, then one for unowned work.
const OWNERS: usize = SnapshotSource::ALL.len() + 1;
fn slot(owner: Owner) -> usize {
    owner.map_or(OWNERS - 1, SnapshotSource::slot)
}
/// The owner of what this thread records now.
fn owner() -> Owner {
    stage_memory::source()
}

/// One owner's sticky gauges, kept across its passes.
#[derive(Default)]
struct Sticky {
    latest: BTreeMap<&'static str, serde_json::Value>,
    last_printed_latest: Option<BTreeMap<&'static str, serde_json::Value>>,
    cpu_per_pass_us: Distribution,
    save_dirty_rows: Distribution,
    save_dirty_bytes: Distribution,
    rss_bytes: Rss,
}
#[derive(Default, Serialize)]
struct Rss {
    steady: Option<u64>,
    peak: Option<u64>,
}
#[derive(Default, Serialize)]
struct Distribution {
    p50: Option<u64>,
    p95: Option<u64>,
    max: Option<u64>,
    #[serde(skip)]
    samples: Vec<u64>,
    #[serde(skip)]
    cursor: usize,
}
impl Distribution {
    fn observe(&mut self, n: u64) {
        if self.samples.len() < 128 {
            self.samples.push(n);
        } else {
            self.samples[self.cursor] = n;
        }
        self.cursor = (self.cursor + 1) % 128;
        let mut sorted = self.samples.clone();
        sorted.sort_unstable();
        self.p50 = Some(sorted[(sorted.len() * 50).div_ceil(100) - 1]);
        self.p95 = Some(sorted[(sorted.len() * 95).div_ceil(100) - 1]);
        self.max = Some(self.max.unwrap_or(0).max(n));
    }
}
fn stats() -> &'static Mutex<[Sticky; OWNERS]> {
    static STATS: OnceLock<Mutex<[Sticky; OWNERS]>> = OnceLock::new();
    STATS.get_or_init(|| Mutex::new(std::array::from_fn(|_| Sticky::default())))
}
/// The full row: the owner's sticky gauges and its pass on this thread. A
/// standalone load's row shows its own events as `latest`.
#[derive(Serialize)]
struct Row<'a> {
    /// Set only on a pass end other than the ordinary plateau.
    #[serde(skip_serializing_if = "Option::is_none")]
    pass_end: Option<&'static str>,
    latest: &'a BTreeMap<&'static str, serde_json::Value>,
    cpu_per_pass_us: &'a Distribution,
    save_dirty_rows: &'a Distribution,
    save_dirty_bytes: &'a Distribution,
    rss_bytes: &'a Rss,
    stage_memory: &'a BTreeMap<&'static str, MemoryWindow>,
    retained_heap_bytes: &'a BTreeMap<&'static str, serde_json::Value>,
    decoded_per_pass: Decoded,
    tail_per_pass: TailPass,
    bytes_written_per_pass: Option<u64>,
}
pub(super) fn wal_checkpoint_counts(log: u64, done: u64) {
    let owner = owner();
    if let Ok(mut stats) = stats().lock() {
        let latest = &mut stats[slot(owner)].latest;
        latest.insert("wal_checkpoint_log_frames", log.into());
        latest.insert("wal_checkpointed_frames", done.into());
    }
}
pub(super) fn event(name: &'static str, value: &impl Serialize) {
    event_as(owner(), name, value);
}
/// `event` for an explicit owner, when the caller holds the typed source.
pub(super) fn event_as(owner: Owner, name: &'static str, value: &impl Serialize) {
    let Ok(value) = serde_json::to_value(value) else {
        return;
    };
    if name == "route" {
        with_pass(owner, |pass| {
            pass.active = pass.holder != Holder::Off && value.as_str() == Some("v2");
        });
    }
    #[cfg(test)]
    THREAD_EVENTS.with(|events| events.borrow_mut().insert(name, value.clone()));
    let (holder, in_pass) = with_pass(owner, |pass| {
        if pass.holder == Holder::Load {
            // The load's own value: never another operation's on its row.
            pass.latest.insert(name, value.clone());
        }
        (pass.holder, pass.active)
    });
    if let Ok(mut stats) = stats().lock() {
        let sticky = &mut stats[slot(owner)];
        sticky.latest.insert(name, value.clone());
        match (holder, in_pass) {
            // A standalone load prints its own events on its one row.
            (Holder::Load, _) => {}
            (_, false) => print_snapshot(owner, sticky),
            // Baseline gauges already ride the pass-end latest snapshot.
            _ if matches!(name, "baseline_age_s" | "baseline_14day_escalation_alarm") => {}
            _ => crate::local_resource_diagnostics::state_v2(
                owner,
                &serde_json::json!({ "latest": { name: value } }),
            ),
        }
    }
}
/// Report the publication once, outside the sticky latest-value gauges.
pub(super) fn old_state_ignored() {
    crate::local_resource_diagnostics::state_v2(
        owner(),
        &serde_json::json!({ "latest": { "old_state_ignored": 1 } }),
    );
}
/// The maintenance gauges' row, on the same stage and owner as every other.
pub(super) fn maintenance(stats: &impl Serialize) {
    crate::local_resource_diagnostics::state_v2(owner(), stats);
}

/// Samples in a pass or a standalone load fold into its full row.
/// Otherwise, omit unchanged latest snapshots except for fresh memory
/// measurements.
fn publish(owner: Owner, sticky: &mut Sticky, memory_sample: bool) {
    let folds = with_pass(owner, |pass| pass.active || pass.holder == Holder::Load);
    if !folds && (memory_sample || sticky.last_printed_latest.as_ref() != Some(&sticky.latest)) {
        print_snapshot(owner, sticky);
    }
}
/// The owner's full row outside a pass end: its pass carries its running
/// totals and no written bytes.
fn print_snapshot(owner: Owner, sticky: &mut Sticky) {
    with_pass(owner, |pass| {
        print_row(owner, sticky, pass, None, None);
    });
}
fn print_row(
    owner: Owner,
    sticky: &mut Sticky,
    pass: &Pass,
    written: Option<u64>,
    pass_end: Option<&'static str>,
) {
    // A standalone load's row shows its own events, not the sticky map.
    let own = pass.holder == Holder::Load;
    crate::local_resource_diagnostics::state_v2(
        owner,
        &Row {
            pass_end,
            latest: if own { &pass.latest } else { &sticky.latest },
            cpu_per_pass_us: &sticky.cpu_per_pass_us,
            save_dirty_rows: &sticky.save_dirty_rows,
            save_dirty_bytes: &sticky.save_dirty_bytes,
            rss_bytes: &sticky.rss_bytes,
            stage_memory: &pass.stage_memory,
            retained_heap_bytes: &pass.retained_heap_bytes,
            decoded_per_pass: pass.decoded,
            tail_per_pass: pass.tail,
            bytes_written_per_pass: written,
        },
    );
    // Only a printed sticky map suppresses an unchanged one later.
    if !own {
        sticky.last_printed_latest = Some(sticky.latest.clone());
    }
}
fn in_pass(owner: Owner) -> bool {
    with_pass(owner, |pass| pass.active)
}
/// In a pass, a Tail load or stage folds into the pass-end row's
/// `tail_per_pass` and only updates `latest`; outside a pass it is an `event`.
fn tail_event(name: &'static str, value: &impl Serialize, fold: impl FnOnce(&mut TailPass)) {
    let owner = owner();
    let folded = with_pass(owner, |pass| {
        if pass.active {
            fold(&mut pass.tail);
        }
        pass.active
    });
    if !folded {
        event(name, value);
    } else if let (Ok(value), Ok(mut stats)) = (serde_json::to_value(value), stats().lock()) {
        stats[slot(owner)].latest.insert(name, value);
    }
}
/// One completed Tail read transaction's wall time and reduction page bytes.
pub(super) fn tail_load(ms: u128, bytes: u64) {
    tail_event("tail_load_tx_ms", &ms, |tail| {
        let ms = u64::try_from(ms).unwrap_or(u64::MAX);
        tail.loads += 1;
        tail.load_bytes_sum = tail.load_bytes_sum.saturating_add(bytes);
        tail.load_ms_sum = tail.load_ms_sum.saturating_add(ms);
        tail.load_ms_max = tail.load_ms_max.max(ms);
    });
}
/// The staged Tail buffer after a change: files, bytes and its peak bytes.
pub(super) fn tail_stage(files: usize, bytes: u64, peak_bytes: u64) {
    let value = serde_json::json!({"files": files, "bytes": bytes, "peak_bytes": peak_bytes});
    tail_event("tail_stage", &value, |tail| {
        tail.stage_reports += 1;
        tail.stage_files_max = tail.stage_files_max.max(files as u64);
        tail.stage_bytes_max = tail.stage_bytes_max.max(bytes);
    });
}
/// Test evidence only: the latest value of a content-free event, this
/// thread's owner's first, else any owner's.
#[cfg(test)]
pub(super) fn latest_for_test(name: &str) -> Option<serde_json::Value> {
    let stats = stats().lock().ok()?;
    std::iter::once(&stats[slot(owner())])
        .chain(stats.iter())
        .find_map(|sticky| sticky.latest.get(name).cloned())
}
#[cfg(test)]
thread_local! {
    static THREAD_EVENTS: std::cell::RefCell<BTreeMap<&'static str, serde_json::Value>> =
        Default::default();
    static THREAD_CHECKPOINTS: std::cell::RefCell<Vec<(&'static str, serde_json::Value)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}
/// Test evidence only: takes this thread's latest value of an event, so a
/// concurrent test cannot supply or overwrite it.
#[cfg(test)]
pub(in super::super) fn take_thread_event_for_test(name: &str) -> Option<serde_json::Value> {
    THREAD_EVENTS.with(|events| events.borrow_mut().remove(name))
}
#[derive(Clone, Copy)]
pub(super) enum Kind {
    Save,
    Hydrate,
}
/// One store save or hydrate. A hydrate inside a prepare is also that
/// prepare's nested `storage_hydrate` stage, measured by the same probe.
pub(super) struct Stage {
    kind: Kind,
    owner: Owner,
    probe: Option<crate::local_resource_diagnostics::StateV2Probe>,
}
impl Stage {
    pub(super) fn new(kind: Kind) -> Self {
        let owner = owner();
        let probe = match kind {
            Kind::Hydrate => {
                start_hydrate(owner);
                crate::local_resource_diagnostics::StateV2Probe::begin_in(
                    stage_memory::Stage::StorageHydrate,
                )
            }
            Kind::Save => crate::local_resource_diagnostics::StateV2Probe::begin(),
        };
        Self {
            kind,
            owner,
            probe: Some(probe),
        }
    }
}
impl Drop for Stage {
    fn drop(&mut self) {
        let Some(probe) = self.probe.take() else {
            return;
        };
        let observed = probe.finish();
        let name = match self.kind {
            Kind::Save => "save",
            Kind::Hydrate => "hydrate",
        };
        if let Ok(mut stats) = stats().lock() {
            let rss = &mut stats[slot(self.owner)].rss_bytes;
            rss.steady = observed.end.rss_bytes;
            rss.peak = rss.peak.into_iter().chain(observed.peak.rss_bytes).max();
        }
        record(self.owner, true, |pass| {
            pass.stage_memory
                .insert(name, MemoryWindow::observed(observed));
        });
    }
}

/// Starts or joins the hydrating owner's pass under its holder; without a
/// holder the hydrate is measured alone.
fn start_hydrate(owner: Owner) {
    with_pass(owner, |pass| {
        if pass.holder == Holder::Off {
            return;
        }
        // The first adopted load has no active runtime at prepare entry.
        // Start its v2 window here, after publication has been verified.
        if !pass.started {
            *pass = Pass::started(pass.holder);
        }
        pass.active = true;
    });
}
/// Instantaneous counts-only checkpoints; CPU is cumulative process CPU, so
/// adjacent readings can be subtracted even across ACK work outside hydrate.
/// One memory reading serves the pass row and the open prepare scope.
pub(super) fn hydrate_checkpoint(
    point: Checkpoint,
    save_digests: usize,
    cx: Option<&kinds::KindCx>,
) {
    let owner = owner();
    let in_pass = in_pass(owner);
    if !in_pass && !stage_memory::active() {
        return;
    }
    let current = crate::local_resource_diagnostics::state_v2_memory();
    stage_memory::checkpoint(point, current);
    if !in_pass {
        return;
    }
    let name = point.name();
    let cpu = crate::local_resource_diagnostics::state_v2_cpu();
    let window = MemoryWindow {
        current,
        process_cpu_us: cpu.and_then(|c| c.cpu_user_us.checked_add(c.cpu_sys_us)),
        cpu,
        save_digests: Some(save_digests),
        // Hydrate-owned maps; no key/value walks or serialized size estimates.
        kind_cx_entries: cx.map(|cx| cx.presence.len() + cx.digests.len()),
        ..Default::default()
    };
    #[cfg(test)]
    THREAD_CHECKPOINTS.with(|checkpoints| {
        checkpoints
            .borrow_mut()
            .push((name, serde_json::to_value(&window).unwrap()));
    });
    record(owner, true, |pass| {
        pass.stage_memory.insert(name, window);
    });
}

/// One verified row read: its stored bytes and, when the digest check
/// expanded a frame, the expansion's bytes (else the stored bytes again).
pub(super) fn row_read(stored: usize, expanded: Option<usize>) {
    stage_memory::gauges([
        (stage_memory::Gauge::StoredRowBytes, stored as u64),
        (
            stage_memory::Gauge::ExpandedRowBytes,
            expanded.unwrap_or(stored) as u64,
        ),
    ]);
}
/// The zstd decoder context's size after one attempted frame expansion,
/// before its length and digest checks; measured only inside a prepare.
pub(super) fn decoder_context(bytes: impl FnOnce() -> usize) {
    stage_memory::gauge_with(stage_memory::Gauge::DecoderContextBytes, || bytes() as u64);
}
/// The upload ledger's reassembled text, once per read.
pub(super) fn ledger_read(bytes: usize) {
    stage_memory::gauge(stage_memory::Gauge::LedgerBytes, bytes as u64);
}

pub(super) const BASELINE_RETENTION: Duration = Duration::from_secs(14 * 86400);

pub(super) fn baseline(path: &Path) {
    let metadata = std::fs::symlink_metadata(super::fence::sibling(path, ".v1-readonly"))
        .ok()
        .filter(|m| m.is_file());
    let age = metadata
        .as_ref()
        .and_then(|m| m.modified().ok())
        .and_then(|t| SystemTime::now().duration_since(t).ok());
    event("baseline_age_s", &age.map(|d| d.as_secs()));
    event(
        "baseline_14day_escalation_alarm",
        &age.zip(metadata)
            .map(|(age, m)| m.len() > 0 && age >= BASELINE_RETENTION),
    );
}

/// Process-attributed physical writes; other daemon work may contribute. No
/// estimate is substituted when the platform cannot supply a measurement.
pub(super) fn process_written_bytes() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        crate::local_resource_diagnostics::DiskBytes::now().map(|disk| disk.disk_written_bytes)
    }
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/self/io")
            .ok()?
            .lines()
            .find_map(|line| line.strip_prefix("write_bytes:")?.trim().parse().ok())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

#[derive(Clone, Copy, Default, Serialize)]
#[cfg_attr(test, derive(Debug, PartialEq))]
struct Decoded {
    rows: u64,
    headers: u64,
    chunks: u64,
}
/// Tail loads and stages in one pass: counts, sums and maxima only.
#[derive(Clone, Copy, Default, Serialize)]
#[cfg_attr(test, derive(Debug, PartialEq))]
struct TailPass {
    loads: u64,
    load_bytes_sum: u64,
    load_ms_sum: u64,
    load_ms_max: u64,
    stage_reports: u64,
    stage_files_max: u64,
    stage_bytes_max: u64,
}
/// What holds an owner's record on this thread, and so whether work folds
/// into it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Holder {
    /// No measurement lifetime: each measurement prints its own row and
    /// nothing is kept.
    #[default]
    Off,
    /// A `StateV2Pass`: work folds into the pass until its end.
    Pass,
    /// One standalone bound load: work folds into it and its end prints one
    /// full row.
    Load,
}
/// One owner's pass on this thread: its holder, baselines, totals and windows.
#[derive(Default)]
struct Pass {
    holder: Holder,
    active: bool,
    started: bool,
    cpu_start: Option<u64>,
    written_start: Option<u64>,
    decoded: Decoded,
    tail: TailPass,
    acquire_sampled: bool,
    /// A standalone load's own events, printed as its row's `latest`.
    latest: BTreeMap<&'static str, serde_json::Value>,
    stage_memory: BTreeMap<&'static str, MemoryWindow>,
    retained_heap_bytes: BTreeMap<&'static str, serde_json::Value>,
}
thread_local! {
    static PASSES: RefCell<[Pass; OWNERS]> = RefCell::new(std::array::from_fn(|_| Pass::default()));
}
/// `f` on `owner`'s pass on this thread. Never nested.
fn with_pass<T>(owner: Owner, f: impl FnOnce(&mut Pass) -> T) -> T {
    PASSES.with(|passes| f(&mut passes.borrow_mut()[slot(owner)]))
}
impl Pass {
    /// A started pass under `holder`, its CPU and written bytes from now;
    /// it collects only under a holder.
    fn started(holder: Holder) -> Self {
        Self {
            holder,
            started: true,
            active: holder != Holder::Off,
            cpu_start: crate::local_resource_diagnostics::state_v2_cpu_us(),
            written_start: process_written_bytes(),
            ..Default::default()
        }
    }
}
/// Starts this thread's owner's pass, replacing only that owner's record and
/// keeping its holder and a standalone load's own events (a fresh
/// publication reports some before its pass starts).
pub(in super::super) fn pass_start() {
    with_pass(owner(), |pass| {
        *pass = Pass {
            latest: std::mem::take(&mut pass.latest),
            ..Pass::started(pass.holder)
        }
    });
}
/// Failed v2 hydration cannot carry a baseline into a later preparation.
/// Only this owner's pass values are dropped; its holder stays. A
/// standalone load keeps what it measured until its row prints: the load
/// ends there and leaves nothing behind.
pub(super) fn abort_pass() {
    with_pass(owner(), |pass| {
        if pass.holder != Holder::Load {
            *pass = Pass {
                holder: pass.holder,
                ..Default::default()
            }
        }
    });
}
/// Drops `owner`'s pass and holder on this thread. Its sticky gauges stay.
fn retire(owner: Owner) {
    let _ = PASSES.try_with(|passes| {
        if let Ok(mut passes) = passes.try_borrow_mut() {
            passes[slot(owner)] = Pass::default();
        }
    });
}
pub(in super::super) fn phase(name: &'static str) {
    let owner = owner();
    if !in_pass(owner) {
        return;
    }
    let window = MemoryWindow {
        current: crate::local_resource_diagnostics::state_v2_memory(),
        ..Default::default()
    };
    record(owner, true, |pass| {
        pass.stage_memory.insert(name, window);
    });
}
/// Folds `update` into `owner`'s held pass, then publishes. Without a
/// holder the measurement prints alone and nothing is kept.
fn record(owner: Owner, memory_sample: bool, update: impl FnOnce(&mut Pass)) {
    let alone = with_pass(owner, |pass| {
        if pass.holder == Holder::Off {
            let mut alone = Pass::default();
            update(&mut alone);
            Some(alone)
        } else {
            update(pass);
            None
        }
    });
    if let Ok(mut stats) = stats().lock() {
        let sticky = &mut stats[slot(owner)];
        match alone {
            Some(alone) => print_row(owner, sticky, &alone, None, None),
            None => publish(owner, sticky, memory_sample),
        }
    }
}

pub(in super::super) fn acquired(index: &ScanIndex) {
    if !super::state_v2_growth_retention_active(index) {
        return;
    }
    let first = with_pass(owner(), |pass| {
        if pass.holder == Holder::Off {
            return false;
        }
        pass.active = true;
        !std::mem::replace(&mut pass.acquire_sampled, true)
    });
    if first {
        phase("acquire");
    }
}
/// The graph's retained-heap observation at pass end, when its source's
/// adapter keeps one; shared storage reads no source's fields.
pub(in super::super) fn retained_pass_end(index: &ScanIndex) {
    let Some(runtime) = index
        .v2()
        .persistence_v2
        .as_ref()
        .filter(|_| super::state_v2_growth_retention_active(index))
    else {
        return;
    };
    let _route = runtime.routed();
    let owner = owner();
    let Some(observation) = owner
        .and_then(crate::snapshots::durable_sources::DurableSource::from_snapshot)
        .and_then(|source| (source.properties().retained_heap)(index))
    else {
        return;
    };
    record(owner, false, |pass| {
        pass.retained_heap_bytes.insert("active_graph", observation);
    });
}

/// The one holder of a source's state-v2 pass on the thread that created
/// it. An ordinary prepare creates it, a returned frame carries it, and
/// finish consumes the pass's plateau row once; a continuation page creates
/// its own on its worker and ends a completed page with one
/// `continuation_page` row. Every other exit (skip, error, refusal, unwind)
/// drops it, which retires the pass. Nested loads join the pass. The default
/// holds nothing. A handle moved to another thread holds nothing there: its
/// finish and drop leave that thread's records alone.
#[derive(Debug, Default)]
pub(crate) struct StateV2Pass(Option<(SnapshotSource, std::thread::ThreadId)>);
impl StateV2Pass {
    /// Begins holding `source`'s pass on this thread, replacing whatever an
    /// earlier holder left there: a source has one frame at a time.
    pub(crate) fn own(source: SnapshotSource) -> Self {
        with_pass(Some(source), |pass| {
            *pass = Pass {
                holder: Holder::Pass,
                ..Default::default()
            }
        });
        Self(Some((source, std::thread::current().id())))
    }
    /// Prints the finished pass's plateau row, then retires the pass.
    pub(crate) fn finish(mut self) {
        if let Some(source) = self.here() {
            pass_end(source, PassEnd::Plateau);
        }
    }
    /// Prints a completed continuation page's row, then retires the pass.
    pub(crate) fn finish_continuation_page(mut self) {
        if let Some(source) = self.here() {
            pass_end(source, PassEnd::ContinuationPage);
        }
    }
    /// The held source, released, if this is the thread that holds it.
    fn here(&mut self) -> Option<SnapshotSource> {
        let (source, thread) = self.0.take()?;
        (thread == std::thread::current().id()).then_some(source)
    }
}
impl Drop for StateV2Pass {
    fn drop(&mut self) {
        if let Some(source) = self.here() {
            retire(Some(source));
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum PassEnd {
    /// An ordinary pass's finish: `post_pass_plateau`, and its CPU joins
    /// `cpu_per_pass_us`.
    Plateau,
    /// A completed, uncommitted continuation page: `continuation_page_end`.
    ContinuationPage,
}
/// One full row per finished pass of `source` on state v2, with only that
/// pass's values; the pass is retired, so it never prints a second one.
fn pass_end(source: SnapshotSource, end: PassEnd) {
    let owner = Some(source);
    let current = crate::local_resource_diagnostics::state_v2_memory();
    let mut ended = with_pass(owner, std::mem::take);
    if !ended.active {
        return;
    }
    let (window, label) = match end {
        PassEnd::Plateau => ("post_pass_plateau", None),
        PassEnd::ContinuationPage => ("continuation_page_end", Some("continuation_page")),
    };
    ended.stage_memory.insert(
        window,
        MemoryWindow {
            current,
            ..Default::default()
        },
    );
    let cpu = ended
        .cpu_start
        .take()
        .filter(|_| end == PassEnd::Plateau)
        .zip(crate::local_resource_diagnostics::state_v2_cpu_us())
        .and_then(|(a, b)| b.checked_sub(a));
    let written = ended
        .written_start
        .take()
        .zip(process_written_bytes())
        .and_then(|(a, b)| b.checked_sub(a));
    if let Ok(mut stats) = stats().lock() {
        let sticky = &mut stats[slot(owner)];
        if let Some(cpu) = cpu {
            sticky.cpu_per_pass_us.observe(cpu);
        }
        print_row(owner, sticky, &ended, written, label);
    }
}
/// One bound load's measurement lifetime. Inside a held pass it joins that
/// pass. Otherwise it holds its owner's record for the load: the load's
/// windows, checkpoints, decodes and events fold into it, and its end prints
/// them on one full row and leaves the record empty. Unwinding prints
/// nothing.
pub(super) struct Load {
    owner: Owner,
    alone: bool,
}
impl Load {
    pub(super) fn begin() -> Self {
        let owner = owner();
        let alone = with_pass(owner, |pass| {
            if pass.holder != Holder::Off {
                return false;
            }
            *pass = Pass {
                holder: Holder::Load,
                started: true,
                active: true,
                ..Default::default()
            };
            true
        });
        Self { owner, alone }
    }
}
impl Drop for Load {
    fn drop(&mut self) {
        if !self.alone {
            return;
        }
        let ended = with_pass(self.owner, std::mem::take);
        if std::thread::panicking() {
            return;
        }
        if let Ok(mut stats) = stats().lock() {
            print_row(self.owner, &mut stats[slot(self.owner)], &ended, None, None);
        }
    }
}
/// Successful physical decodes, including repeated reads for checks/encoding.
/// Thread-local per-owner counters never carry record keys, count only under
/// a holder, and reset when the owner's pass starts or retires.
pub(super) fn decoded(rows: u64, headers: u64, chunks: u64) {
    #[cfg(all(test, unix))]
    crate::snapshots::resource_fixture::record_hydrated(rows);
    with_pass(owner(), |pass| {
        if pass.holder == Holder::Off {
            return;
        }
        pass.decoded.rows = pass.decoded.rows.saturating_add(rows);
        pass.decoded.headers = pass.decoded.headers.saturating_add(headers);
        pass.decoded.chunks = pass.decoded.chunks.saturating_add(chunks);
    });
}

#[derive(Default, Serialize)]
struct MemoryWindow {
    current: crate::local_resource_diagnostics::StateV2Memory,
    peak: crate::local_resource_diagnostics::StateV2Memory,
    #[serde(skip_serializing_if = "Option::is_none")]
    process_cpu_us: Option<u64>,
    /// Hydrate checkpoints only: cumulative user/system CPU and page faults.
    #[serde(flatten)]
    cpu: Option<crate::local_resource_diagnostics::StateV2Cpu>,
    #[serde(skip_serializing_if = "Option::is_none")]
    save_digests: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kind_cx_entries: Option<usize>,
    /// Process CPU and wall across the stage.
    #[serde(skip_serializing_if = "Option::is_none")]
    cpu_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wall_us: Option<u64>,
    /// Process-wide disk bytes across the stage (macOS).
    #[serde(flatten)]
    disk: Option<crate::local_resource_diagnostics::DiskBytes>,
}
impl MemoryWindow {
    /// A save, hydrate or stage window from its probe's one observation.
    fn observed(observed: crate::local_resource_diagnostics::StateV2Observation) -> Self {
        Self {
            current: observed.end,
            peak: observed.peak,
            cpu_us: observed.cpu_us,
            wall_us: Some(observed.wall_us),
            disk: observed.disk,
            ..Default::default()
        }
    }
}
/// RAII stage window of the owner it began under; fixed label, two bounded
/// shared samplers, no identifiers.
pub(in super::super) struct Window {
    name: &'static str,
    owner: Owner,
    probe: Option<crate::local_resource_diagnostics::StateV2Probe>,
}
impl Window {
    pub(in super::super) fn begin(name: &'static str) -> Option<Self> {
        let owner = owner();
        if !in_pass(owner) {
            return None;
        }
        Some(Self {
            name,
            owner,
            probe: Some(crate::local_resource_diagnostics::StateV2Probe::begin()),
        })
    }
}
impl Drop for Window {
    fn drop(&mut self) {
        let Some(probe) = self.probe.take() else {
            return;
        };
        let window = MemoryWindow::observed(probe.finish());
        let name = self.name;
        record(self.owner, true, |pass| {
            pass.stage_memory.insert(name, window);
        });
    }
}

pub(in super::super) fn acquire_window(index: &ScanIndex) -> Option<Window> {
    if !super::state_v2_growth_retention_active(index)
        || with_pass(owner(), |pass| pass.acquire_sampled)
    {
        return None;
    }
    Window::begin("acquire")
}

/// One bounded sample per save attempt; rejected work is visible too. Gauges
/// share the state_v2 diagnostic row and contain counts/bytes only.
pub(super) fn save_work(rows: u64, bytes: u64) {
    #[cfg(all(test, unix))]
    crate::snapshots::resource_fixture::record_save(rows, bytes);
    let owner = owner();
    if let Ok(mut stats) = stats().lock() {
        let sticky = &mut stats[slot(owner)];
        sticky.save_dirty_rows.observe(rows);
        sticky.save_dirty_bytes.observe(bytes);
        publish(owner, sticky, false);
    }
    row_cap_save();
}

thread_local! {
    static ROW_CAP: std::cell::RefCell<Option<(u64, String)>> = const { std::cell::RefCell::new(None) };
}
/// Logical row bytes as a percent of the row's sizing target. Only written
/// rows are seen: digest-unchanged rows skip the write and the check.
pub(super) fn row_cap(kind: &str, bytes: u64, target: u64) {
    let percent = bytes.saturating_mul(100) / target.max(1);
    ROW_CAP.with(|max| {
        let mut max = max.borrow_mut();
        if !matches!(&*max, Some((p, _)) if *p >= percent) {
            *max = Some((percent, kind.to_owned()));
        }
    });
}
pub(super) fn row_cap_reset() {
    ROW_CAP.with(|max| max.borrow_mut().take());
}
/// One gauge per save or import that wrote rows: the largest percent and its
/// catalogue kind name. The alarm warns at 75% of the target and stays an
/// alarm past 100%; it never refuses.
pub(super) fn row_cap_save() {
    if let Some((percent, kind)) = ROW_CAP.with(|max| max.borrow_mut().take()) {
        event(
            "row_cap_max",
            &serde_json::json!({ "percent": percent, "kind": kind }),
        );
        if percent >= 75 {
            event("row_cap_alarm", &percent);
        }
    }
}

#[cfg(test)]
mod ops_tests {
    use super::*;
    use crate::local_resource_diagnostics::capture;
    use crate::local_resource_diagnostics::stage_memory::route;

    /// Runs `f` on fresh passes for every owner of this thread, then puts the
    /// thread's passes back.
    fn with_fresh_passes<T>(f: impl FnOnce() -> T) -> T {
        let fresh = || std::array::from_fn(|_| Pass::default());
        let previous = PASSES.with(|passes| std::mem::replace(&mut *passes.borrow_mut(), fresh()));
        let result = f();
        PASSES.with(|passes| *passes.borrow_mut() = previous);
        result
    }
    /// Holds and activates `owner`'s pass, as a prepare's frame would.
    fn activate(owner: Owner) {
        with_pass(owner, |pass| {
            pass.holder = Holder::Pass;
            pass.active = true;
        });
    }
    /// An ordinary pass end for `source`.
    fn plateau(source: SnapshotSource) {
        pass_end(source, PassEnd::Plateau);
    }
    /// `owner` has no holder, pass, totals or windows left on this thread.
    fn pass_is_clear(owner: Owner) -> bool {
        with_pass(owner, |pass| {
            pass.holder == Holder::Off
                && !pass.active
                && !pass.started
                && !pass.acquire_sampled
                && pass.latest.is_empty()
                && pass.cpu_start.is_none()
                && pass.written_start.is_none()
                && pass.decoded == Decoded::default()
                && pass.tail == TailPass::default()
                && pass.stage_memory.is_empty()
                && pass.retained_heap_bytes.is_empty()
        })
    }
    /// This capture's state_v2 rows as (source, counts).
    fn v2_rows(records: &[serde_json::Value]) -> Vec<(&str, &serde_json::Value)> {
        records
            .iter()
            .filter(|record| record["stage"] == "state_v2")
            .map(|record| (record["source"].as_str().unwrap(), &record["counts"]))
            .collect()
    }
    /// The plateau rows among them: one per finished pass.
    fn plateau_rows(records: &[serde_json::Value]) -> Vec<(&str, &serde_json::Value)> {
        v2_rows(records)
            .into_iter()
            .filter(|(_, counts)| counts["stage_memory"]["post_pass_plateau"].is_object())
            .collect()
    }

    /// [behaviour] Cold and reused loads emit the hydrate checkpoints in order.
    #[test]
    fn hydrate_checkpoints_follow_load_order() {
        let root = crate::test_scratch::canonical_private_dir("hydrate-checkpoints");
        let parent = root.join("snapshots/destinations").join("a".repeat(64));
        std::fs::create_dir_all(&parent).unwrap();
        let path = parent.join("claude_code-test-scan-index.json");
        let claude = Some(SnapshotSource::ClaudeCode);
        let _route = route(SnapshotSource::ClaudeCode);
        abort_pass();
        THREAD_CHECKPOINTS.with(|checkpoints| checkpoints.borrow_mut().clear());
        ScanIndex::load(&path).unwrap();
        // First-install adoption starts the native pass; checkpoints outside
        // a pass still do nothing. Remove this seed before the cold fixture.
        abort_pass();
        super::super::erase_published(&path);
        THREAD_CHECKPOINTS.with(|checkpoints| checkpoints.borrow_mut().clear());
        hydrate_checkpoint(Checkpoint::RouteEntry, 0, None);
        assert!(pass_is_clear(claude));
        THREAD_CHECKPOINTS.with(|checkpoints| assert!(checkpoints.borrow().is_empty()));
        for cold in [true, false] {
            let _pass = StateV2Pass::own(SnapshotSource::ClaudeCode);
            pass_start();
            THREAD_CHECKPOINTS.with(|checkpoints| checkpoints.borrow_mut().clear());
            let loaded = if cold {
                super::super::money_test_support::publish(&ScanIndex::default(), &path)
            } else {
                ScanIndex::load(&path).unwrap()
            };
            let checkpoints = THREAD_CHECKPOINTS
                .with(|checkpoints| std::mem::take(&mut *checkpoints.borrow_mut()));
            assert_eq!(
                checkpoints
                    .iter()
                    .map(|(name, _)| *name)
                    .collect::<Vec<_>>(),
                [
                    "hydrate_route_entry",
                    "hydrate_after_catalogue",
                    "hydrate_after_misc",
                    "hydrate_after_files",
                    "hydrate_after_accounts",
                    "hydrate_after_decode",
                    "hydrate_after_baseline",
                    "hydrate_exit",
                ]
            );
            for (name, sample) in checkpoints {
                assert!(sample["current"].is_object());
                assert!(sample["save_digests"].is_u64());
                if name == "hydrate_after_baseline" || name == "hydrate_exit" {
                    assert!(sample["save_digests"].as_u64().unwrap() > 0);
                    assert!(sample["kind_cx_entries"].is_u64());
                }
                if cfg!(any(target_os = "macos", target_os = "linux")) {
                    assert!(sample["process_cpu_us"].is_u64());
                    let split = ["cpu_user_us", "cpu_sys_us"].map(|f| sample[f].as_u64().unwrap());
                    assert_eq!(
                        split[0] + split[1],
                        sample["process_cpu_us"].as_u64().unwrap()
                    );
                    assert!(sample["minor_faults"].is_u64() && sample["major_faults"].is_u64());
                }
            }
            drop(loaded);
        }
        abort_pass();
        std::fs::remove_dir_all(root).unwrap();
    }

    /// [regress] Nested growth custody loads preserve measurements already
    /// accumulated by the enclosing preparation/acquisition pass.
    #[test]
    fn nested_load_preserves_enclosing_pass_diagnostics() {
        let root = crate::test_scratch::canonical_private_dir("nested-v2-pass");
        let parent = root.join("snapshots/destinations").join("a".repeat(64));
        std::fs::create_dir_all(&parent).unwrap();
        let path = parent.join("claude_code-test-scan-index.json");
        let _route = route(SnapshotSource::ClaudeCode);
        let index = super::super::money_test_support::publish(&ScanIndex::default(), &path);
        let _pass = StateV2Pass::own(SnapshotSource::ClaudeCode);
        pass_start();
        phase("prepare");
        decoded(13, 0, 0);
        let (_, records) = capture(|| {
            ScanIndex::load(&path).unwrap();
            plateau(SnapshotSource::ClaudeCode);
        });
        let rows = plateau_rows(&records);
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert!(rows[0].1["decoded_per_pass"]["rows"]
            .as_u64()
            .is_some_and(|rows| rows >= 13));
        drop(index);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// [behaviour] In a pass, an event prints a row with only its own value
    /// and stage, memory and save-work samples print nothing until the one
    /// full pass-end row; outside a pass an event prints the full row.
    #[test]
    fn pass_samples_fold_into_the_pass_end_row() {
        let (pass_rows, outside) = with_fresh_passes(|| {
            let _route = route(SnapshotSource::Pi);
            activate(Some(SnapshotSource::Pi));
            let (_, pass_rows) = capture(|| {
                event("hold", &"synthetic_hold");
                drop(Window::begin("save"));
                phase("prepare");
                save_work(1, 1);
                decoded(5, 0, 0);
                event("hold", &"none");
                plateau(SnapshotSource::Pi);
            });
            let (_, outside) = capture(|| event("hold", &"none"));
            (pass_rows, outside)
        });
        let pass_rows = v2_rows(&pass_rows);
        assert_eq!(pass_rows.len(), 3, "{pass_rows:?}");
        assert!(pass_rows.iter().all(|(source, _)| *source == "pi"));
        assert_eq!(
            [pass_rows[0].1, pass_rows[1].1],
            [
                &serde_json::json!({"latest": {"hold": "synthetic_hold"}}),
                &serde_json::json!({"latest": {"hold": "none"}}),
            ]
        );
        let full = pass_rows[2].1;
        assert_eq!(full["decoded_per_pass"]["rows"], 5);
        assert!(full["stage_memory"].is_object() && full["latest"].is_object());
        assert!(full["save_dirty_rows"]["max"].is_u64());
        let outside = v2_rows(&outside);
        assert_eq!(outside.len(), 1, "{outside:?}");
        assert!(outside
            .iter()
            .all(|(_, row)| row["stage_memory"].is_object()
                && row["save_dirty_rows"]["max"].is_u64()));
    }

    /// [behaviour] Outside a pass, unchanged publishes print nothing; a
    /// changed latest prints once even if only non-latest samples follow.
    #[test]
    fn unchanged_outside_publish_is_suppressed() {
        let owner = Some(SnapshotSource::Pi);
        let records = with_fresh_passes(|| {
            let mut sticky = Sticky::default();
            capture(|| {
                publish(owner, &mut sticky, false);
                publish(owner, &mut sticky, false);
                sticky.latest.insert("synthetic", serde_json::json!(1));
                publish(owner, &mut sticky, false);
                sticky.save_dirty_rows.observe(3);
                publish(owner, &mut sticky, false);
            })
            .1
        });
        assert_eq!(records.len(), 2, "{records:?}");
        assert_eq!(records[0]["counts"]["latest"], serde_json::json!({}));
        assert_eq!(
            records[1]["counts"]["latest"],
            serde_json::json!({"synthetic": 1})
        );
    }

    /// [behaviour] Fresh stage-memory samples and one end row per pass print
    /// even when latest has not changed since the preceding full snapshot.
    #[test]
    fn memory_and_pass_end_rows_are_never_suppressed() {
        let owner = Some(SnapshotSource::Pi);
        let records = with_fresh_passes(|| {
            let _route = route(SnapshotSource::Pi);
            let mut sticky = Sticky::default();
            capture(|| {
                for name in ["prepare", "acquire", "select", "hydrate", "finish"] {
                    with_pass(owner, |pass| {
                        pass.stage_memory.insert(name, MemoryWindow::default())
                    });
                    publish(owner, &mut sticky, true);
                    publish(owner, &mut sticky, true);
                }
                for _ in 0..2 {
                    let _pass = StateV2Pass::own(SnapshotSource::Pi);
                    pass_start();
                    plateau(SnapshotSource::Pi);
                    plateau(SnapshotSource::Pi); // A finished pass cannot emit a second end row.
                }
            })
            .1
        });
        assert_eq!(records.len(), 12, "{records:?}");
        for record in &records[..10] {
            assert_eq!(record["counts"]["latest"], serde_json::json!({}));
            assert!(record["counts"]["stage_memory"]["prepare"]["current"].is_object());
        }
        for record in &records[10..] {
            let plateau = &record["counts"]["stage_memory"]["post_pass_plateau"];
            assert!(plateau.is_object());
            assert!(plateau.get("allocator_relief").is_none());
        }
    }

    /// [behaviour] Baseline gauges update latest without one-key rows in a
    /// pass; the pass-end snapshot still carries both measurements.
    #[test]
    fn baseline_gauges_only_print_in_the_pass_end_snapshot() {
        let records = with_fresh_passes(|| {
            let _route = route(SnapshotSource::Pi);
            capture(|| {
                let _pass = StateV2Pass::own(SnapshotSource::Pi);
                pass_start();
                baseline(Path::new("/synthetic-missing-baseline/scan-index.json"));
                plateau(SnapshotSource::Pi);
            })
            .1
        });
        assert_eq!(records.len(), 1, "{records:?}");
        let latest = records[0]["counts"]["latest"].as_object().unwrap();
        for name in ["baseline_age_s", "baseline_14day_escalation_alarm"] {
            assert!(latest.contains_key(name));
        }
        assert!(records[0]["counts"]["stage_memory"].is_object());
    }

    /// [behaviour] In a pass, Tail loads and stages print no row of their own;
    /// the pass-end row carries their counts, sums and maxima, then resets.
    #[test]
    fn pass_tail_rows_fold_into_the_pass_end_row() {
        take_thread_event_for_test("tail_load_tx_ms");
        let owner = Some(SnapshotSource::Pi);
        let (records, cleared) = with_fresh_passes(|| {
            let _route = route(SnapshotSource::Pi);
            activate(owner);
            let (_, records) = capture(|| {
                for (ms, bytes) in [(3, 10), (0, 0), (10, 100)] {
                    tail_load(ms, bytes);
                }
                tail_stage(2, 100, 100);
                tail_stage(5, 40, 100);
                plateau(SnapshotSource::Pi);
            });
            (records, pass_is_clear(owner))
        });
        let rows = v2_rows(&records);
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(
            rows[0].1["tail_per_pass"],
            serde_json::json!({
                "loads": 3, "load_bytes_sum": 110, "load_ms_sum": 13, "load_ms_max": 10,
                "stage_reports": 2, "stage_files_max": 5, "stage_bytes_max": 100,
            })
        );
        assert!(rows[0].1["latest"]["tail_stage"]["peak_bytes"].is_u64());
        assert!(cleared);
        assert!(take_thread_event_for_test("tail_load_tx_ms").is_none());
    }

    /// [behaviour] Outside a pass, each Tail load and stage prints the full
    /// row at once, as any other event.
    #[test]
    fn tail_rows_outside_a_pass_print_the_full_row() {
        let records = with_fresh_passes(|| {
            let _route = route(SnapshotSource::Pi);
            capture(|| {
                tail_load(7, 10);
                tail_stage(1, 2, 3);
            })
            .1
        });
        let rows = v2_rows(&records);
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert!(rows
            .iter()
            .all(|(_, row)| row["latest"].is_object() && row["stage_memory"].is_object()));
        assert_eq!(
            take_thread_event_for_test("tail_load_tx_ms"),
            Some(serde_json::json!(7))
        );
        assert_eq!(
            take_thread_event_for_test("tail_stage"),
            Some(serde_json::json!({"files": 1, "bytes": 2, "peak_bytes": 3}))
        );
    }

    /// [regress] The outer save window preserves CPU/wall in the pass-end record.
    #[test]
    fn stage_windows_carry_cpu_and_wall() {
        let (_, records) = capture(|| {
            with_fresh_passes(|| {
                let _route = route(SnapshotSource::Pi);
                activate(Some(SnapshotSource::Pi));
                {
                    let _window = Window::begin("save").unwrap();
                    drop(Stage::new(Kind::Save));
                }
                save_work(1, 1);
                plateau(SnapshotSource::Pi);
            });
            let mut window = crate::local_resource_diagnostics::StageSum::begin(
                "claude_code",
                "evidence_cross_root",
            );
            window.time(|| std::hint::black_box((0..10_000_u64).sum::<u64>()));
        });
        let rows = plateau_rows(&records);
        let save = &rows[0].1["stage_memory"]["save"];
        let cross = records
            .iter()
            .find(|record| record["stage"] == "evidence_cross_root")
            .map(|record| &record["observation"])
            .unwrap();
        assert!(save["wall_us"].is_u64() && cross["wall_elapsed_us"].is_u64());
        assert_eq!(
            save["disk_written_bytes"].is_u64(),
            cfg!(target_os = "macos")
        );
        if cfg!(any(target_os = "macos", target_os = "linux")) {
            assert!(save["cpu_us"].is_u64() && cross["shared_process_cpu_delta_us"].is_u64());
        }
    }

    /// [behaviour] Passes with no state-v2 index preserve even stale active
    /// v2 telemetry state.
    #[test]
    fn off_v2_passes_do_not_touch_v2_telemetry() {
        let claude = Some(SnapshotSource::ClaudeCode);
        let state = || {
            with_pass(claude, |pass| {
                (pass.active, pass.cpu_start, pass.written_start)
            })
        };
        let (result, records, before, after) = with_fresh_passes(|| {
            // Stale state must not authorize these bridges.
            with_pass(claude, |pass| {
                *pass = Pass {
                    active: true,
                    cpu_start: Some(7),
                    written_start: Some(13),
                    ..Default::default()
                }
            });
            let before = state();
            let (result, records) = capture(|| {
                crate::local_resource_diagnostics::source_prepare(
                    "claude_code",
                    || {
                        crate::local_resource_diagnostics::source_finish(
                            "claude_code",
                            false,
                            || Ok(17),
                        )
                    },
                    |_| false,
                )
            });
            (result, records, before, state())
        });
        assert_eq!(result.unwrap(), 17);
        assert_eq!(after, before);
        assert_eq!(
            records
                .iter()
                .map(|r| r["stage"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["source_finish", "source_prepare"]
        );
    }

    /// [behaviour] A store hydrate inside a prepare's hydrate stage stays its
    /// own nested stage, measured by the hydrate's one probe, and its
    /// checkpoints and rows carry that prepare's source, for a source other
    /// than Claude too.
    #[test]
    fn storage_hydrate_nests_inside_the_prepare_hydrate_stage() {
        use crate::snapshots::scan_index_persistence::Source;
        let root = crate::test_scratch::canonical_private_dir("nested-storage-hydrate");
        let (session, cold) = super::super::money_test_support::ColdSession::publish(
            Source::Codex,
            &ScanIndex::default(),
            &root,
        );
        drop(cold);
        let (loaded, records) = with_fresh_passes(|| {
            let records = capture(|| {
                let _scope = stage_memory::open(SnapshotSource::Codex);
                crate::local_resource_diagnostics::source_prepare(
                    "codex",
                    || {
                        let _hydrate = stage_memory::interval(stage_memory::Stage::Hydrate);
                        ScanIndex::load_inner(session.path(), Some(SnapshotSource::Codex)).unwrap()
                    },
                    |_| false,
                )
            });
            crate::local_resource_diagnostics::pass_ended("codex");
            records
        });
        drop(loaded);
        let prepare = records
            .iter()
            .find(|record| record["stage"] == "source_prepare")
            .unwrap();
        assert_eq!(prepare["source"], "codex");
        let stages = &prepare["counts"]["stage_memory"];
        assert!(stages["hydrate"]["wall_us"].is_u64());
        assert!(stages["hydrate"].get("within").is_none());
        assert_eq!(stages["storage_hydrate"]["within"], "hydrate");
        assert_eq!(stages["storage_hydrate"]["intervals"], 1);
        let checkpoints = &prepare["counts"]["stage_checkpoints"];
        for name in [
            "hydrate_route_entry",
            "hydrate_after_decode",
            "hydrate_exit",
        ] {
            assert_eq!(checkpoints[name]["within"], "hydrate", "{name}");
        }
        let rows = v2_rows(&records);
        assert!(!rows.is_empty());
        assert!(
            rows.iter().all(|(source, _)| *source == "codex"),
            "{rows:?}"
        );
        drop(session);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// [behaviour] Passes of two sources interleave on one thread: an earlier
    /// source's step runs after a later source's pass started. Each plateau
    /// row carries exactly its own source's counts, Tail totals, windows and
    /// alarms, and each pass ends once.
    #[test]
    fn interleaved_passes_keep_their_own_rows() {
        const ALARM: &str = "synthetic_interleaved_alarm";
        let (records, cleared) = with_fresh_passes(|| {
            let (_, records) = capture(|| {
                let claude = StateV2Pass::own(SnapshotSource::ClaudeCode);
                {
                    let _route = route(SnapshotSource::ClaudeCode);
                    pass_start();
                    phase("prepare");
                    decoded(3, 0, 0);
                    tail_load(4, 40);
                    event(ALARM, &1);
                }
                let codex = StateV2Pass::own(SnapshotSource::Codex);
                {
                    let _route = route(SnapshotSource::Codex);
                    pass_start();
                    decoded(5, 1, 0);
                    tail_stage(2, 20, 30);
                }
                {
                    // The earlier source's step after the later one started.
                    let _route = route(SnapshotSource::ClaudeCode);
                    decoded(7, 0, 0);
                    tail_load(6, 60);
                    drop(Window::begin("finish"));
                }
                codex.finish();
                claude.finish();
                // A source with no pass prints no row.
                StateV2Pass::own(SnapshotSource::Pi).finish();
            });
            let cleared = SnapshotSource::ALL.map(|source| pass_is_clear(Some(source)));
            (records, cleared)
        });
        let rows = plateau_rows(&records);
        assert_eq!(
            rows.iter().map(|(source, _)| *source).collect::<Vec<_>>(),
            ["codex", "claude_code"]
        );
        let windows = |counts: &serde_json::Value| -> Vec<String> {
            counts["stage_memory"]
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect()
        };
        let (codex, claude) = (rows[0].1, rows[1].1);
        assert_eq!(
            codex["decoded_per_pass"],
            serde_json::json!({"rows": 5, "headers": 1, "chunks": 0})
        );
        assert_eq!(
            codex["tail_per_pass"],
            serde_json::json!({
                "loads": 0, "load_bytes_sum": 0, "load_ms_sum": 0, "load_ms_max": 0,
                "stage_reports": 1, "stage_files_max": 2, "stage_bytes_max": 20,
            })
        );
        assert_eq!(windows(codex), ["post_pass_plateau"]);
        assert!(codex["latest"].get(ALARM).is_none());
        assert_eq!(
            claude["decoded_per_pass"],
            serde_json::json!({"rows": 10, "headers": 0, "chunks": 0})
        );
        assert_eq!(
            claude["tail_per_pass"],
            serde_json::json!({
                "loads": 2, "load_bytes_sum": 100, "load_ms_sum": 10, "load_ms_max": 6,
                "stage_reports": 0, "stage_files_max": 0, "stage_bytes_max": 0,
            })
        );
        assert_eq!(windows(claude), ["finish", "post_pass_plateau", "prepare"]);
        assert_eq!(claude["latest"][ALARM], 1);
        assert_eq!(cleared, [true; SnapshotSource::ALL.len()]);
    }

    /// [behaviour] A started state-v2 pass that ends without a finish, by a
    /// failed progress load, a refused collection step or an unwind, is
    /// retired by its owner: nothing of it is left and no plateau is owed.
    /// The next source's pass is unaffected and finishes once.
    #[test]
    fn abandoned_passes_retire_on_every_exit() {
        use crate::snapshots::scan_index_persistence::Source;
        let root = crate::test_scratch::canonical_private_dir("abandoned-v2-passes");
        let sessions = [Source::Claude, Source::Codex, Source::Pi].map(|source| {
            let (session, cold) = super::super::money_test_support::ColdSession::publish(
                source,
                &ScanIndex::default(),
                &root.join(source.snapshot().api_slug()),
            );
            drop(cold);
            (source.snapshot(), session)
        });
        let path = |wanted: SnapshotSource| {
            sessions
                .iter()
                .find(|(source, _)| *source == wanted)
                .map(|(_, session)| session.path().to_owned())
                .unwrap()
        };
        // The shared prepare's shape: a real store load starts the pass; an
        // error drops the owner, a returned frame carries it.
        let prepare = |source: SnapshotSource, fail: bool| {
            let _scope = stage_memory::open(source);
            let owner = StateV2Pass::own(source);
            let result = crate::local_resource_diagnostics::source_prepare(
                source.api_slug(),
                || {
                    let index = ScanIndex::load_inner(&path(source), Some(source)).unwrap();
                    assert!(!pass_is_clear(Some(source)), "a started pass");
                    if fail {
                        anyhow::bail!("synthetic progress failure");
                    }
                    Ok(index)
                },
                |_| false,
            );
            crate::local_resource_diagnostics::pass_ended(source.api_slug());
            result.map(|index| (index, owner))
        };
        let (records, cleared) = with_fresh_passes(|| {
            let mut cleared = Vec::new();
            let (_, records) = capture(|| {
                assert!(prepare(SnapshotSource::ClaudeCode, true).is_err());
                cleared.push(pass_is_clear(Some(SnapshotSource::ClaudeCode)));
                let refused = prepare(SnapshotSource::Codex, false).unwrap();
                {
                    let _route = route(SnapshotSource::Codex);
                    drop(refused);
                }
                cleared.push(pass_is_clear(Some(SnapshotSource::Codex)));
                let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let frame = prepare(SnapshotSource::Pi, false).unwrap();
                    let _route = route(SnapshotSource::Pi);
                    let _frame = frame;
                    panic!("synthetic collection failure");
                }));
                assert!(unwound.is_err());
                cleared.push(pass_is_clear(Some(SnapshotSource::Pi)));
                // No abandoned pass owes a plateau.
                for source in [
                    SnapshotSource::ClaudeCode,
                    SnapshotSource::Codex,
                    SnapshotSource::Pi,
                ] {
                    StateV2Pass(Some((source, std::thread::current().id()))).finish();
                }
                // The next pass finishes once.
                let (index, owner) = prepare(SnapshotSource::ClaudeCode, false).unwrap();
                let _route = route(SnapshotSource::ClaudeCode);
                owner.finish();
                drop(index);
                cleared.push(pass_is_clear(Some(SnapshotSource::ClaudeCode)));
            });
            (records, cleared)
        });
        assert_eq!(cleared, [true; 4]);
        let rows = plateau_rows(&records);
        assert_eq!(
            rows.iter().map(|(source, _)| *source).collect::<Vec<_>>(),
            ["claude_code"]
        );
        drop(sessions);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// [behaviour] Loads outside any prepare or collection step report their
    /// route's source, on success and on a refused load's hold row alike.
    #[test]
    fn off_pass_loads_carry_the_route_source() {
        use crate::snapshots::scan_index_persistence::Source;
        let root = crate::test_scratch::canonical_private_dir("off-pass-route-source");
        let (session, cold) = super::super::money_test_support::ColdSession::publish(
            Source::Codex,
            &ScanIndex::default(),
            &root,
        );
        drop(cold);
        assert_eq!(stage_memory::source(), None);
        let (loaded, loaded_rows) = capture(|| ScanIndex::load(session.path()).unwrap());
        // The standalone load is measured alone: one full row with its
        // hydrate window, decodes and `load_span`, and nothing left behind.
        let full = v2_rows(&loaded_rows)
            .into_iter()
            .filter(|(_, counts)| counts["stage_memory"]["hydrate"].is_object())
            .collect::<Vec<_>>();
        assert_eq!(full.len(), 1, "{loaded_rows:?}");
        let span = &full[0].1["latest"]["load_span"];
        assert!(span["duration_ms"].is_u64() && span["generation"].is_u64());
        assert!(full[0].1["decoded_per_pass"]["rows"].is_u64());
        assert!(full[0].1.get("pass_end").is_none());
        assert!(pass_is_clear(Some(SnapshotSource::Codex)));
        // A later off-pass event on the same thread prints at once.
        let (_, later) = capture(|| {
            let _route = route(SnapshotSource::Codex);
            event("hold", &"none");
        });
        let later = v2_rows(&later);
        assert_eq!(later.len(), 1, "{later:?}");
        assert_eq!(later[0].0, "codex");
        assert_eq!(later[0].1["latest"]["hold"], "none");
        assert!(later[0].1["stage_memory"]
            .as_object()
            .is_some_and(|windows| windows.is_empty()));
        super::super::poison_route_for_test(&loaded);
        let (refused, refused_rows) = capture(|| ScanIndex::load(session.path()));
        assert!(refused.is_err());
        assert_eq!(stage_memory::source(), None);
        for rows in [&loaded_rows, &refused_rows] {
            let rows = v2_rows(rows);
            assert!(!rows.is_empty());
            assert!(
                rows.iter().all(|(source, _)| *source == "codex"),
                "{rows:?}"
            );
        }
        assert!(
            v2_rows(&refused_rows)
                .iter()
                .any(|(_, counts)| counts["latest"]["hold"].is_string()),
            "{refused_rows:?}"
        );
        assert!(pass_is_clear(Some(SnapshotSource::Codex)));
        drop(loaded);
        drop(session);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// [behaviour] A continuation page on its own worker thread holds its own
    /// pass: its store load, decodes and acquire window carry its source,
    /// a completed page prints one `continuation_page` row (no plateau, no
    /// `unknown` row), a refused page prints none, and each leaves the
    /// worker clear for the next page.
    #[test]
    fn continuation_pages_report_on_their_own_pass() {
        use crate::snapshots::scan_index_persistence::Source;
        let root = crate::test_scratch::canonical_private_dir("continuation-v2-pass");
        let (session, cold) = super::super::money_test_support::ColdSession::publish(
            Source::Codex,
            &ScanIndex::default(),
            &root,
        );
        drop(cold);
        let path = session.path().to_owned();
        let codex = SnapshotSource::Codex;
        // The worker's shape: a fresh thread, the page's route and pass from
        // prepare through its last step.
        let page = |complete: bool| {
            let path = path.clone();
            std::thread::scope(|scope| {
                scope
                    .spawn(move || {
                        capture(|| {
                            let _route = route(codex);
                            let pass = StateV2Pass::own(codex);
                            let index = ScanIndex::load(&path).unwrap();
                            decoded(4, 0, 0);
                            drop(Window::begin("acquire"));
                            if complete {
                                pass.finish_continuation_page();
                            } else {
                                drop(pass);
                            }
                            drop(index);
                            pass_is_clear(Some(codex))
                        })
                    })
                    .join()
                    .unwrap()
            })
        };
        let (completed_clear, completed) = page(true);
        let (refused_clear, refused) = page(false);
        assert!(completed_clear && refused_clear);
        for rows in [&completed, &refused] {
            let rows = v2_rows(rows);
            assert!(!rows.is_empty());
            assert!(
                rows.iter().all(|(source, _)| *source == "codex"),
                "{rows:?}"
            );
        }
        let ends = |records: &[serde_json::Value]| {
            v2_rows(records)
                .into_iter()
                .filter(|(_, counts)| counts["pass_end"] == "continuation_page")
                .map(|(_, counts)| counts.clone())
                .collect::<Vec<_>>()
        };
        let end = ends(&completed);
        assert_eq!(end.len(), 1, "{completed:?}");
        assert!(end[0]["decoded_per_pass"]["rows"]
            .as_u64()
            .is_some_and(|rows| rows >= 4));
        let windows = end[0]["stage_memory"].as_object().unwrap();
        for window in [
            "hydrate",
            "hydrate_route_entry",
            "acquire",
            "continuation_page_end",
        ] {
            assert!(windows.contains_key(window), "{window}: {windows:?}");
        }
        assert!(!windows.contains_key("post_pass_plateau"));
        assert!(end[0].get("bytes_written_per_pass").is_some());
        assert!(ends(&refused).is_empty());
        assert!(plateau_rows(&completed).is_empty() && plateau_rows(&refused).is_empty());
        drop(session);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// [behaviour] A standalone load refused after its hydrate began keeps
    /// what it measured through its one row: the hydrate window, its entry
    /// checkpoint, its decodes and its own events only, never another
    /// operation's `load_span`. The same order as a refused bound load.
    #[test]
    fn a_refused_standalone_load_prints_what_it_measured() {
        let codex = Some(SnapshotSource::Codex);
        let earlier_span = serde_json::json!({"duration_ms": 1, "generation": 7});
        let (records, cleared) = with_fresh_passes(|| {
            let _route = route(SnapshotSource::Codex);
            let (_, records) = capture(|| {
                {
                    // An earlier load's span, now in the source's sticky map.
                    let _earlier = Load::begin();
                    event("load_span", &earlier_span);
                }
                let _load = Load::begin();
                {
                    let _hydrate = Stage::new(Kind::Hydrate);
                    hydrate_checkpoint(Checkpoint::RouteEntry, 0, None);
                    decoded(3, 1, 0);
                }
                event("hold", &"db_unavailable");
                abort_pass();
            });
            (records, pass_is_clear(codex))
        });
        let rows = v2_rows(&records);
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert_eq!(rows[0].1["latest"]["load_span"], earlier_span);
        let (source, row) = rows[1];
        assert_eq!(source, "codex");
        assert!(row["stage_memory"]["hydrate"]["wall_us"].is_u64());
        assert!(row["stage_memory"]["hydrate_route_entry"]["current"].is_object());
        assert_eq!(
            row["decoded_per_pass"],
            serde_json::json!({"rows": 3, "headers": 1, "chunks": 0})
        );
        assert_eq!(row["latest"], serde_json::json!({"hold": "db_unavailable"}));
        assert!(cleared);
    }

    /// [behaviour] A fresh publication through a standalone load keeps the
    /// events it reports before its pass starts (`orphan_removed`) on the
    /// load's one row, with the route that follows.
    #[test]
    fn a_fresh_standalone_publication_keeps_its_events() {
        let root = crate::test_scratch::canonical_private_dir("fresh-standalone-load");
        let parent = root.join("snapshots/destinations").join("a".repeat(64));
        std::fs::create_dir_all(&parent).unwrap();
        let path = parent.join("claude_code-test-scan-index.json");
        let claude = Some(SnapshotSource::ClaudeCode);
        let (records, cleared) = with_fresh_passes(|| {
            let _route = route(SnapshotSource::ClaudeCode);
            let (index, records) = capture(|| ScanIndex::load(&path).unwrap());
            drop(index);
            (records, pass_is_clear(claude))
        });
        let rows = v2_rows(&records);
        let (source, row) = *rows.last().expect("the load's row");
        assert_eq!(source, "claude_code");
        assert!(row["latest"].get("orphan_removed").is_some(), "{row}");
        assert_eq!(row["latest"]["route"], "v2");
        assert!(cleared);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// [behaviour] A pass handle moved to another thread holds nothing
    /// there: its finish and drop leave that thread's pass alone, and the
    /// creating thread's pass is retired only by its own thread's holder.
    #[test]
    fn a_moved_pass_handle_leaves_other_threads_alone() {
        let pi = Some(SnapshotSource::Pi);
        with_fresh_passes(|| {
            let moved = StateV2Pass::own(SnapshotSource::Pi);
            activate(pi);
            let (other_kept, _) = std::thread::scope(|scope| {
                scope
                    .spawn(move || {
                        activate(pi);
                        let (_, rows) = capture(|| moved.finish());
                        (!pass_is_clear(pi), rows)
                    })
                    .join()
                    .unwrap()
            });
            assert!(other_kept);
            // The creator's thread still holds its active pass.
            assert!(with_pass(pi, |pass| pass.active));
        });
    }

    /// [behaviour] Retained heap on the state_v2 row comes from the source's
    /// adapter: Claude flags census occupancy at 75% of the alarm base; the
    /// other sources keep none.
    #[test]
    fn retained_heap_comes_from_the_source_adapter() {
        use super::super::super::claude_request_census::{
            ClaudeRequestCensusRecord, ClaudeRequestCensusShape,
            CLAUDE_REQUEST_CENSUS_HASH_ALARM_BASE as BASE,
        };
        use crate::snapshots::durable_sources::DurableSource;
        let retained = |source: SnapshotSource, index: &ScanIndex| {
            (DurableSource::from_snapshot(source)
                .unwrap()
                .properties()
                .retained_heap)(index)
        };
        for (hashes, alarm) in [(BASE / 4 * 3 - 1, false), (BASE / 4 * 3, true)] {
            let mut index = ScanIndex::default();
            index.claude_request_census.insert_for_test(
                "/synthetic/projects/a.jsonl",
                ClaudeRequestCensusRecord::synthetic_for_test(
                    &"a".repeat(64),
                    1,
                    ClaudeRequestCensusShape::Exact,
                    (0..hashes as u64).collect(),
                ),
            );
            assert_eq!(
                retained(SnapshotSource::ClaudeCode, &index),
                Some(serde_json::json!({
                    "census_hashes": hashes as u64,
                    "census_occupancy_alarm": alarm,
                })),
                "{hashes}"
            );
            for source in [SnapshotSource::Codex, SnapshotSource::Pi] {
                assert_eq!(retained(source, &index), None);
            }
        }
    }
}
