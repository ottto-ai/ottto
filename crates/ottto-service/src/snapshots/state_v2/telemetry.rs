//! Counts, bytes and times only. Reuse local diagnostics and their bounded process sampler.
use super::*;
use crate::local_resource_diagnostics::stage_memory;
pub(super) use crate::local_resource_diagnostics::stage_memory::Checkpoint;
use crate::snapshots::SnapshotSource;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime};

#[derive(Default, Serialize)]
struct Stats {
    latest: BTreeMap<&'static str, serde_json::Value>,
    #[serde(skip)]
    last_printed_latest: Option<BTreeMap<&'static str, serde_json::Value>>,
    cpu_per_pass_us: Distribution,
    save_dirty_rows: Distribution,
    save_dirty_bytes: Distribution,
    rss_bytes: Rss,
    stage_memory: BTreeMap<&'static str, MemoryWindow>,
    retained_heap_bytes: BTreeMap<&'static str, RetainedHeap>,
    decoded_per_pass: Decoded,
    tail_per_pass: TailPass,
    bytes_written_per_pass: Option<u64>,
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
fn stats() -> &'static Mutex<Stats> {
    static STATS: OnceLock<Mutex<Stats>> = OnceLock::new();
    STATS.get_or_init(|| Mutex::new(Stats::default()))
}
pub(super) fn wal_checkpoint_counts(log: u64, done: u64) {
    if let Ok(mut stats) = stats().lock() {
        stats.latest.insert("wal_checkpoint_log_frames", log.into());
        stats.latest.insert("wal_checkpointed_frames", done.into());
    }
}
pub(super) fn event(name: &'static str, value: &impl Serialize) {
    if name == "route" {
        if let Ok(value) = serde_json::to_value(value) {
            PASS.with(|pass| pass.borrow_mut().active = matches!(value.as_str(), Some("v2")));
        }
    }
    #[cfg(test)]
    if let Ok(value) = serde_json::to_value(value) {
        THREAD_EVENTS.with(|events| events.borrow_mut().insert(name, value));
    }
    if let Ok(mut stats) = stats().lock() {
        let value = serde_json::to_value(value);
        if let Ok(value) = &value {
            stats.latest.insert(name, value.clone());
        }
        // Baseline gauges already ride the pass-end latest snapshot.
        if in_pass() {
            if let Ok(value) = value {
                if matches!(name, "baseline_age_s" | "baseline_14day_escalation_alarm") {
                    return;
                }
                crate::local_resource_diagnostics::state_v2(
                    None,
                    &serde_json::json!({ "latest": { name: value } }),
                );
            }
        } else {
            print_snapshot(&mut stats, None);
        }
    }
}
/// Report the publication once, outside the sticky latest-value gauges.
pub(super) fn old_state_ignored() {
    crate::local_resource_diagnostics::state_v2(
        None,
        &serde_json::json!({ "latest": { "old_state_ignored": 1 } }),
    );
}
/// The maintenance gauges' row, on the same stage and source as every other.
pub(super) fn maintenance(stats: &impl Serialize) {
    crate::local_resource_diagnostics::state_v2(None, stats);
}

/// Samples in this thread's pass fold into its full plateau row. Outside a
/// pass, omit unchanged latest snapshots except for fresh memory measurements.
fn publish(stats: &mut Stats, memory_sample: bool) {
    if !in_pass() && (memory_sample || stats.last_printed_latest.as_ref() != Some(&stats.latest)) {
        print_snapshot(stats, None);
    }
}
fn print_snapshot(stats: &mut Stats, source: Option<SnapshotSource>) {
    crate::local_resource_diagnostics::state_v2(source, &*stats);
    stats.last_printed_latest = Some(stats.latest.clone());
}
fn in_pass() -> bool {
    PASS.with(|pass| pass.borrow().active)
}
/// In a pass, a Tail load or stage folds into the pass-end row's
/// `tail_per_pass` and only updates `latest`; outside a pass it is an `event`.
fn tail_event(name: &'static str, value: &impl Serialize, fold: impl FnOnce(&mut TailPass)) {
    let folded = PASS.with(|pass| {
        let mut pass = pass.borrow_mut();
        if pass.active {
            fold(&mut pass.tail);
        }
        pass.active
    });
    if !folded {
        event(name, value);
    } else if let (Ok(value), Ok(mut stats)) = (serde_json::to_value(value), stats().lock()) {
        stats.latest.insert(name, value);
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
/// Test evidence only: the latest value of a content-free event.
#[cfg(test)]
pub(super) fn latest_for_test(name: &str) -> Option<serde_json::Value> {
    stats().lock().ok()?.latest.get(name).cloned()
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
pub(super) struct Stage {
    kind: Kind,
    probe: crate::local_resource_diagnostics::StateV2Probe,
    finished: bool,
    /// A hydrate inside a prepare is also that prepare's nested storage stage.
    _prepare: Option<stage_memory::Interval>,
}
impl Stage {
    pub(super) fn new(kind: Kind) -> Self {
        if matches!(kind, Kind::Hydrate) {
            start_hydrate();
        }
        Self {
            kind,
            probe: crate::local_resource_diagnostics::StateV2Probe::begin(),
            finished: false,
            _prepare: matches!(kind, Kind::Hydrate)
                .then(|| stage_memory::interval(stage_memory::Stage::StorageHydrate))
                .flatten(),
        }
    }
    fn record(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        let (cpu, steady, peak) = self.probe.finish();
        if let Ok(mut stats) = stats().lock() {
            stats.rss_bytes.steady = steady;
            stats.rss_bytes.peak = stats.rss_bytes.peak.into_iter().chain(peak).max();
            let (current, peak) = self.probe.memory();
            stats.stage_memory.insert(
                match self.kind {
                    Kind::Save => "save",
                    Kind::Hydrate => "hydrate",
                },
                MemoryWindow {
                    current,
                    peak,
                    cpu_us: cpu,
                    wall_us: Some(self.probe.wall_us()),
                    disk: self.probe.disk(),
                    ..Default::default()
                },
            );
            publish(&mut stats, true);
        }
    }
}
impl Drop for Stage {
    fn drop(&mut self) {
        self.record();
    }
}

fn start_hydrate() {
    // The first adopted load has no active runtime at prepare entry.
    // Start its v2 window here, after publication has been verified.
    if !PASS.with(|pass| pass.borrow().started) {
        pass_start();
    }
    PASS.with(|pass| pass.borrow_mut().active = true);
    initialize_pass();
}
/// Instantaneous counts-only checkpoints; CPU is cumulative process CPU, so
/// adjacent readings can be subtracted even across ACK work outside hydrate.
/// Inside a prepare the open stage-memory scope records the point too.
pub(super) fn hydrate_checkpoint(
    point: Checkpoint,
    save_digests: usize,
    cx: Option<&kinds::KindCx>,
) {
    stage_memory::checkpoint(point);
    if !PASS.with(|pass| pass.borrow().active) {
        return;
    }
    let name = point.name();
    initialize_pass();
    let cpu = crate::local_resource_diagnostics::state_v2_cpu();
    let window = MemoryWindow {
        current: crate::local_resource_diagnostics::state_v2_memory(),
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
    record_memory(name, window);
}

/// One verified row read: its stored bytes and, when the digest check
/// expanded a frame, the expansion's bytes (else the stored bytes again).
pub(super) fn row_read(stored: usize, expanded: Option<usize>) {
    stage_memory::gauge(stage_memory::Gauge::StoredRowBytes, stored as u64);
    stage_memory::gauge(
        stage_memory::Gauge::ExpandedRowBytes,
        expanded.unwrap_or(stored) as u64,
    );
}
/// The zstd decoder context's size after one frame expansion.
pub(super) fn decoder_context(bytes: usize) {
    stage_memory::gauge(stage_memory::Gauge::DecoderContextBytes, bytes as u64);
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
#[derive(Default)]
#[cfg_attr(test, derive(Clone, Debug, PartialEq))]
struct Pass {
    active: bool,
    started: bool,
    /// The source whose prepare or route started this pass, when known.
    source: Option<SnapshotSource>,
    /// Per source slot: a pass started here and its plateau row is still
    /// owed. Kept across another source's pass start.
    plateau_owed: [bool; 3],
    cpu_start: Option<u64>,
    written_start: Option<u64>,
    decoded: Decoded,
    tail: TailPass,
    acquire_sampled: bool,
    initialized: bool,
}
thread_local! {
    static PASS: std::cell::RefCell<Pass> = std::cell::RefCell::new(Pass::default());
}
pub(in super::super) fn pass_start() {
    let source = stage_memory::source_or(None);
    PASS.with(|pass| {
        let mut pass = pass.borrow_mut();
        let mut plateau_owed = pass.plateau_owed;
        if let Some(source) = source {
            plateau_owed[source.slot()] = true;
        }
        *pass = Pass {
            started: true,
            active: true,
            source,
            plateau_owed,
            cpu_start: crate::local_resource_diagnostics::state_v2_cpu_us(),
            written_start: process_written_bytes(),
            ..Default::default()
        }
    });
}
/// Failed v2 hydration cannot carry a baseline into a later preparation.
/// Another source's owed plateau survives.
pub(super) fn abort_pass() {
    PASS.with(|pass| {
        let mut pass = pass.borrow_mut();
        let mut plateau_owed = pass.plateau_owed;
        if let Some(source) = pass.source {
            plateau_owed[source.slot()] = false;
        }
        *pass = Pass {
            plateau_owed,
            ..Default::default()
        };
    });
}
pub(in super::super) fn phase(name: &'static str) {
    if !PASS.with(|pass| pass.borrow().active) {
        return;
    }
    initialize_pass();
    record_memory(
        name,
        MemoryWindow {
            current: crate::local_resource_diagnostics::state_v2_memory(),
            ..Default::default()
        },
    );
}
fn record_memory(name: &'static str, window: MemoryWindow) {
    if let Ok(mut stats) = stats().lock() {
        stats.stage_memory.insert(name, window);
        publish(&mut stats, true);
    }
}

pub(in super::super) fn acquired(index: &ScanIndex) {
    if !super::state_v2_growth_retention_active(index) {
        return;
    }
    let first = PASS.with(|pass| {
        let mut pass = pass.borrow_mut();
        pass.active = true;
        !std::mem::replace(&mut pass.acquire_sampled, true)
    });
    if first {
        phase("acquire");
    }
}
pub(in super::super) fn retained_pass_end(index: &ScanIndex) {
    if super::state_v2_growth_retention_active(index) {
        retained(index, "active_graph");
    }
}
/// One full row per finished pass of `source` on state v2; a completed pass
/// prints no second one. The per-pass counters belong to the pass that
/// started them: when another source's pass now holds this thread's
/// counters, the row carries none rather than theirs.
pub(in super::super) fn plateau(source: SnapshotSource) {
    let current = crate::local_resource_diagnostics::state_v2_memory();
    PASS.with(|pass| {
        let mut pass = pass.borrow_mut();
        let owned = pass.active && pass.source.is_none_or(|started| started == source);
        let owed = std::mem::take(&mut pass.plateau_owed[source.slot()]);
        if !owned && !owed {
            return;
        }
        if let Ok(mut stats) = stats().lock() {
            stats.stage_memory.insert(
                "post_pass_plateau",
                MemoryWindow {
                    current,
                    ..Default::default()
                },
            );
            if owned {
                if let Some(cpu) = pass
                    .cpu_start
                    .take()
                    .zip(crate::local_resource_diagnostics::state_v2_cpu_us())
                    .and_then(|(a, b)| b.checked_sub(a))
                {
                    stats.cpu_per_pass_us.observe(cpu);
                }
                stats.bytes_written_per_pass = pass
                    .written_start
                    .take()
                    .zip(process_written_bytes())
                    .and_then(|(a, b)| b.checked_sub(a));
                stats.decoded_per_pass = pass.decoded;
                stats.tail_per_pass = std::mem::take(&mut pass.tail);
            } else {
                stats.bytes_written_per_pass = None;
                stats.decoded_per_pass = Decoded::default();
                stats.tail_per_pass = TailPass::default();
            }
            print_snapshot(&mut stats, Some(source));
        }
        if owned {
            pass.active = false;
            pass.started = false;
        }
    });
}
/// Successful physical decodes, including repeated reads for checks/encoding.
/// Thread-local counters never carry record keys and reset at prepare.
pub(super) fn decoded(rows: u64, headers: u64, chunks: u64) {
    #[cfg(all(test, unix))]
    crate::snapshots::resource_fixture::record_hydrated(rows);
    PASS.with(|pass| {
        let mut pass = pass.borrow_mut();
        pass.decoded.rows = pass.decoded.rows.saturating_add(rows);
        pass.decoded.headers = pass.decoded.headers.saturating_add(headers);
        pass.decoded.chunks = pass.decoded.chunks.saturating_add(chunks);
    });
}

#[derive(Default, Serialize)]
struct RetainedHeap {
    /// Request hashes the census holds, and the one occupancy alarm: at
    /// least 75% of `CLAUDE_REQUEST_CENSUS_HASH_ALARM_BASE`. Nothing is capped.
    census_hashes: u64,
    census_occupancy_alarm: bool,
}
pub(super) fn retained(index: &ScanIndex, owner: &'static str) {
    initialize_pass();
    let observation = retained_heap(index);
    if let Ok(mut stats) = stats().lock() {
        stats.retained_heap_bytes.insert(owner, observation);
        publish(&mut stats, false);
    }
}
fn retained_heap(index: &ScanIndex) -> RetainedHeap {
    let hashes = index.claude_request_census.hash_total();
    RetainedHeap {
        census_hashes: hashes as u64,
        census_occupancy_alarm: hashes
            >= super::super::claude_request_census::CLAUDE_REQUEST_CENSUS_HASH_ALARM_BASE / 4 * 3,
    }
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
/// RAII stage window; fixed label, two bounded shared samplers, no identifiers.
pub(in super::super) struct Window {
    name: &'static str,
    probe: crate::local_resource_diagnostics::StateV2Probe,
}
impl Window {
    pub(in super::super) fn begin(name: &'static str) -> Option<Self> {
        if !PASS.with(|p| p.borrow().active) {
            return None;
        }
        initialize_pass();
        Some(Self {
            name,
            probe: crate::local_resource_diagnostics::StateV2Probe::begin(),
        })
    }
}
impl Drop for Window {
    fn drop(&mut self) {
        let (cpu, _, _) = self.probe.finish();
        let (current, peak) = self.probe.memory();
        if let Ok(mut stats) = stats().lock() {
            stats.stage_memory.insert(
                self.name,
                MemoryWindow {
                    current,
                    peak,
                    cpu_us: cpu,
                    wall_us: Some(self.probe.wall_us()),
                    disk: self.probe.disk(),
                    ..Default::default()
                },
            );
            publish(&mut stats, true);
        }
    }
}
fn initialize_pass() {
    let first = PASS.with(|pass| !std::mem::replace(&mut pass.borrow_mut().initialized, true));
    if first {
        if let Ok(mut stats) = stats().lock() {
            stats.stage_memory.clear();
            stats.retained_heap_bytes.clear();
        }
    }
}

pub(in super::super) fn acquire_window(index: &ScanIndex) -> Option<Window> {
    if !super::state_v2_growth_retention_active(index) || PASS.with(|p| p.borrow().acquire_sampled)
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
    if let Ok(mut stats) = stats().lock() {
        stats.save_dirty_rows.observe(rows);
        stats.save_dirty_bytes.observe(bytes);
        publish(&mut stats, false);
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

    /// [behaviour] Cold and reused loads emit the hydrate checkpoints in order.
    #[test]
    fn hydrate_checkpoints_follow_load_order() {
        let root = crate::test_scratch::canonical_private_dir("hydrate-checkpoints");
        let parent = root.join("snapshots/destinations").join("a".repeat(64));
        std::fs::create_dir_all(&parent).unwrap();
        let path = parent.join("claude_code-test-scan-index.json");
        abort_pass();
        THREAD_CHECKPOINTS.with(|checkpoints| checkpoints.borrow_mut().clear());
        ScanIndex::load(&path).unwrap();
        // First-install adoption starts the native pass; checkpoints outside
        // a pass still do nothing. Remove this seed before the cold fixture.
        abort_pass();
        super::super::erase_published(&path);
        THREAD_CHECKPOINTS.with(|checkpoints| checkpoints.borrow_mut().clear());
        hydrate_checkpoint(Checkpoint::HydrateRouteEntry, 0, None);
        assert_eq!(PASS.with(|pass| pass.borrow().clone()), Pass::default());
        THREAD_CHECKPOINTS.with(|checkpoints| assert!(checkpoints.borrow().is_empty()));
        for cold in [true, false] {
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
        let index = super::super::money_test_support::publish(&ScanIndex::default(), &path);
        pass_start();
        phase("prepare");
        decoded(13, 0, 0);
        let (_, records) = crate::local_resource_diagnostics::capture(|| {
            ScanIndex::load(&path).unwrap();
            plateau(SnapshotSource::ClaudeCode);
        });
        let record = records
            .iter()
            .rev()
            .find(|record| record["stage"] == "state_v2")
            .unwrap();
        assert!(record["counts"]["decoded_per_pass"]["rows"]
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
        let previous = PASS.with(|pass| {
            std::mem::replace(
                &mut *pass.borrow_mut(),
                Pass {
                    active: true,
                    ..Default::default()
                },
            )
        });
        let (_, pass_rows) = crate::local_resource_diagnostics::capture(|| {
            event("hold", &"synthetic_hold");
            drop(Window::begin("save"));
            phase("prepare");
            save_work(1, 1);
            decoded(5, 0, 0);
            event("hold", &"none");
            plateau(SnapshotSource::ClaudeCode);
        });
        let (_, outside) = crate::local_resource_diagnostics::capture(|| {
            event("hold", &"none");
        });
        PASS.with(|pass| *pass.borrow_mut() = previous);
        let rows = |records: Vec<serde_json::Value>| {
            records
                .into_iter()
                .filter(|record| record["stage"] == "state_v2")
                .map(|record| record["counts"].clone())
                .collect::<Vec<_>>()
        };
        let pass_rows = rows(pass_rows);
        assert_eq!(pass_rows.len(), 3, "{pass_rows:?}");
        assert_eq!(
            pass_rows[..2],
            [
                serde_json::json!({"latest": {"hold": "synthetic_hold"}}),
                serde_json::json!({"latest": {"hold": "none"}}),
            ]
        );
        let full = &pass_rows[2];
        assert_eq!(full["decoded_per_pass"]["rows"], 5);
        assert!(full["stage_memory"].is_object() && full["latest"].is_object());
        assert!(full["save_dirty_rows"]["max"].is_u64());
        let outside = rows(outside);
        assert_eq!(outside.len(), 1, "{outside:?}");
        assert!(outside
            .iter()
            .all(|row| row["stage_memory"].is_object() && row["save_dirty_rows"]["max"].is_u64()));
    }

    /// [behaviour] Outside a pass, unchanged publishes print nothing; a
    /// changed latest prints once even if only non-latest samples follow.
    #[test]
    fn unchanged_outside_publish_is_suppressed() {
        let previous = PASS.with(|pass| std::mem::take(&mut *pass.borrow_mut()));
        let mut stats = Stats::default();
        let (_, records) = crate::local_resource_diagnostics::capture(|| {
            publish(&mut stats, false);
            publish(&mut stats, false);
            stats.latest.insert("synthetic", serde_json::json!(1));
            publish(&mut stats, false);
            stats.save_dirty_rows.observe(3);
            publish(&mut stats, false);
        });
        PASS.with(|pass| *pass.borrow_mut() = previous);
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
        let previous = PASS.with(|pass| std::mem::take(&mut *pass.borrow_mut()));
        let mut stats = Stats::default();
        let (_, records) = crate::local_resource_diagnostics::capture(|| {
            for name in ["prepare", "acquire", "select", "hydrate", "finish"] {
                stats.stage_memory.insert(name, MemoryWindow::default());
                publish(&mut stats, true);
                publish(&mut stats, true);
            }
            for _ in 0..2 {
                pass_start();
                plateau(SnapshotSource::ClaudeCode);
                plateau(SnapshotSource::ClaudeCode); // A completed pass cannot emit a second end row.
            }
        });
        PASS.with(|pass| *pass.borrow_mut() = previous);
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
        let previous = PASS.with(|pass| std::mem::take(&mut *pass.borrow_mut()));
        let (_, records) = crate::local_resource_diagnostics::capture(|| {
            pass_start();
            baseline(Path::new("/synthetic-missing-baseline/scan-index.json"));
            plateau(SnapshotSource::ClaudeCode);
        });
        PASS.with(|pass| *pass.borrow_mut() = previous);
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
        let previous = PASS.with(|pass| {
            std::mem::replace(
                &mut *pass.borrow_mut(),
                Pass {
                    active: true,
                    ..Default::default()
                },
            )
        });
        let (_, records) = crate::local_resource_diagnostics::capture(|| {
            for (ms, bytes) in [(3, 10), (0, 0), (10, 100)] {
                tail_load(ms, bytes);
            }
            tail_stage(2, 100, 100);
            tail_stage(5, 40, 100);
            plateau(SnapshotSource::ClaudeCode);
        });
        let tail = PASS.with(|pass| std::mem::replace(&mut *pass.borrow_mut(), previous).tail);
        let rows: Vec<_> = records
            .into_iter()
            .filter(|record| record["stage"] == "state_v2")
            .map(|record| record["counts"].clone())
            .collect();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(
            rows[0]["tail_per_pass"],
            serde_json::json!({
                "loads": 3, "load_bytes_sum": 110, "load_ms_sum": 13, "load_ms_max": 10,
                "stage_reports": 2, "stage_files_max": 5, "stage_bytes_max": 100,
            })
        );
        assert!(rows[0]["latest"]["tail_stage"]["peak_bytes"].is_u64());
        assert_eq!(tail, TailPass::default());
        assert!(take_thread_event_for_test("tail_load_tx_ms").is_none());
    }

    /// [behaviour] Outside a pass, each Tail load and stage prints the full
    /// row at once, as any other event.
    #[test]
    fn tail_rows_outside_a_pass_print_the_full_row() {
        let previous = PASS.with(|pass| std::mem::take(&mut *pass.borrow_mut()));
        let (_, records) = crate::local_resource_diagnostics::capture(|| {
            tail_load(7, 10);
            tail_stage(1, 2, 3);
        });
        PASS.with(|pass| *pass.borrow_mut() = previous);
        let rows: Vec<_> = records
            .into_iter()
            .filter(|record| record["stage"] == "state_v2")
            .map(|record| record["counts"].clone())
            .collect();
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert!(rows
            .iter()
            .all(|row| row["latest"].is_object() && row["stage_memory"].is_object()));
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
        let (_, records) = crate::local_resource_diagnostics::capture(|| {
            let previous = PASS.with(|pass| {
                std::mem::replace(
                    &mut *pass.borrow_mut(),
                    Pass {
                        active: true,
                        ..Default::default()
                    },
                )
            });
            {
                let _window = Window::begin("save").unwrap();
                drop(Stage::new(Kind::Save));
            }
            save_work(1, 1);
            plateau(SnapshotSource::ClaudeCode);
            PASS.with(|pass| *pass.borrow_mut() = previous);
            let mut window = crate::local_resource_diagnostics::StageSum::begin(
                "claude_code",
                "evidence_cross_root",
            );
            window.time(|| std::hint::black_box((0..10_000_u64).sum::<u64>()));
        });
        let save = records
            .iter()
            .rev()
            .find(|record| record["stage"] == "state_v2")
            .map(|record| &record["counts"]["stage_memory"]["save"])
            .unwrap();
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

    /// [behaviour] Claude passes with no route preserve even stale active v2 telemetry state.
    #[test]
    fn off_claude_passes_do_not_touch_v2_telemetry() {
        // Stale state from a different source must not authorize these bridges.
        let previous = PASS.with(|pass| {
            std::mem::replace(
                &mut *pass.borrow_mut(),
                Pass {
                    active: true,
                    cpu_start: Some(7),
                    written_start: Some(13),
                    initialized: true,
                    ..Default::default()
                },
            )
        });
        let before = PASS.with(|pass| pass.borrow().clone());
        let (result, records) = crate::local_resource_diagnostics::capture(|| {
            crate::local_resource_diagnostics::source_prepare(
                "claude_code",
                || {
                    crate::local_resource_diagnostics::source_finish("claude_code", false, || {
                        Ok(17)
                    })
                },
                |_| false,
            )
        });
        let after = PASS.with(|pass| std::mem::replace(&mut *pass.borrow_mut(), previous));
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
    /// own nested stage, and its checkpoints and rows carry that prepare's
    /// source, for a source other than Claude too.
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
        let previous = PASS.with(|pass| std::mem::take(&mut *pass.borrow_mut()));
        let (loaded, records) = crate::local_resource_diagnostics::capture(|| {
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
        PASS.with(|pass| *pass.borrow_mut() = previous);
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
        let rows: Vec<_> = records
            .iter()
            .filter(|record| record["stage"] == "state_v2")
            .collect();
        assert!(!rows.is_empty());
        assert!(rows.iter().all(|row| row["source"] == "codex"), "{rows:?}");
        drop(session);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// [behaviour] Interleaved state-v2 passes of two sources each print one
    /// plateau row under their own source; only the pass that holds this
    /// thread's counters reports them, and a source with no pass prints none.
    #[test]
    fn plateau_prints_once_per_state_v2_source() {
        let previous = PASS.with(|pass| std::mem::take(&mut *pass.borrow_mut()));
        let (_, records) = crate::local_resource_diagnostics::capture(|| {
            for source in [SnapshotSource::ClaudeCode, SnapshotSource::Codex] {
                let _route = stage_memory::route(source);
                pass_start();
            }
            decoded(3, 0, 0);
            for source in [
                SnapshotSource::ClaudeCode,
                SnapshotSource::Codex,
                SnapshotSource::Pi,
            ] {
                plateau(source);
                plateau(source);
            }
        });
        PASS.with(|pass| *pass.borrow_mut() = previous);
        let rows: Vec<_> = records
            .iter()
            .filter(|record| record["stage"] == "state_v2")
            .map(|record| (record["source"].as_str().unwrap(), &record["counts"]))
            .collect();
        assert_eq!(
            rows.iter().map(|(source, _)| *source).collect::<Vec<_>>(),
            ["claude_code", "codex"]
        );
        for (_, counts) in &rows {
            assert!(counts["stage_memory"]["post_pass_plateau"]["current"].is_object());
        }
        // Codex started last, so it holds the counters; Claude's row has none.
        assert_eq!(rows[0].1["decoded_per_pass"]["rows"], 0);
        assert!(rows[0].1["bytes_written_per_pass"].is_null());
        assert_eq!(rows[1].1["decoded_per_pass"]["rows"], 3);
    }

    /// [behaviour] The existing state_v2 line flags census occupancy at 75%
    /// of the alarm base.
    #[test]
    fn state_v2_line_flags_census_occupancy_at_75pct() {
        use super::super::super::claude_request_census::{
            ClaudeRequestCensusRecord, ClaudeRequestCensusShape,
            CLAUDE_REQUEST_CENSUS_HASH_ALARM_BASE as BASE,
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
            let observation = retained_heap(&index);
            assert_eq!(observation.census_hashes, hashes as u64);
            assert_eq!(observation.census_occupancy_alarm, alarm, "{hashes}");
            let json = serde_json::to_value(&observation).unwrap();
            assert_eq!(json["census_occupancy_alarm"], alarm);
        }
    }
}
