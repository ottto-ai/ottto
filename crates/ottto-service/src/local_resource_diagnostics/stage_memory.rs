//! One stage-memory scope per prepare, shared by every source: fixed stage intervals, instant checkpoints and gauges, reported on that prepare's `source_prepare` row.
//!
//! The scope is thread-local and fixed-size: prepare runs to completion on
//! its thread, while collection steps of different sources interleave there.
//! It reuses the shared 50 ms footprint sampler and holds no heap. Storage
//! code supplies counts into whichever scope is open; outside a scope, a
//! route tag names the source a storage event belongs to. Scopes do not
//! nest: storage work inside a prepare records into the interval the prepare
//! has open, and a second `open` replaces the first scope.
use super::{footprint, wall_us, StateV2Memory};
use crate::snapshots::SnapshotSource;
use serde::Serialize;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::time::Instant;

/// Fixed prepare stages. The top-level stages run in this order on the shared
/// prepare path; a nested stage records the top-level stage it ran within and
/// stays a separate entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    /// Relay token, activity hint, status, policy and cadence gate, roots and upload context.
    RpcStatus,
    /// Custody check and scan-index load.
    Hydrate,
    /// Upload-progress lock and read, up to any first import.
    Progress,
    /// A route's first upload-progress import and its commit, when it has no
    /// progress rows yet.
    ProgressImport,
    /// Recovery, claims and their saves, up to the committed index clone.
    Claims,
    /// The committed index clone alone.
    IndexClone,
    /// Scan construction after the clone, including selection.
    ScanSetup,
    /// Nested: one state-v2 store hydrate.
    StorageHydrate,
    /// Nested: the selector building the first scan frame.
    Select,
}
const STAGES: usize = 9;
impl Stage {
    fn name(self) -> &'static str {
        match self {
            Self::RpcStatus => "rpc_status",
            Self::Hydrate => "hydrate",
            Self::Progress => "progress",
            Self::ProgressImport => "progress_import",
            Self::Claims => "claims",
            Self::IndexClone => "index_clone",
            Self::ScanSetup => "scan_setup",
            Self::StorageHydrate => "storage_hydrate",
            Self::Select => "select",
        }
    }
    fn nested(self) -> bool {
        matches!(self, Self::StorageHydrate | Self::Select)
    }
}

/// Fixed instant checkpoints: the state-v2 hydrate boundaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Checkpoint {
    HydrateRouteEntry,
    HydrateAfterCatalogue,
    HydrateAfterMisc,
    HydrateAfterFiles,
    HydrateAfterAccounts,
    HydrateAfterDecode,
    HydrateAfterBaseline,
    HydrateExit,
}
const CHECKPOINTS: usize = 8;
impl Checkpoint {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::HydrateRouteEntry => "hydrate_route_entry",
            Self::HydrateAfterCatalogue => "hydrate_after_catalogue",
            Self::HydrateAfterMisc => "hydrate_after_misc",
            Self::HydrateAfterFiles => "hydrate_after_files",
            Self::HydrateAfterAccounts => "hydrate_after_accounts",
            Self::HydrateAfterDecode => "hydrate_after_decode",
            Self::HydrateAfterBaseline => "hydrate_after_baseline",
            Self::HydrateExit => "hydrate_exit",
        }
    }
}

/// Fixed shared gauges, each the largest value seen in the prepare and
/// recorded where its unit is known. A source's own fields are adapter
/// fields (`adapter_count`, `adapter_label`), named by that source's adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Gauge {
    /// State-v2 store: a verified row's stored bytes.
    StoredRowBytes,
    /// State-v2 store: that row's bytes after the digest check's expansion.
    ExpandedRowBytes,
    /// State-v2 codec: the decoder context's size after a frame expansion.
    DecoderContextBytes,
    /// State-v2 progress: the reassembled upload ledger's bytes.
    LedgerBytes,
    /// The pass: files in the index at the committed clone.
    IndexedFiles,
    /// The pass: files the selector chose for the first page.
    SelectedFiles,
    /// The pass: homes the agent status collection reported for scanning.
    StatusHomes,
    /// The pass: home bindings the agent status collection reported.
    StatusBindings,
    /// The pass: scan roots the prepare resolved.
    ScanRoots,
}
const GAUGES: usize = 9;
impl Gauge {
    fn name(self) -> &'static str {
        match self {
            Self::StoredRowBytes => "max_stored_row_bytes",
            Self::ExpandedRowBytes => "max_expanded_row_bytes",
            Self::DecoderContextBytes => "decoder_context_high_water_bytes",
            Self::LedgerBytes => "max_ledger_bytes",
            Self::IndexedFiles => "indexed_files",
            Self::SelectedFiles => "selected_files",
            Self::StatusHomes => "status_homes",
            Self::StatusBindings => "status_bindings",
            Self::ScanRoots => "scan_roots",
        }
    }
}
/// Adapter fields one prepare keeps; a further name is not recorded.
const ADAPTER_FIELDS: usize = 6;
/// An adapter field's value: a count kept at its largest, or a bounded label
/// kept as last set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
enum AdapterValue {
    Count(u64),
    Label(&'static str),
}
const ALL_STAGES: [Stage; STAGES] = [
    Stage::RpcStatus,
    Stage::Hydrate,
    Stage::Progress,
    Stage::ProgressImport,
    Stage::Claims,
    Stage::IndexClone,
    Stage::ScanSetup,
    Stage::StorageHydrate,
    Stage::Select,
];
const ALL_GAUGES: [Gauge; GAUGES] = [
    Gauge::StoredRowBytes,
    Gauge::ExpandedRowBytes,
    Gauge::DecoderContextBytes,
    Gauge::LedgerBytes,
    Gauge::IndexedFiles,
    Gauge::SelectedFiles,
    Gauge::StatusHomes,
    Gauge::StatusBindings,
    Gauge::ScanRoots,
];
const ALL_CHECKPOINTS: [Checkpoint; CHECKPOINTS] = [
    Checkpoint::HydrateRouteEntry,
    Checkpoint::HydrateAfterCatalogue,
    Checkpoint::HydrateAfterMisc,
    Checkpoint::HydrateAfterFiles,
    Checkpoint::HydrateAfterAccounts,
    Checkpoint::HydrateAfterDecode,
    Checkpoint::HydrateAfterBaseline,
    Checkpoint::HydrateExit,
];

/// One stage's measurements. A stage reached more than once keeps its first
/// start and nesting, the highest peak, its last end and summed wall time.
#[derive(Clone, Copy, Debug, Serialize)]
struct Row {
    #[serde(skip_serializing_if = "Option::is_none")]
    start_footprint_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peak_footprint_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    end_footprint_bytes: Option<u64>,
    footprint_samples: u64,
    /// Estimated percent of the wall time the periodic samples covered,
    /// 0..=100: each sample counts as one 50 ms tick, capped at its
    /// interval's own wall time.
    coverage_pct: u64,
    wall_us: u64,
    intervals: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    within: Option<&'static str>,
    #[serde(skip)]
    covered_us: u64,
}
impl Row {
    fn merge(
        previous: Option<Self>,
        span: footprint::Span,
        wall: u64,
        within: Option<Stage>,
    ) -> Self {
        let mut row = previous.unwrap_or(Self {
            start_footprint_bytes: span.start,
            peak_footprint_bytes: None,
            end_footprint_bytes: None,
            footprint_samples: 0,
            coverage_pct: 0,
            wall_us: 0,
            intervals: 0,
            within: within.map(Stage::name),
            covered_us: 0,
        });
        row.peak_footprint_bytes = row.peak_footprint_bytes.max(span.peak);
        row.end_footprint_bytes = span.end;
        row.footprint_samples = row.footprint_samples.saturating_add(span.samples);
        row.wall_us = row.wall_us.saturating_add(wall);
        // A short interval that straddles one shared tick covers at most
        // its own duration.
        row.covered_us = row.covered_us.saturating_add(span.covered_us.min(wall));
        row.coverage_pct = if row.wall_us == 0 {
            0
        } else {
            (row.covered_us.saturating_mul(100) / row.wall_us).min(100)
        };
        row.intervals = row.intervals.saturating_add(1);
        row
    }
}

/// One checkpoint: time since the scope opened, the current footprint and
/// the top-level stage it fell in. A repeated checkpoint keeps its first
/// reading and counts the repeats.
#[derive(Clone, Copy, Debug, Serialize)]
struct Point {
    at_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    footprint_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    within: Option<&'static str>,
    count: u64,
}

struct Scope {
    source: SnapshotSource,
    opened: Instant,
    running: Option<Stage>,
    stages: [Option<Row>; STAGES],
    checkpoints: [Option<Point>; CHECKPOINTS],
    gauges: [Option<u64>; GAUGES],
    adapter: [Option<(&'static str, AdapterValue)>; ADAPTER_FIELDS],
}
struct Thread {
    /// Bumped at every open: an interval records only into the scope it began in.
    epoch: u64,
    scope: Option<Scope>,
    route: Option<SnapshotSource>,
}
thread_local! {
    static THREAD: RefCell<Thread> = const {
        RefCell::new(Thread {
            epoch: 0,
            scope: None,
            route: None,
        })
    };
}
fn with_scope(f: impl FnOnce(&mut Scope)) {
    let _ = THREAD.try_with(|thread| {
        if let Some(scope) = thread.borrow_mut().scope.as_mut() {
            f(scope);
        }
    });
}
/// Whether this thread has an open prepare scope. Measurements that cost
/// work of their own run only then.
pub(crate) fn active() -> bool {
    THREAD
        .try_with(|thread| thread.borrow().scope.is_some())
        .unwrap_or(false)
}

/// Clears its scope when dropped, unwinding included, so nothing a prepare
/// recorded reaches a later one. Not `Send`: the scope belongs to this thread.
pub(crate) struct ScopeGuard {
    epoch: u64,
    _thread: PhantomData<*const ()>,
}
impl Drop for ScopeGuard {
    fn drop(&mut self) {
        let _ = THREAD.try_with(|thread| {
            let mut thread = thread.borrow_mut();
            if thread.epoch == self.epoch {
                thread.scope = None;
            }
        });
    }
}
/// Opens `source`'s prepare scope on this thread, replacing any other.
pub(crate) fn open(source: SnapshotSource) -> ScopeGuard {
    let epoch = THREAD.with(|thread| {
        let mut thread = thread.borrow_mut();
        thread.epoch = thread.epoch.wrapping_add(1);
        thread.scope = Some(Scope {
            source,
            opened: Instant::now(),
            running: None,
            stages: [None; STAGES],
            checkpoints: [None; CHECKPOINTS],
            gauges: [None; GAUGES],
            adapter: [None; ADAPTER_FIELDS],
        });
        thread.epoch
    });
    ScopeGuard {
        epoch,
        _thread: PhantomData,
    }
}

/// Where and when a stage interval began, and in which scope. A caller that
/// already samples the footprint over the interval records that span into
/// the stage, so one interval takes one sampler slot. Not `Send`: the epoch
/// is this thread's.
pub(super) struct Mark {
    stage: Stage,
    epoch: u64,
    within: Option<Stage>,
    started: Instant,
    _thread: PhantomData<*const ()>,
}
/// Starts `stage` in this thread's open scope; `None` without one. A
/// top-level stage that starts while another is still open records that one
/// as `within`; the ordinary prepare path never does.
pub(super) fn mark(stage: Stage) -> Option<Mark> {
    let (epoch, within) = THREAD
        .try_with(|thread| {
            let mut thread = thread.borrow_mut();
            let epoch = thread.epoch;
            let scope = thread.scope.as_mut()?;
            let within = if stage.nested() {
                scope.running
            } else {
                scope.running.replace(stage)
            };
            Some((epoch, within))
        })
        .ok()
        .flatten()?;
    Some(Mark {
        stage,
        epoch,
        within,
        started: Instant::now(),
        _thread: PhantomData,
    })
}
impl Mark {
    /// Stops the interval and records it with `span` into the scope it began
    /// in, if that scope is still open. Unwinding records nothing.
    pub(super) fn record(self, span: footprint::Span) {
        if std::thread::panicking() {
            return;
        }
        let wall = wall_us(self.started);
        let _ = THREAD.try_with(|thread| {
            let mut thread = thread.borrow_mut();
            if thread.epoch != self.epoch {
                return;
            }
            let Some(scope) = thread.scope.as_mut() else {
                return;
            };
            if !self.stage.nested() && scope.running == Some(self.stage) {
                scope.running = self.within;
            }
            let slot = &mut scope.stages[self.stage as usize];
            let previous = slot.take();
            *slot = Some(Row::merge(previous, span, wall, self.within));
        });
    }
}

/// An open stage interval with its own footprint sampler slot. Dropping it
/// stops it and records it into the scope it began in, if that scope is
/// still open; unwinding records nothing. Not `Send`, like the scope.
pub(crate) struct Interval {
    mark: Option<Mark>,
    footprint: Option<footprint::Stage>,
}
/// Starts `stage` in this thread's open scope; `None` without one, so no
/// sampler slot is taken outside a prepare.
pub(crate) fn interval(stage: Stage) -> Option<Interval> {
    let mark = mark(stage)?;
    Some(Interval {
        mark: Some(mark),
        footprint: footprint::Stage::begin(),
    })
}
impl Drop for Interval {
    fn drop(&mut self) {
        let Some(mark) = self.mark.take() else {
            return;
        };
        if std::thread::panicking() {
            return;
        }
        let span = self
            .footprint
            .as_ref()
            .map(|footprint| footprint.finish().span())
            .unwrap_or_default();
        mark.record(span);
    }
}

/// Records `point` at `memory`, a reading the caller already took, in this
/// thread's open scope.
pub(crate) fn checkpoint(point: Checkpoint, memory: StateV2Memory) {
    with_scope(|scope| {
        let at_us = wall_us(scope.opened);
        let within = scope.running.map(Stage::name);
        let slot = &mut scope.checkpoints[point as usize];
        if let Some(held) = slot.as_mut() {
            held.count = held.count.saturating_add(1);
        } else {
            *slot = Some(Point {
                at_us,
                footprint_bytes: memory.phys_footprint_bytes.or(memory.rss_bytes),
                within,
                count: 1,
            });
        }
    });
}

/// Raises each gauge to its value in this thread's open scope, in one lookup.
pub(crate) fn gauges<const N: usize>(values: [(Gauge, u64); N]) {
    with_scope(|scope| {
        for (gauge, value) in values {
            let slot = &mut scope.gauges[gauge as usize];
            *slot = Some(slot.map_or(value, |held| held.max(value)));
        }
    });
}
/// Raises `gauge` to `value` in this thread's open scope.
pub(crate) fn gauge(gauge: Gauge, value: u64) {
    gauges([(gauge, value)]);
}
/// `gauge`, computing the value only while a scope is open.
pub(crate) fn gauge_with(gauge: Gauge, value: impl FnOnce() -> u64) {
    if active() {
        gauges([(gauge, value())]);
    }
}
/// Raises a source adapter's own count, named by that adapter, in this
/// thread's open scope.
pub(crate) fn adapter_count(name: &'static str, value: u64) {
    adapter(name, |held| match held {
        Some(AdapterValue::Count(held)) => AdapterValue::Count(held.max(value)),
        _ => AdapterValue::Count(value),
    });
}
/// Sets a source adapter's own bounded label, named by that adapter, in this
/// thread's open scope.
pub(crate) fn adapter_label(name: &'static str, value: &'static str) {
    adapter(name, |_| AdapterValue::Label(value));
}
fn adapter(name: &'static str, merge: impl FnOnce(Option<AdapterValue>) -> AdapterValue) {
    with_scope(|scope| {
        let Some(slot) = scope
            .adapter
            .iter_mut()
            .find(|field| field.is_none_or(|(held, _)| held == name))
        else {
            return;
        };
        *slot = Some((name, merge(slot.map(|(_, value)| value))));
    });
}

/// Tags this thread's events with a source while it lives; restores the
/// previous tag when dropped. Not `Send`, like the scope.
pub(crate) struct Route {
    previous: Option<SnapshotSource>,
    _thread: PhantomData<*const ()>,
}
/// Names the source of the operation now running on this thread: a bound
/// storage operation, a collection step or a finish.
pub(crate) fn route(source: SnapshotSource) -> Route {
    let previous = THREAD
        .try_with(|thread| thread.borrow_mut().route.replace(source))
        .ok()
        .flatten();
    Route {
        previous,
        _thread: PhantomData,
    }
}
impl Drop for Route {
    fn drop(&mut self) {
        let _ = THREAD.try_with(|thread| thread.borrow_mut().route = self.previous);
    }
}
/// The source this thread's work belongs to: the open prepare scope's, else
/// the innermost route tag's.
pub(crate) fn source() -> Option<SnapshotSource> {
    THREAD
        .try_with(|thread| {
            let thread = thread.borrow();
            thread
                .scope
                .as_ref()
                .map(|scope| scope.source)
                .or(thread.route)
        })
        .ok()
        .flatten()
}

/// The reached stages, checkpoints, gauges and adapter fields of one prepare.
#[derive(Debug, Default, Serialize)]
pub(super) struct Counts {
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    stage_memory: BTreeMap<&'static str, Row>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    stage_checkpoints: BTreeMap<&'static str, Point>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    stage_gauges: BTreeMap<&'static str, u64>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    stage_adapter: BTreeMap<&'static str, AdapterValue>,
}
/// Closes this thread's scope and returns what it recorded, once, if it
/// belongs to `source` (an api slug); another source's scope stays open.
pub(super) fn take(source: &str) -> Option<Counts> {
    let scope = THREAD
        .try_with(|thread| {
            let mut thread = thread.borrow_mut();
            if thread
                .scope
                .as_ref()
                .is_some_and(|scope| scope.source.api_slug() == source)
            {
                thread.scope.take()
            } else {
                None
            }
        })
        .ok()
        .flatten()?;
    let mut counts = Counts::default();
    for (stage, row) in ALL_STAGES.iter().zip(scope.stages) {
        if let Some(row) = row {
            counts.stage_memory.insert(stage.name(), row);
        }
    }
    for (point, at) in ALL_CHECKPOINTS.iter().zip(scope.checkpoints) {
        if let Some(at) = at {
            counts.stage_checkpoints.insert(point.name(), at);
        }
    }
    for (gauge, value) in ALL_GAUGES.iter().zip(scope.gauges) {
        if let Some(value) = value {
            counts.stage_gauges.insert(gauge.name(), value);
        }
    }
    counts
        .stage_adapter
        .extend(scope.adapter.into_iter().flatten());
    Some(counts)
}

#[cfg(test)]
mod tests;
