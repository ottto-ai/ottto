//! Freshness diagnostics; none grants a read, alters a hold or adds a read.
//! `freshness_alarm` is each source's persisted per-file debt (`freshness_debt`) under
//! `debt`, aggregated at each root walk's end, so it survives restarts.
use crate::snapshots::upload::freshness_debt::{Report, Walk};
use crate::snapshots::{PerSource, SnapshotSource};
use std::collections::{BTreeMap, BTreeSet};

pub(in crate::snapshots) const ALARM_AFTER: u64 = 6 * 60 * 60;

/// One root walk's fold. A walk spans passes and every pass reloads the index,
/// so the fold stays in this process until the walk ends. The debt it counts
/// is durable: only a restart mid-walk loses the pages already walked.
#[derive(Debug)]
pub(in crate::snapshots) struct WalkFold {
    authority_terminal_files: u64,
    authority_terminal_oldest_age_s: u64,
    pub(in crate::snapshots) debt: Walk,
}
impl WalkFold {
    pub(in crate::snapshots) const EMPTY: Self = Self {
        authority_terminal_files: 0,
        authority_terminal_oldest_age_s: 0,
        debt: Walk::EMPTY,
    };

    pub(in crate::snapshots) fn resume(source: SnapshotSource) -> Self {
        with_walks(|walks| std::mem::replace(&mut walks.folds[source.slot()], Self::EMPTY))
    }

    /// An authority-terminal file with debt has real unuploaded growth that no
    /// read can reach, so it carries its own label too.
    pub(in crate::snapshots) fn authority_terminal_file(&mut self, age_s: u64) {
        self.authority_terminal_files += 1;
        self.authority_terminal_oldest_age_s = self.authority_terminal_oldest_age_s.max(age_s);
    }

    /// `debt`: the walk's aggregate, `None` for a graph with no Tail store.
    /// A walk's end replaces the source's telemetry sweep roster.
    pub(in crate::snapshots) fn page_end(
        mut self,
        source: SnapshotSource,
        walk_ended: bool,
        debt: Option<Report>,
    ) {
        if walk_ended {
            let roster = self.debt.complete_roster().map(std::sync::Arc::new);
            with_walks(|walks| {
                walks.last[source.slot()] = debt;
                walks.backlog_ran[source.slot()] = false;
                walks.roster[source.slot()] = roster;
            });
            emit(source, &self, "walk", debt.as_ref());
        } else {
            with_walks(|walks| walks.folds[source.slot()] = self);
        }
    }
}

/// Each source's walk in progress, its last walk's aggregate, the roster of
/// its last walk when that walk was complete (RAM only), and whether the
/// backlog sweep already ran on that roster (once per complete walk).
/// `usage_identical` is not walk state: it lives for the process, one note
/// per entity (see `note_usage_identical`).
struct Walks {
    folds: PerSource<WalkFold>,
    last: PerSource<Option<Report>>,
    roster: PerSource<Option<std::sync::Arc<BTreeSet<String>>>>,
    backlog_ran: PerSource<bool>,
    usage_identical: BTreeMap<String, UsageIdentical>,
}
const NO_WALKS: Walks = Walks {
    folds: [WalkFold::EMPTY; SnapshotSource::COUNT],
    last: [None; SnapshotSource::COUNT],
    roster: [const { None }; SnapshotSource::COUNT],
    backlog_ran: [false; SnapshotSource::COUNT],
    usage_identical: BTreeMap::new(),
};

/// The scope an answer was given in, and the exact body it was given for.
struct UsageIdentical {
    destination: String,
    context: String,
    replay: Option<String>,
    body: String,
}

/// The server answered `usage_identical` for `entity`'s exact `body`: its head
/// already holds this usage, though it stored nothing, so no receipt exists.
/// The destination namespace, the upload context and the historical replay
/// generation scope the note. Process-local: a restart forgets it; nothing is
/// stored.
pub(crate) fn note_usage_identical(
    entity: &str,
    destination: &str,
    context: &str,
    replay: Option<&str>,
    body: &str,
) {
    let note = UsageIdentical {
        destination: destination.to_string(),
        context: context.to_string(),
        replay: replay.map(str::to_string),
        body: body.to_string(),
    };
    with_walks(|walks| walks.usage_identical.insert(entity.to_string(), note));
}

/// Any new hold of `entity` replaces the answer its note recorded.
pub(crate) fn forget_usage_identical(entity: &str) {
    with_walks(|walks| walks.usage_identical.remove(entity));
}

/// `entity`'s noted body in this destination, upload context and replay
/// generation.
pub(in crate::snapshots) fn usage_identical_body(
    entity: &str,
    destination: &str,
    context: &str,
    replay: Option<&str>,
) -> Option<String> {
    with_walks(|walks| {
        let note = walks.usage_identical.get(entity)?;
        (note.destination == destination
            && note.context == context
            && note.replay.as_deref() == replay)
            .then(|| note.body.clone())
    })
}

/// Return the roster if the source's last root walk began in this process and
/// listed every root with no walk issue. Claim its backlog sweep on first use.
pub(in crate::snapshots) fn index_current_since_start(
    source: SnapshotSource,
) -> Option<(std::sync::Arc<BTreeSet<String>>, bool)> {
    with_walks(|walks| {
        let roster = walks.roster[source.slot()].clone()?;
        let backlog = !std::mem::replace(&mut walks.backlog_ran[source.slot()], true);
        Some((roster, backlog))
    })
}

#[cfg(not(test))]
static WALKS: std::sync::Mutex<Walks> = std::sync::Mutex::new(NO_WALKS);

#[cfg(test)]
thread_local! {
    static WALKS_FOR_TEST: std::cell::RefCell<Walks> = const { std::cell::RefCell::new(NO_WALKS) };
}

#[cfg(not(test))]
fn with_walks<T>(body: impl FnOnce(&mut Walks) -> T) -> T {
    // Each critical section moves one fold or one scalar aggregate; it only
    // feeds a diagnostic.
    let mut walks = WALKS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    body(&mut walks)
}

#[cfg(test)]
fn with_walks<T>(body: impl FnOnce(&mut Walks) -> T) -> T {
    WALKS_FOR_TEST.with(|walks| body(&mut walks.borrow_mut()))
}

#[cfg(test)]
pub(crate) use crate::snapshots::upload::freshness_debt::walk_ended_for_test;

/// A restart forgets every walk in progress and every aggregate.
#[cfg(test)]
pub(in crate::snapshots) fn restart_for_test() {
    with_walks(|walks| *walks = NO_WALKS);
}

/// Unknown debt alarms: it never reads as fresh. So does any authority-terminal
/// file, at any age, until its debt settles.
fn emit(source: SnapshotSource, fold: &WalkFold, basis: &'static str, debt: Option<&Report>) {
    let now_ms = crate::snapshots::sampled_scan::now_seconds().saturating_mul(1000);
    crate::local_resource_diagnostics::traversal_point(
        "freshness_alarm",
        source.api_slug(),
        &serde_json::json!({
            "authority_terminal_files": fold.authority_terminal_files,
            "authority_terminal_oldest_age_s": fold.authority_terminal_oldest_age_s,
            "basis": basis,
            "debt": debt.map_or(serde_json::Value::Null, |debt| debt.fields(now_ms)),
            "alarm": fold.authority_terminal_files > 0
                || debt.map_or(true, |debt| debt.alarm(now_ms)),
        }),
    );
}

/// A failed pass may never reach the walk: its debt is this process's last
/// walk aggregate, re-aged now; with none yet it is unknown, never fresh.
pub(crate) fn report_failed_pass(source: SnapshotSource) {
    let debt = with_walks(|walks| walks.last[source.slot()]).unwrap_or(Report::UNAVAILABLE);
    emit(source, &WalkFold::EMPTY, "last_walk", Some(&debt));
}

#[cfg(test)]
mod tests;
