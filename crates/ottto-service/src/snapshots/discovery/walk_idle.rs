//! Lets a settled source skip repeated walks: a clean walk arms one in-memory
//! record per source, and until `WALK_GAP` after its first pass a pass whose
//! inputs match returns an empty page. A restart always walks.
use crate::snapshot_client::ActivityHintResponse;
use crate::snapshots::*;
use crate::transcript_acquisition::Scope;
use std::sync::Mutex;

/// The backstop, start to start.
pub(crate) const WALK_GAP: u64 = LISTING_INTERVAL_SECONDS;
/// Twice the longest cadence interval: a longer gap (sleep) walks.
pub(crate) const PASS_GAP: u64 = 2 * crate::snapshot_sync::MAX_CYCLE_INTERVAL.as_secs();

/// The gate key's inputs, in key order: a `walk_gate` point names each one
/// that differs.
const KEY_PARTS: [&str; 10] = [
    "scope",
    "index_path",
    "context",
    "replay",
    "hint",
    "policy",
    "upload_context",
    "telemetry",
    "launch_inbox",
    "sidecar_epoch",
];

/// What one pass's walk would read, captured before the scan.
#[derive(Clone)]
pub(crate) struct Pass {
    key: [u8; 32],
    /// A short digest of each of `KEY_PARTS`, for the diagnostic only.
    parts: [u64; KEY_PARTS.len()],
    days: u64,
    covered: bool,
}

struct Record {
    pass: Pass,
    generation: u64,
    started_at: u64,
}

struct Slot {
    record: Option<Record>,
    /// The inputs and gate-clock time of the pass that began the walk.
    walk_start: Option<(Pass, u64)>,
    last_pass_at: Option<u64>,
    /// Why the record was last dropped outside the gate (`clear`).
    cleared: Option<&'static str>,
}

impl Slot {
    const EMPTY: Self = Self {
        record: None,
        walk_start: None,
        last_pass_at: None,
        cleared: None,
    };
}

crate::local_resource_diagnostics::process_static!(
    fn with_slots: Mutex<PerSource<Slot>> = Mutex::new([const { Slot::EMPTY }; SnapshotSource::COUNT])
);

fn with_slot<T>(source: SnapshotSource, run: impl FnOnce(&mut Slot) -> T) -> T {
    with_slots(|slots| {
        run(&mut slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)[source.slot()])
    })
}

/// Whether `source` holds an armed record, so its next pass may idle.
pub(crate) fn armed(source: SnapshotSource) -> bool {
    with_slot(source, |slot| slot.record.is_some())
}

/// Drops the record; `reason` names the next walk-start pass's `rest_veto`.
pub(crate) fn clear(source: SnapshotSource, reason: &'static str) {
    with_slot(source, |slot| {
        if slot.record.take().is_some() {
            slot.cleared = Some(reason);
        }
    });
}

/// One counts-only `walk_gate` point on a pass that starts a walk instead of
/// resting: the first failing condition, and every one of them.
fn report_veto(source: SnapshotSource, vetoes: &[String]) {
    crate::local_resource_diagnostics::traversal_point(
        "walk_gate",
        source.api_slug(),
        &serde_json::json!({ "rest_veto": vetoes[0], "rest_vetoes": vetoes.join(",") }),
    );
}

/// One counts-only `walk_gate` point when a walk retires: `armed`, or the
/// first reason why not (`upload` for every upload kind) and all of them.
fn report_arm(source: SnapshotSource, vetoes: &[String]) {
    let counts = match vetoes.first() {
        None => serde_json::json!({ "arm": "armed" }),
        Some(first) => {
            let first = first.strip_prefix("upload:").map_or(&**first, |_| "upload");
            serde_json::json!({ "arm": format!("not:{first}"), "arm_vetoes": vetoes.join(",") })
        }
    };
    crate::local_resource_diagnostics::traversal_point("walk_gate", source.api_slug(), &counts);
}

/// No walk is in progress, so a pass that cannot rest starts one.
pub(crate) fn between_walks(index: &ScanIndex) -> bool {
    index.traversal.is_none()
}

/// The health check in the scan refused a rest the gate allowed.
pub(crate) fn report_health_veto(source: SnapshotSource) {
    report_veto(source, &["health".to_owned()]);
}

/// A finish that retires a walk but exits before arming (`why`) still
/// reports `arm`.
pub(crate) fn report_retired_unarmed(source: SnapshotSource, index: &ScanIndex, why: &str) {
    if index.traversal.is_none() {
        report_arm(source, &[why.to_owned()]);
    }
}

impl Pass {
    /// Every input that decides a walk's reads and no hint announces.
    /// Codex home side files (state, thread history, session index, config)
    /// are not inputs: every walk reloads them and applies them to each
    /// rollout it reaches, so a side-only change waits for the next walk.
    #[expect(clippy::too_many_arguments, reason = "the inputs prepare holds")]
    pub(crate) fn new(
        source: SnapshotSource,
        roots: &[PathBuf],
        home: &Path,
        scope: &Scope,
        index_path: &Path,
        days: u64,
        replay_generation: &str,
        hint: &ActivityHintResponse,
        policy_bytes: &[u8],
        index: &ScanIndex,
    ) -> Self {
        let window = effective_backfill_window_days(days);
        let mut digest = Sha256::new();
        let mut parts = [0_u64; KEY_PARTS.len()];
        let mut add = |part: usize, bytes: &[u8]| {
            update_length_prefixed(&mut digest, bytes);
            let mut fold = Sha256::new();
            fold.update(parts[part].to_be_bytes());
            fold.update(bytes);
            parts[part] = u64::from_be_bytes(fold.finalize()[..8].try_into().expect("8 bytes"));
        };
        add(0, scope.0.as_bytes());
        add(1, index_path.as_os_str().as_encoded_bytes());
        add(
            2,
            super::traversal::scan_traversal_context_fingerprint(source, roots, window).as_bytes(),
        );
        add(3, replay_generation.as_bytes());
        // The hint's volatile counts and its key are not serialized.
        add(
            4,
            &serde_json::to_vec(hint).expect("activity hint is serializable"),
        );
        add(5, policy_bytes);
        add(
            6,
            format!(
                "{:?}:{}:{:?}:{:?}:{:?}:{:?}",
                index.active_upload_context_fingerprint,
                index.active_effective_upload_body_witness_revision,
                index.effective_upload_body_witness_revision_excluded_source_files,
                index.claude_reemission_exclusions,
                index.claude_no_list_policy,
                index.claude_history_cutoff_unix_seconds,
            )
            .as_bytes(),
        );
        if source == SnapshotSource::ClaudeCode {
            // Arrivals, and the drains that make them readable: a row that
            // arrives after the scan-start drain changes the next pass too.
            let (rows, drained) =
                crate::local_resource_diagnostics::cache_lifecycle::otlp_relay_rows();
            add(
                7,
                format!("{}:{rows}:{drained}", claude_reemission_stop_latched()).as_bytes(),
            );
        }
        for dir in crate::launch_events::inbox_dirs(home) {
            let modified = std::fs::metadata(dir).and_then(|meta| meta.modified());
            add(8, format!("{:?}", modified.ok()).as_bytes());
        }
        add(
            9,
            &crate::snapshot_watcher::sidecar_epoch(source).to_be_bytes(),
        );
        Self {
            key: digest.finalize().into(),
            parts,
            days,
            covered: crate::snapshot_watcher::covers(roots),
        }
    }

    fn same(&self, other: &Self) -> bool {
        self.key == other.key
    }

    /// Every key input that differs from `other`'s, as `key:<input>`.
    fn moved(&self, other: &Self) -> Vec<String> {
        if self.same(other) {
            return Vec::new();
        }
        let parts = KEY_PARTS.iter().zip(self.parts.iter().zip(&other.parts));
        let mut moved = parts
            .filter(|(_, (a, b))| a != b)
            .map(|(part, _)| format!("key:{part}"))
            .collect::<Vec<_>>();
        if moved.is_empty() {
            moved.push("key:unknown".to_owned());
        }
        moved
    }
}

/// Whether this pass may skip its walk (the scan re-checks its sidecars).
/// `outside_owes` names the upload and cycle work that needs a walk. A pass
/// that starts a walk reports every failing condition, first one first.
pub(crate) fn gate(
    source: SnapshotSource,
    pass: &Pass,
    index: &ScanIndex,
    outside_owes: &[&'static str],
    now: u64,
) -> bool {
    let vetoes = with_slot(source, |slot| {
        let previous = slot.last_pass_at.replace(now);
        if index.traversal.is_some() {
            slot.record = None;
            return None;
        }
        slot.walk_start = Some((pass.clone(), now));
        let mut vetoes = Vec::new();
        if !pass.covered {
            vetoes.push("uncovered".to_owned());
        }
        vetoes.extend(outside_owes.iter().map(|owed| format!("upload:{owed}")));
        if !previous.is_some_and(|at| at <= now && now - at <= PASS_GAP) {
            vetoes.push("gap".to_owned());
        }
        if let Some(record) = slot.record.as_ref() {
            vetoes.extend(record.pass.moved(pass));
            if record.generation != index.generation {
                vetoes.push("generation".to_owned());
            }
            if !(record.started_at..record.started_at.saturating_add(WALK_GAP)).contains(&now) {
                vetoes.push("backstop".to_owned());
            }
        } else {
            vetoes.push(
                slot.cleared
                    .map_or("no_record".to_owned(), |why| format!("cleared:{why}")),
            );
        }
        add_debts(&mut vetoes, index, pass.days, now);
        if !vetoes.is_empty() {
            slot.record = None;
            slot.cleared = None;
        }
        Some(vetoes)
    });
    match vetoes {
        Some(vetoes) if vetoes.is_empty() => true,
        Some(vetoes) => {
            report_veto(source, &vetoes);
            false
        }
        None => false,
    }
}

/// After a successful finish: arm on a clean walk whose inputs held still.
/// A finish that retires a walk reports `arm`: `armed`, or every reason why
/// not. `outside_owes` names the upload and cycle work that needs a walk.
pub(crate) fn arm_after_finish(
    pass: Pass,
    index: &ScanIndex,
    index_path: &Path,
    scan: &SourceScanResult,
    outside_owes: &[&'static str],
) {
    let generation = store_generation(index, index_path);
    if scan.walk_idle {
        with_slot(scan.source, |slot| {
            let record = slot
                .record
                .as_mut()
                .filter(|record| record.pass.same(&pass));
            if let Some((record, generation)) = record.zip(generation) {
                record.generation = generation;
            }
        });
        return;
    }
    if index.traversal.is_some() {
        with_slot(scan.source, |slot| slot.record = None);
        return;
    }
    let mut vetoes = Vec::new();
    if !scan.settled_walk {
        vetoes.push("unsettled".to_owned());
    }
    vetoes.extend(outside_owes.iter().map(|owed| format!("upload:{owed}")));
    if index
        .claude_history_emission
        .files
        .values()
        .any(|gated| gated.held == Some(HistoryHold::TelemetryUnread))
    {
        vetoes.push("telemetry_unread".to_owned());
    }
    let now = crate::scan_clock::utc_seconds();
    add_debts(&mut vetoes, index, pass.days, now);
    with_slot(scan.source, |slot| {
        // The backstop runs from the walk's first pass, on the gate's clock.
        match slot.walk_start.as_ref() {
            Some((start, _)) => vetoes.extend(start.moved(&pass)),
            None => vetoes.push("no_start".to_owned()),
        }
        if generation.is_none() {
            vetoes.push("generation".to_owned());
        }
        let started_at = slot.walk_start.as_ref().map(|(_, at)| *at);
        slot.record = started_at
            .zip(generation)
            .filter(|_| vetoes.is_empty())
            .map(|(started_at, generation)| Record {
                pass,
                generation,
                started_at,
            });
        if slot.record.is_some() {
            slot.cleared = None;
        }
    });
    report_arm(scan.source, &vetoes);
}

/// The generation the next prepare loads, after this pass's last commit (the
/// exit Tail commit follows the save). Another writer's stamp is `None`.
fn store_generation(index: &ScanIndex, path: &Path) -> Option<u64> {
    if index.v2().persistence_v2.is_none() {
        return Some(index.generation);
    }
    state_v2::confirmed_growth_stamp(index, path)
        .ok()
        .map(|(generation, _)| generation)
}

/// An idle page finishes without a save only while no walk has started.
pub(crate) fn idle_finish(index: &ScanIndex) -> bool {
    index.traversal.is_none()
}

/// Adds every kind of index debt that needs a walk, as `owes:<kind>`. The
/// files are asked only while nothing else stands against a rest: their
/// decision may drop a withheld file's memo entry.
fn add_debts(vetoes: &mut Vec<String>, index: &ScanIndex, days: u64, now: u64) {
    let debts = [
        ("unsettled_upload", index.bounded_sweep_had_unsettled_upload),
        ("decode_hold", !index.decode_holds.is_empty()),
        (
            "account_hold",
            !index.claude_account_deferred_holds.is_empty(),
        ),
        (
            "growth_claim",
            sampled_audit::growth_claim_expired(index, now),
        ),
    ];
    vetoes.extend(
        debts
            .iter()
            .filter(|(_, owed)| *owed)
            .map(|(kind, _)| format!("owes:{kind}")),
    );
    if vetoes.is_empty()
        && index.files.iter().any(|(key, entry)| {
            is_recent_enough_at(entry.modified_unix_seconds, now, days)
                && stored_stamp_selects(index, key, entry)
        })
    {
        vetoes.push("owes:file_debt".to_owned());
    }
}

/// The walk's candidate decision for a file whose stamp has not moved.
pub(in crate::snapshots) fn stored_stamp_selects(
    index: &ScanIndex,
    key: &str,
    entry: &ScanIndexEntry,
) -> bool {
    let candidate = stored_candidate(key, entry);
    index
        .candidate_decision_with_reason_gated(&candidate, false)
        .0
        != CandidateDecision::Skip
}

fn stored_candidate(key: &str, entry: &ScanIndexEntry) -> CandidateFile {
    CandidateFile {
        path: PathBuf::from(key),
        scan_root: PathBuf::new(),
        physical_identity: None,
        size_bytes: entry.size_bytes,
        modified_unix_seconds: entry.modified_unix_seconds,
        modified_unix_nanos: entry.modified_unix_nanos.unwrap_or_default(),
        source_file_fingerprint: entry.source_file_fingerprint.clone(),
        legacy_source_file_fingerprint: entry.source_file_fingerprint.clone(),
        legacy_config_reconciliation_required: false,
        opened_object_identity: String::new(),
        fingerprint_changed_nanos: entry.opened_changed_nanos,
        fingerprint_birth_nanos: entry.opened_birth_nanos,
        withheld_content_stamp: None,
    }
}

/// A simulated process start: every source's record and clocks are gone.
#[cfg(test)]
pub(crate) fn restart_for_test() {
    with_slots(|slots| {
        *slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            [const { Slot::EMPTY }; SnapshotSource::COUNT];
    });
}

/// The armed record's (generation, walk start), if any.
#[cfg(test)]
pub(crate) fn armed_for_test(source: SnapshotSource) -> Option<(u64, u64)> {
    with_slot(source, |slot| {
        (slot.record.as_ref()).map(|record| (record.generation, record.started_at))
    })
}

/// An armed record, as a settled walk leaves one (lane clears drop it).
#[cfg(test)]
pub(crate) fn arm_for_test(source: SnapshotSource) {
    let pass = Pass {
        key: [0; 32],
        parts: [0; KEY_PARTS.len()],
        days: 0,
        covered: true,
    };
    with_slot(source, |slot| {
        slot.record = Some(Record {
            pass,
            generation: 0,
            started_at: 0,
        });
    });
}

/// As if `seconds` went by since this thread's last pass and armed walk.
#[cfg(test)]
pub(crate) fn age_for_test(source: SnapshotSource, seconds: u64) {
    with_slot(source, |slot| {
        if let Some(record) = slot.record.as_mut() {
            record.started_at -= seconds;
        }
        if let Some(at) = slot.last_pass_at.as_mut() {
            *at -= seconds;
        }
    });
}

/// Starts a walk in `index`, as a page that began one would.
#[cfg(test)]
pub(crate) fn start_walk_for_test(
    source: SnapshotSource,
    roots: &[PathBuf],
    index: &mut ScanIndex,
) {
    ensure_bounded_traversal(source, roots, index, "2026-11-01T10:00:00Z", 183);
    assert!(!idle_finish(index));
}

#[cfg(test)]
mod tests;
