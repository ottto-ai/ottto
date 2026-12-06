//! Local-only bounded evidence. This never enters a status/upload DTO.
use crate::snapshots::SnapshotQuarantineDisposition;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub(crate) const LINEAGE_SAMPLES: usize = 4;

/// Closed branch attribution, not an OS diagnosis or distinct-file count.
/// Ordinals are persisted in traversal state; never reorder them.
#[derive(Debug, Clone, Copy)]
#[repr(usize)]
pub(crate) enum UnreadableCause {
    Metadata,
    Directory,
    OpenRead,
    ScopeObject,
    Reduction,
    AliasParser,
    ProtectedAbsence,
    LegacyHold,
}

/// Additive persisted metadata. Old traversals default to zero known causes;
/// their nonzero public count remains an explicit unattributed remainder.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct UnreadableCauses {
    counts: [u64; 8],
    /// Which sites and files the counts came from. Additive; omitted
    /// while empty, so a traversal without unreadable paths keeps its bytes.
    #[serde(skip_serializing_if = "UnreadableSamples::is_empty")]
    samples: UnreadableSamples,
}
impl UnreadableCauses {
    pub(crate) fn record(&mut self, cause: UnreadableCause, count: u64) {
        let slot = &mut self.counts[cause as usize];
        *slot = slot.saturating_add(count);
    }
    /// `record`, plus the caller's site and `file` (path, index key) in the
    /// bounded per-cause sample.
    #[track_caller]
    pub(crate) fn record_sampled(
        &mut self,
        cause: UnreadableCause,
        count: u64,
        file: Option<(&std::path::Path, &str)>,
    ) {
        self.record(cause, count);
        if count > 0 {
            let line = std::panic::Location::caller().line();
            self.samples
                .insert(cause as usize, UnreadableSample::new(line, file));
        }
    }
    /// `record_sampled` for a failed open or read: the sample also keeps the
    /// error's kind.
    #[track_caller]
    pub(crate) fn record_io_sampled(
        &mut self,
        cause: UnreadableCause,
        count: u64,
        file: Option<(&std::path::Path, &str)>,
        error: &std::io::Error,
    ) {
        self.record(cause, count);
        if count > 0 {
            let line = std::panic::Location::caller().line();
            let sample = UnreadableSample {
                io: Some(error.kind().into()),
                ..UnreadableSample::new(line, file)
            };
            self.samples.insert(cause as usize, sample);
        }
    }
    pub(crate) fn merge(&mut self, other: Self) {
        for (slot, incoming) in self.counts.iter_mut().zip(other.counts) {
            *slot = slot.saturating_add(incoming);
        }
        for (cause, incoming) in other.samples.0.into_iter().enumerate() {
            for sample in incoming.into_iter().flatten() {
                self.samples.insert(cause, sample);
            }
        }
    }
    /// The walk lost namespace: an unlistable path or directory, or an
    /// unreadable remainder no cause attributes (which may be either).
    pub(crate) fn walk_loss(&self, total: u64) -> bool {
        self.counts[UnreadableCause::Metadata as usize] > 0
            || self.counts[UnreadableCause::Directory as usize] > 0
            || !matches!(self.projection(total).unattributed, Some(0))
    }
    pub(crate) fn projection(self, total: u64) -> UnreadableBreakdown {
        let known = self
            .counts
            .iter()
            .try_fold(0_u64, |sum, value| sum.checked_add(*value));
        let unattributed = known.and_then(|known| total.checked_sub(known));
        UnreadableBreakdown {
            counts: self.counts,
            unattributed,
            consistent: unattributed.is_some(),
        }
    }
}
#[derive(Debug, Serialize)]
pub(crate) struct UnreadableBreakdown {
    // metadata, directory, open_read, scope_object, reduction, alias_parser,
    // protected_absence, legacy_hold; fixed order, fixed length.
    counts: [u64; 8],
    unattributed: Option<u64>,
    consistent: bool,
}
crate::heap_layout_bound::fields!(UnreadableCauses; counts, samples);

/// Per-cause sample size: the first distinct events of each cause win.
const UNREADABLE_SAMPLES: usize = 4;

/// The first `UNREADABLE_SAMPLES` distinct events per `UnreadableCause`
/// ordinal. Fixed size and heap free, like `counts`.
#[derive(Debug, Clone, Copy, Default, Serialize)]
#[serde(transparent)]
struct UnreadableSamples([[Option<UnreadableSample>; UNREADABLE_SAMPLES]; 8]);
/// Diagnostic only: a sample this build cannot read (another build's shape)
/// loads as empty and never fails the index load.
impl<'de> Deserialize<'de> for UnreadableSamples {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        Ok(serde_json::from_value(value).map(Self).unwrap_or_default())
    }
}
impl UnreadableSamples {
    fn insert(&mut self, cause: usize, sample: UnreadableSample) {
        let Some(slots) = self.0.get_mut(cause) else {
            return;
        };
        if slots.contains(&Some(sample)) {
            return;
        }
        if let Some(slot) = slots.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(sample);
        }
    }
    fn is_empty(&self) -> bool {
        self.0.iter().flatten().all(Option::is_none)
    }
}
impl crate::heap_layout_bound::HeapLayoutBound for UnreadableSamples {
    const INLINE_ONLY: bool = true;
    const STABLE_HEAP: bool = true;
    fn heap_bound(&self, c: &mut crate::heap_layout_bound::Counter) -> Option<()> {
        c.add(0)
    }
}

/// One unreadable event: the recording call's line in the producing build
/// (with the cause it names one call site) and, when the site names a file,
/// that file's root class, kind and the first 8 bytes of `digest(index key)`
/// (lineage's `file_key_digest`) as a big-endian `u64`, and for a failed open
/// or read the error's kind. Never path or error text. One flat record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct UnreadableSample {
    line: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    io: Option<UnreadableIo>,
    #[serde(flatten)]
    file: Option<UnreadableFile>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct UnreadableFile {
    root: UnreadableRoot,
    kind: UnreadableFileKind,
    key: u64,
}
/// The kind of a failed open or read, from a closed set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum UnreadableIo {
    NotFound,
    PermissionDenied,
    UnexpectedEof,
    InvalidData,
    /// A refused decoder admission: transient, retried, never a gone file.
    WouldBlock,
    Other,
}
impl From<std::io::ErrorKind> for UnreadableIo {
    fn from(kind: std::io::ErrorKind) -> Self {
        match kind {
            std::io::ErrorKind::NotFound => Self::NotFound,
            std::io::ErrorKind::PermissionDenied => Self::PermissionDenied,
            std::io::ErrorKind::UnexpectedEof => Self::UnexpectedEof,
            std::io::ErrorKind::InvalidData => Self::InvalidData,
            std::io::ErrorKind::WouldBlock => Self::WouldBlock,
            _ => Self::Other,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum UnreadableRoot {
    DotCodex,
    /// A Codex slot home, or another source's root.
    OtherHome,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum UnreadableFileKind {
    Jsonl,
    JsonlZst,
    /// A sidecar or any other file.
    Other,
}
impl UnreadableSample {
    fn new(line: u32, file: Option<(&std::path::Path, &str)>) -> Self {
        let file = file.map(|(path, index_key)| {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            let key = digest(index_key);
            UnreadableFile {
                root: if path.components().any(|part| part.as_os_str() == ".codex") {
                    UnreadableRoot::DotCodex
                } else {
                    UnreadableRoot::OtherHome
                },
                kind: if name.ends_with(".jsonl") {
                    UnreadableFileKind::Jsonl
                } else if name.ends_with(".jsonl.zst") {
                    UnreadableFileKind::JsonlZst
                } else {
                    UnreadableFileKind::Other
                },
                key: u64::from_be_bytes(std::array::from_fn(|byte| key[byte])),
            }
        });
        Self {
            line,
            io: None,
            file,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CensusFencePhase {
    Outer,
    Inner,
}

/// Closed local outcomes only; never preserve an authority or OS error string.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CensusFenceOutcome {
    Passed,
    Rejected,
}

/// Run an existing Codex authority fence once and log its closed outcome.
/// The fence result, including its original error, is returned unchanged.
pub(crate) fn observe_census_fence(
    source: crate::snapshots::SnapshotSource,
    phase: CensusFencePhase,
    fence: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let result = fence();
    if source == crate::snapshots::SnapshotSource::Codex {
        let outcome = if result.is_ok() {
            CensusFenceOutcome::Passed
        } else {
            CensusFenceOutcome::Rejected
        };
        crate::local_resource_diagnostics::codex_census_fence(phase, outcome);
    }
    result
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LoaderReason {
    #[default]
    Complete,
    Io,
    SqliteBusy,
    SqliteOpenOrQuery,
    SqliteRowDecode,
    IncompleteShape,
    OtherFailure,
}

// Typed context tags identify the operation without inspecting error text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LoaderStage {
    Open,
    Prepare,
    Query,
    Row,
}
impl std::fmt::Display for LoaderStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Open => "open",
            Self::Prepare => "prepare",
            Self::Query => "query",
            Self::Row => "row",
        })
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub(crate) struct LoaderEvidence {
    pub reused_roots: u32,
    pub reloaded_roots: u32,
    pub absent_roots: u32,
    pub completed_roots: u32,
    pub failed_roots: u32,
    pub reason: LoaderReason,
    pub mixed_failure_reasons: bool,
    pub identity_conflict: bool,
    pub first_failure_root_digest: Option<[u8; 32]>,
    pub first_failure_stage: Option<LoaderStage>,
    // Same first failure as the root and stage; later failures only aggregate.
    pub sqlite_extended_code: Option<i32>,
    /// Transient SQLite open retries (CANTOPEN or BUSY) over all roots, and
    /// the roots that completed only after one.
    pub transient_retries: u32,
    pub completed_after_retry: u32,
    /// Opens of an idle database (no `-wal` or `-journal`) read as a snapshot of
    /// its main file.
    pub snapshot_fallbacks: u32,
}
/// One root's database open counts before its census result.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SidecarOpenCounts {
    pub retries: u32,
    pub snapshots: u32,
}
impl LoaderEvidence {
    pub fn merge_root(
        &mut self,
        evidence: &Self,
        conflict: bool,
        key: &str,
        reused: bool,
        absent: bool,
    ) {
        self.reused_roots = self.reused_roots.saturating_add(u32::from(reused));
        self.reloaded_roots = self.reloaded_roots.saturating_add(u32::from(!reused));
        self.absent_roots = self.absent_roots.saturating_add(u32::from(absent));
        self.completed_roots = self
            .completed_roots
            .saturating_add(evidence.completed_roots);
        self.identity_conflict |= conflict;
        if !reused {
            self.transient_retries = self
                .transient_retries
                .saturating_add(evidence.transient_retries);
            self.completed_after_retry = self
                .completed_after_retry
                .saturating_add(evidence.completed_after_retry);
            self.snapshot_fallbacks = self
                .snapshot_fallbacks
                .saturating_add(evidence.snapshot_fallbacks);
        }
        if evidence.failed_roots > 0 {
            self.mixed_failure_reasons |= self.failed_roots > 0 && self.reason != evidence.reason;
            if self.failed_roots == 0 {
                self.reason = evidence.reason;
                self.first_failure_root_digest = Some(digest(key));
                self.first_failure_stage = evidence.first_failure_stage;
                self.sqlite_extended_code = evidence.sqlite_extended_code;
            }
            self.failed_roots = self.failed_roots.saturating_add(evidence.failed_roots);
        }
    }

    pub fn observe_root(
        &mut self,
        result: &Result<()>,
        open: SidecarOpenCounts,
        conflict: bool,
        root_key: &str,
    ) {
        if self.failed_roots == 0 && result.is_err() {
            self.first_failure_root_digest = Some(digest(root_key));
        }
        self.transient_retries = self.transient_retries.saturating_add(open.retries);
        if open.retries > 0 && result.is_ok() {
            self.completed_after_retry = self.completed_after_retry.saturating_add(1);
        }
        self.snapshot_fallbacks = self.snapshot_fallbacks.saturating_add(open.snapshots);
        self.observe(result, conflict);
    }

    pub fn observe(&mut self, result: &Result<()>, conflict: bool) {
        self.identity_conflict |= conflict;
        let Err(error) = result else {
            self.completed_roots = self.completed_roots.saturating_add(1);
            return;
        };
        let reason = if error.downcast_ref::<std::io::Error>().is_some() {
            LoaderReason::Io
        } else if let Some(error) = error.downcast_ref::<rusqlite::Error>() {
            match error {
                rusqlite::Error::SqliteFailure(code, _)
                    if matches!(
                        code.code,
                        rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                    ) =>
                {
                    LoaderReason::SqliteBusy
                }
                rusqlite::Error::InvalidColumnType(..)
                | rusqlite::Error::FromSqlConversionFailure(..)
                | rusqlite::Error::IntegralValueOutOfRange(..) => LoaderReason::SqliteRowDecode,
                _ => LoaderReason::SqliteOpenOrQuery,
            }
        } else if error.downcast_ref::<IncompleteShape>().is_some() {
            LoaderReason::IncompleteShape
        } else {
            LoaderReason::OtherFailure
        };
        self.mixed_failure_reasons |= self.failed_roots > 0 && self.reason != reason;
        // Keep the first bounded reason and disclose aggregation, never error text.
        if self.failed_roots == 0 {
            self.reason = reason;
            self.first_failure_stage = error.downcast_ref::<LoaderStage>().copied();
            self.sqlite_extended_code = error.downcast_ref::<rusqlite::Error>().and_then(|error| {
                if let rusqlite::Error::SqliteFailure(code, _) = error {
                    Some(code.extended_code)
                } else {
                    None
                }
            });
        }
        self.failed_roots = self.failed_roots.saturating_add(1);
    }
}

/// Content-free counts of Codex sidecar identity-conflict keys, taken from the
/// loaders' existing comparisons. New `state_threads` conflict keys split
/// exactly into alias, intra-root row and cross-root row keys. A cross-root
/// key is progress-only when `created_at`, `model` and `rollout_path` agree;
/// that classifies fields only and does not prove the copies harmless.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub(crate) struct IdentityConflictTaxonomy {
    pub state_alias_keys: u32,
    pub state_intra_root_row_keys: u32,
    pub state_cross_root_keys: u32,
    pub state_cross_root_progress_only_keys: u32,
    pub state_cross_root_identity_field_keys: u32,
    pub state_cross_root_field_differs: StateRowFieldDiffs,
    /// All loaders' conflict keys after every home, and the subset the merged
    /// created classification still names. Spawn edges whose parent is a
    /// conflict key count once per child.
    pub conflict_keys_total: u32,
    pub conflict_keys_state_created: u32,
    pub conflict_parent_child_edges: u32,
}
impl IdentityConflictTaxonomy {
    pub fn observe_state_cross_root(&mut self, differs: StateRowFieldDiffs) {
        self.state_cross_root_keys = self.state_cross_root_keys.saturating_add(1);
        let identity_field_differs =
            differs.created_at != 0 || differs.model != 0 || differs.rollout_path != 0;
        let class = if identity_field_differs {
            &mut self.state_cross_root_identity_field_keys
        } else {
            &mut self.state_cross_root_progress_only_keys
        };
        *class = class.saturating_add(1);
        let total = &mut self.state_cross_root_field_differs;
        for (slot, add) in [
            (&mut total.title, differs.title),
            (&mut total.tokens_used, differs.tokens_used),
            (&mut total.archived, differs.archived),
            (&mut total.created_at, differs.created_at),
            (&mut total.updated_at, differs.updated_at),
            (&mut total.model, differs.model),
            (&mut total.rollout_path, differs.rollout_path),
        ] {
            *slot = slot.saturating_add(add);
        }
    }
}

/// Per-field counts of differing `state_threads` rows; one key counts once in
/// every field it differs on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub(crate) struct StateRowFieldDiffs {
    pub title: u32,
    pub tokens_used: u32,
    pub archived: u32,
    pub created_at: u32,
    pub updated_at: u32,
    pub model: u32,
    pub rollout_path: u32,
}

#[derive(Debug)]
pub(crate) struct IncompleteShape;
impl std::fmt::Display for IncompleteShape {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Codex sidecar census shape was incomplete")
    }
}
impl std::error::Error for IncompleteShape {}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub(crate) struct CensusGates {
    pub discovery_done: bool,
    pub traversal_healthy: bool,
    pub frozen_generation: bool,
    pub state_complete: bool,
    pub sidecar_complete: bool,
    pub reconciliation_complete: bool,
    pub clean_followup: bool,
    pub census_complete: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FileReason {
    #[default]
    NotParsedThisCycle,
    Complete,
    OwnershipIncomplete,
    RecognizedUsageDropped,
    ReadOrLineLoss,
}

// Fixed-width digests are domain separated. No raw keys, source ids, paths,
// arbitrary strings or credentials can be placed in this diagnostic schema.
pub(crate) fn digest(value: &str) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"ottto_local_codex_recovery:v1\0");
    hash.update(value.as_bytes());
    hash.finalize().into()
}

#[derive(Debug, Clone, Copy, Serialize)]
pub(crate) struct RecoveryLineage {
    pub fingerprint_digest: [u8; 32],
    pub file_key_digest: Option<[u8; 32]>,
    pub associated_file_count: u64,
    pub legacy_file_association: bool,
    pub file_reason: FileReason,
    pub parsed_count: u64,
    pub finalized: bool,
    pub finalized_entity_count: u64,
    pub successor_digests: [[u8; 32]; LINEAGE_SAMPLES],
    pub previous_body_digest: Option<[u8; 32]>,
    pub final_body_digest: Option<[u8; 32]>,
    pub final_body_revision: u64,
    pub before_current: bool,
    pub after_current: bool,
    pub before_disposition: SnapshotQuarantineDisposition,
    pub after_disposition: SnapshotQuarantineDisposition,
}
impl RecoveryLineage {
    pub fn new(fingerprint: &str, disposition: SnapshotQuarantineDisposition) -> Self {
        Self {
            fingerprint_digest: digest(fingerprint),
            file_key_digest: None,
            associated_file_count: 0,
            legacy_file_association: false,
            file_reason: FileReason::NotParsedThisCycle,
            parsed_count: 0,
            finalized: false,
            finalized_entity_count: 0,
            successor_digests: [[0; 32]; LINEAGE_SAMPLES],
            previous_body_digest: None,
            final_body_digest: None,
            final_body_revision: 0,
            before_current: false,
            after_current: false,
            before_disposition: disposition,
            after_disposition: disposition,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub(crate) struct CodexScanDiagnostics {
    pub version: u8,
    pub generation: u64,
    pub state_titles: LoaderEvidence,
    pub state_threads: LoaderEvidence,
    pub spawn_edges: LoaderEvidence,
    pub rollout_extents: LoaderEvidence,
    pub session_index: LoaderEvidence,
    /// Rollouts kept out of a failing home's created-thread hold
    /// because their proof comes from exactly one other, complete home.
    pub created_thread_scoped_rollouts: u32,
    pub identity_conflict_taxonomy: IdentityConflictTaxonomy,
    pub gates: CensusGates,
    pub unreadable_causes: UnreadableCauses,
    pub quarantine_count: u64,
    pub sample_offset: u64,
    pub lineage: [Option<RecoveryLineage>; LINEAGE_SAMPLES],
    /// Codex sessions named by a creator record's slot, then refused, by cause.
    #[serde(skip_serializing_if = "crate::local_resource_diagnostics::is_zero")]
    pub creator_slot_naming: [u64; 9],
    /// Heap of the Codex sidecar facts kept across passes; 0 when none are
    /// kept. Emitted on the terminal census row only.
    #[serde(skip)]
    pub sidecar_facts_heap_bytes: u64,
    /// Heap of the sidecar facts this load read from disk, every reloaded
    /// home and a cold fallback load included; 0 when all were reused.
    /// Local diagnostics only.
    #[serde(skip)]
    pub sidecar_reload_heap_bytes: u64,
    /// Why reuse of the kept sidecar facts was refused ("" when reused), and
    /// why this load's group is not kept. Content-free; terminal row only.
    #[serde(skip)]
    pub sidecar_reload_cause: &'static str,
    #[serde(skip)]
    pub sidecar_keep_declined: &'static str,
    /// Per input (state_5, thread_history_1, session_index): bit i set when
    /// the home at sorted-roster position i changed its stamp.
    #[serde(skip)]
    pub sidecar_changed_homes: [u64; 3],
}

pub(crate) const CREATOR_NAMED: usize = 0;
pub(crate) const CREATOR_NO_MATCH: usize = 1;
pub(crate) const CREATOR_MULTI_MATCH: usize = 2;
pub(crate) const CREATOR_MODE_UNREADABLE: usize = 3;
pub(crate) const CREATOR_NOT_FORCED_CHATGPT: usize = 4;
pub(crate) const CREATOR_API_KEY: usize = 5;
pub(crate) const CREATOR_NO_PAIR: usize = 6;
pub(crate) const CREATOR_DIFFERENT_OWNER: usize = 7;
pub(crate) const CREATOR_PREVIOUSLY_UPLOADED: usize = 8;

/// Content-free, fixed-size Codex usage-counting V2 receipts of one scan's
/// finished parses (a singleton, or a joined group's single replay parse,
/// each folded once), summed with saturation. Owned by the scan result;
/// emitted for completed V2 scans. Usage vectors are
/// `input, cached_input, cache_write_input, output, reasoning_output, total`.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub(crate) struct CountingV2Receipts {
    pub v2_sessions: u64,
    pub native_counted: u64,
    pub native_not_authority: u64,
    pub native_restated: u64,
    pub native_inside_holed_coverage: u64,
    pub native_inside_holed_coverage_usage: [u64; 6],
    pub native_chain_gap: u64,
    pub native_chain_overlap: u64,
    pub native_chain_overlap_covered: [u64; 6],
    pub native_epoch_reset: u64,
    pub native_conflict: u64,
    pub native_outside_open_turn: u64,
    pub native_outside_open_turn_usage: [u64; 6],
    pub native_after_turn_closed: u64,
    pub native_after_turn_closed_usage: [u64; 6],
    pub native_after_ui_flush: u64,
    pub native_after_ui_flush_usage: [u64; 6],
    pub ui_equal_total_repeat: u64,
    pub ui_equal_total_repeat_usage: [u64; 6],
    pub ui_in_native_turn_not_counted: u64,
    pub ui_in_native_turn_not_counted_usage: [u64; 6],
    pub ui_in_unbound_span: u64,
    pub v2_cumulative_base_uncounted: u64,
    pub v2_cumulative_base_uncounted_usage: [u64; 6],
    pub turn_closure_mismatch: u64,
    pub turn_reopened: u64,
    /// Closed-turn filter hits outside the exact recent ring: an older
    /// closure or a false positive. Natives there count 0 (usage below).
    pub closed_filter_hit_unconfirmed: u64,
    pub closed_filter_hit_unconfirmed_native_usage: [u64; 6],
    pub pending_overflow_flushes: u64,
    /// Visible local debt, only for the scan that parsed it: sessions ending
    /// this parse inside a still-open UI-only turn, their staged UI events and
    /// staged usage. Not carried to later scans.
    pub open_turn_ui_pending_sessions_this_scan: u64,
    pub open_turn_ui_pending_events_this_scan: u64,
    pub open_turn_ui_pending_usage_this_scan: [u64; 6],
    /// Open turns whose staged usage sum overflowed; never folded as zero.
    pub open_turn_ui_pending_unsummable_this_scan: u64,
}

// Exhaustive inventory preserves optional scan overlap admission under the
// existing layout contract. Fixed arrays add no separately owned heap bytes.
crate::heap_layout_bound::fields!(CodexScanDiagnostics; version, generation, state_titles, state_threads, spawn_edges, rollout_extents, session_index, created_thread_scoped_rollouts, identity_conflict_taxonomy, gates, unreadable_causes, quarantine_count, sample_offset, lineage, creator_slot_naming, sidecar_facts_heap_bytes, sidecar_reload_heap_bytes, sidecar_reload_cause, sidecar_keep_declined, sidecar_changed_homes);
crate::heap_layout_bound::fields!(CountingV2Receipts; v2_sessions, native_counted, native_not_authority, native_restated, native_inside_holed_coverage, native_inside_holed_coverage_usage, native_chain_gap, native_chain_overlap, native_chain_overlap_covered, native_epoch_reset, native_conflict, native_outside_open_turn, native_outside_open_turn_usage, native_after_turn_closed, native_after_turn_closed_usage, native_after_ui_flush, native_after_ui_flush_usage, ui_equal_total_repeat, ui_equal_total_repeat_usage, ui_in_native_turn_not_counted, ui_in_native_turn_not_counted_usage, ui_in_unbound_span, v2_cumulative_base_uncounted, v2_cumulative_base_uncounted_usage, turn_closure_mismatch, turn_reopened, closed_filter_hit_unconfirmed, closed_filter_hit_unconfirmed_native_usage, pending_overflow_flushes, open_turn_ui_pending_sessions_this_scan, open_turn_ui_pending_events_this_scan, open_turn_ui_pending_usage_this_scan, open_turn_ui_pending_unsummable_this_scan);
crate::heap_layout_bound::fields!(LoaderEvidence; reused_roots, reloaded_roots, absent_roots, completed_roots, failed_roots, reason, mixed_failure_reasons, identity_conflict, first_failure_root_digest, first_failure_stage, sqlite_extended_code, transient_retries, completed_after_retry, snapshot_fallbacks);
crate::heap_layout_bound::fields!(CensusGates; discovery_done, traversal_healthy, frozen_generation, state_complete, sidecar_complete, reconciliation_complete, clean_followup, census_complete);
crate::heap_layout_bound::fields!(RecoveryLineage; fingerprint_digest, file_key_digest, associated_file_count, legacy_file_association, file_reason, parsed_count, finalized, finalized_entity_count, successor_digests, previous_body_digest, final_body_digest, final_body_revision, before_current, after_current, before_disposition, after_disposition);
crate::heap_layout_bound::fields!(IdentityConflictTaxonomy; state_alias_keys, state_intra_root_row_keys, state_cross_root_keys, state_cross_root_progress_only_keys, state_cross_root_identity_field_keys, state_cross_root_field_differs, conflict_keys_total, conflict_keys_state_created, conflict_parent_child_edges);
crate::heap_layout_bound::fields!(StateRowFieldDiffs; title, tokens_used, archived, created_at, updated_at, model, rollout_path);
crate::heap_layout_bound::unit_enum!(false;
    LoaderReason: Complete | Io | SqliteBusy | SqliteOpenOrQuery | SqliteRowDecode
        | IncompleteShape | OtherFailure;
    LoaderStage: Open | Prepare | Query | Row;
    FileReason: NotParsedThisCycle | Complete | OwnershipIncomplete
        | RecognizedUsageDropped | ReadOrLineLoss;
);

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn first_root_stage_and_native_code_survive_later_failures_without_error_text() {
        let fault = |code, stage| {
            Err(anyhow::Error::new(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(code),
                Some("private credential error text".to_owned()),
            ))
            .context(stage)
            .context("private provider path"))
        };
        let mut evidence = LoaderEvidence::default();
        evidence.observe_root(
            &Ok(()),
            SidecarOpenCounts::default(),
            false,
            "successful root",
        );
        evidence.observe_root(
            &fault(26, LoaderStage::Prepare),
            SidecarOpenCounts::default(),
            false,
            "failed root one",
        );
        evidence.observe_root(
            &fault(10, LoaderStage::Row),
            SidecarOpenCounts::default(),
            false,
            "failed root two",
        );
        assert_eq!(evidence.completed_roots, 1);
        assert_eq!(evidence.failed_roots, 2);
        assert_eq!(
            evidence.first_failure_root_digest,
            Some(digest("failed root one"))
        );
        assert_eq!(evidence.first_failure_stage, Some(LoaderStage::Prepare));
        assert_eq!(evidence.sqlite_extended_code, Some(26));
        let text = serde_json::to_string(&evidence).unwrap();
        for forbidden in ["private", "credential", "successful root", "failed root"] {
            assert!(!text.contains(forbidden));
        }
    }
    /// [format] The unreadable sample keeps at most
    /// `UNREADABLE_SAMPLES` distinct events per cause, holds digests and
    /// enums only, survives the persisted round trip and merge, and an empty
    /// sample keeps the pre-sample bytes.
    #[test]
    fn unreadable_sample_is_bounded_digest_only_and_additive() {
        let empty = serde_json::to_value(UnreadableCauses::default()).unwrap();
        assert!(empty.get("samples").is_none());
        let old: UnreadableCauses =
            serde_json::from_str(r#"{"counts":[0,0,2,0,1,0,0,0]}"#).unwrap();
        assert!(old.samples.is_empty());
        // A wrong shape, and a well-sized sample of another form (the
        // unreleased `line:root:kind:hex` string), both load as empty.
        let mut string_form = vec![serde_json::json!([null, null, null, null]); 8];
        string_form[2][0] = "7:dot_codex:jsonl:00000000000000ff".into();
        for samples in [serde_json::json!([["7:moon"]]), string_form.into()] {
            let other_build: UnreadableCauses = serde_json::from_value(
                serde_json::json!({"counts": [0, 0, 2, 0, 1, 0, 0, 0], "samples": samples}),
            )
            .unwrap();
            assert!(other_build.samples.is_empty());
            assert_eq!(other_build.counts, old.counts);
        }

        let private = std::path::Path::new("/Users/private credential/.codex/sessions");
        let mut causes = UnreadableCauses::default();
        for file in [
            "a.jsonl",
            "b.jsonl.zst",
            "c.jsonl",
            "a.jsonl",
            "d.json",
            "e.jsonl",
        ] {
            let path = private.join(file);
            let key = path.to_string_lossy().into_owned();
            causes.record_sampled(UnreadableCause::OpenRead, 1, Some((&path, &key)));
        }
        causes.record_sampled(UnreadableCause::Reduction, 1, None);
        causes.record_sampled(UnreadableCause::Directory, 0, None);
        assert_eq!(causes.counts[UnreadableCause::OpenRead as usize], 6);
        let kept = causes.samples.0[UnreadableCause::OpenRead as usize];
        // a, b.zst, c, d: the repeated a.jsonl is kept once and e is past the bound.
        assert!(kept.iter().all(Option::is_some));
        let first = kept[0].unwrap().file.unwrap();
        assert_eq!(first.root, UnreadableRoot::DotCodex);
        assert_eq!(first.kind, UnreadableFileKind::Jsonl);
        let a_digest = digest(&private.join("a.jsonl").to_string_lossy());
        assert_eq!(first.key.to_be_bytes()[..], a_digest[..8]);
        assert_eq!(
            kept[1].unwrap().file.unwrap().kind,
            UnreadableFileKind::JsonlZst
        );
        assert_eq!(
            kept[3].unwrap().file.unwrap().kind,
            UnreadableFileKind::Other
        );
        let site_only = causes.samples.0[UnreadableCause::Reduction as usize][0].unwrap();
        assert!(site_only.file.is_none() && site_only.line > 0);
        assert!(causes.samples.0[UnreadableCause::Directory as usize]
            .iter()
            .all(Option::is_none));

        let text = serde_json::to_string(&causes).unwrap();
        for forbidden in ["/Users", "private", "credential", ".codex", "sessions"] {
            assert!(!text.contains(forbidden), "{forbidden}");
        }
        let a_key = first.key;
        assert!(text.contains(&format!(
            r#""root":"dot_codex","kind":"jsonl","key":{a_key}}}"#
        )));
        assert!(text.contains(&format!(r#"{{"line":{}}}"#, site_only.line)));
        let back: UnreadableCauses = serde_json::from_str(&text).unwrap();
        assert_eq!(back.samples.0, causes.samples.0);
        let mut merged = back;
        merged.merge(causes);
        assert_eq!(merged.samples.0, causes.samples.0, "merge stays bounded");
        assert_eq!(merged.counts[UnreadableCause::OpenRead as usize], 12);
    }
    /// [format] A failed open or read keeps its kind in the sample as a
    /// closed enum name, never the error or path text; a kind outside the set
    /// reads `other`. It survives the persisted round trip.
    #[test]
    fn unreadable_io_sample_keeps_only_the_error_kind() {
        let path = std::path::Path::new("/Users/private credential/.codex/sessions/a.jsonl");
        let key = path.to_string_lossy().into_owned();
        let mut causes = UnreadableCauses::default();
        let gone = std::io::Error::new(std::io::ErrorKind::NotFound, "private credential");
        causes.record_io_sampled(UnreadableCause::OpenRead, 1, Some((path, &key)), &gone);
        let slow = std::io::Error::from(std::io::ErrorKind::TimedOut);
        causes.record_io_sampled(UnreadableCause::OpenRead, 1, Some((path, &key)), &slow);
        let refused = std::io::Error::from(std::io::ErrorKind::WouldBlock);
        causes.record_io_sampled(UnreadableCause::OpenRead, 1, Some((path, &key)), &refused);
        assert_eq!(causes.counts[UnreadableCause::OpenRead as usize], 3);
        let kept = causes.samples.0[UnreadableCause::OpenRead as usize];
        assert_eq!(kept[0].unwrap().io, Some(UnreadableIo::NotFound));
        assert_eq!(kept[1].unwrap().io, Some(UnreadableIo::Other));
        assert_eq!(kept[2].unwrap().io, Some(UnreadableIo::WouldBlock));
        assert_eq!(kept[0].unwrap().file, kept[1].unwrap().file);
        let text = serde_json::to_string(&causes).unwrap();
        assert!(text.contains(r#""io":"not_found""#), "{text}");
        assert!(text.contains(r#""io":"other""#), "{text}");
        assert!(text.contains(r#""io":"would_block""#), "{text}");
        for forbidden in ["/Users", "private", "credential", ".codex", "sessions"] {
            assert!(!text.contains(forbidden), "{forbidden}");
        }
        let back: UnreadableCauses = serde_json::from_str(&text).unwrap();
        assert_eq!(back.samples.0, causes.samples.0);
    }
    #[test]
    fn reason_classification_never_uses_error_text() {
        let mut evidence = LoaderEvidence::default();
        evidence.observe(
            &Err(anyhow::Error::new(IncompleteShape).context("secret path")),
            true,
        );
        assert_eq!(evidence.reason, LoaderReason::IncompleteShape);
        evidence.observe(
            &Err(anyhow::anyhow!("credential and arbitrary provider error")),
            false,
        );
        evidence.observe(&Ok(()), false);
        assert!(evidence.mixed_failure_reasons);
        assert!(evidence.identity_conflict);
        assert_eq!(evidence.failed_roots, 2);
        assert_eq!(evidence.completed_roots, 1);
        assert!(!serde_json::to_string(&evidence).unwrap().contains("secret"));
    }
    #[test]
    fn fully_populated_schema_stays_content_free() {
        let mut diagnostics = CodexScanDiagnostics {
            version: 1,
            generation: u64::MAX,
            quarantine_count: u64::MAX,
            sample_offset: u64::MAX,
            ..Default::default()
        };
        let evidence = LoaderEvidence {
            completed_roots: u32::MAX,
            failed_roots: u32::MAX,
            first_failure_root_digest: Some([255; 32]),
            first_failure_stage: Some(LoaderStage::Prepare),
            sqlite_extended_code: Some(i32::MAX),
            transient_retries: u32::MAX,
            completed_after_retry: u32::MAX,
            snapshot_fallbacks: u32::MAX,
            ..Default::default()
        };
        diagnostics.state_titles = evidence;
        diagnostics.state_threads = evidence;
        diagnostics.spawn_edges = evidence;
        diagnostics.rollout_extents = evidence;
        diagnostics.session_index = evidence;
        diagnostics.created_thread_scoped_rollouts = u32::MAX;
        let field_differs = StateRowFieldDiffs {
            title: u32::MAX,
            tokens_used: u32::MAX,
            archived: u32::MAX,
            created_at: u32::MAX,
            updated_at: u32::MAX,
            model: u32::MAX,
            rollout_path: u32::MAX,
        };
        diagnostics.identity_conflict_taxonomy = IdentityConflictTaxonomy {
            state_alias_keys: u32::MAX,
            state_intra_root_row_keys: u32::MAX,
            state_cross_root_keys: u32::MAX,
            state_cross_root_progress_only_keys: u32::MAX,
            state_cross_root_identity_field_keys: u32::MAX,
            state_cross_root_field_differs: field_differs,
            conflict_keys_total: u32::MAX,
            conflict_keys_state_created: u32::MAX,
            conflict_parent_child_edges: u32::MAX,
        };
        // Counters saturate instead of wrapping.
        diagnostics
            .identity_conflict_taxonomy
            .observe_state_cross_root(field_differs);
        assert_eq!(
            diagnostics
                .identity_conflict_taxonomy
                .state_cross_root_field_differs,
            field_differs
        );
        let mut lineage = RecoveryLineage::new(
            "raw session id /Users/private credential",
            SnapshotQuarantineDisposition::RetryPending,
        );
        lineage.file_key_digest = Some([255; 32]);
        lineage.successor_digests = [[255; 32]; LINEAGE_SAMPLES];
        lineage.previous_body_digest = Some([255; 32]);
        lineage.final_body_digest = Some([255; 32]);
        lineage.parsed_count = u64::MAX;
        lineage.finalized_entity_count = u64::MAX;
        lineage.associated_file_count = u64::MAX;
        lineage.final_body_revision = u64::MAX;
        diagnostics.lineage = [Some(lineage); LINEAGE_SAMPLES];
        diagnostics.unreadable_causes.samples = UnreadableSamples(
            [[Some(UnreadableSample {
                line: u32::MAX,
                io: Some(UnreadableIo::PermissionDenied),
                file: Some(UnreadableFile {
                    root: UnreadableRoot::OtherHome,
                    kind: UnreadableFileKind::JsonlZst,
                    key: u64::MAX,
                }),
            }); UNREADABLE_SAMPLES]; 8],
        );
        let max = [u64::MAX; 6];
        let receipts = CountingV2Receipts {
            v2_sessions: u64::MAX,
            native_counted: u64::MAX,
            native_not_authority: u64::MAX,
            native_restated: u64::MAX,
            native_inside_holed_coverage: u64::MAX,
            native_inside_holed_coverage_usage: max,
            native_chain_gap: u64::MAX,
            native_chain_overlap: u64::MAX,
            native_chain_overlap_covered: max,
            native_epoch_reset: u64::MAX,
            native_conflict: u64::MAX,
            native_outside_open_turn: u64::MAX,
            native_outside_open_turn_usage: max,
            native_after_turn_closed: u64::MAX,
            native_after_turn_closed_usage: max,
            native_after_ui_flush: u64::MAX,
            native_after_ui_flush_usage: max,
            ui_equal_total_repeat: u64::MAX,
            ui_equal_total_repeat_usage: max,
            ui_in_native_turn_not_counted: u64::MAX,
            ui_in_native_turn_not_counted_usage: max,
            ui_in_unbound_span: u64::MAX,
            v2_cumulative_base_uncounted: u64::MAX,
            v2_cumulative_base_uncounted_usage: max,
            turn_closure_mismatch: u64::MAX,
            turn_reopened: u64::MAX,
            closed_filter_hit_unconfirmed: u64::MAX,
            closed_filter_hit_unconfirmed_native_usage: max,
            pending_overflow_flushes: u64::MAX,
            open_turn_ui_pending_sessions_this_scan: u64::MAX,
            open_turn_ui_pending_events_this_scan: u64::MAX,
            open_turn_ui_pending_usage_this_scan: max,
            open_turn_ui_pending_unsummable_this_scan: u64::MAX,
        };
        let mut bytes = serde_json::to_vec_pretty(&diagnostics).unwrap();
        bytes.extend(serde_json::to_vec_pretty(&receipts).unwrap());
        let text = String::from_utf8(bytes).unwrap();
        for forbidden in ["/Users", "credential", "raw session id"] {
            assert!(!text.contains(forbidden));
        }
    }
}

#[cfg(test)]
mod census_fence_tests {
    use super::*;
    use crate::snapshots::SnapshotSource;

    #[test]
    fn unreadable_causes_saturate_and_report_inconsistency() {
        assert_eq!(std::mem::size_of::<UnreadableCauses>(), 832);
        let mut causes = UnreadableCauses::default();
        causes.record(UnreadableCause::Metadata, u64::MAX);
        causes.record(UnreadableCause::Metadata, 1);
        assert_eq!(causes.counts[0], u64::MAX);
        assert!(causes.projection(u64::MAX).consistent);
        causes.record(UnreadableCause::Directory, 1);
        let inconsistent = causes.projection(u64::MAX);
        assert!(!inconsistent.consistent);
        assert!(inconsistent.unattributed.is_none());
    }

    #[test]
    fn census_fence_preserves_order_and_original_error() {
        let calls = std::cell::RefCell::new(Vec::new());
        let (result, rows) = crate::local_resource_diagnostics::capture(|| {
            observe_census_fence(SnapshotSource::Codex, CensusFencePhase::Outer, || {
                calls.borrow_mut().push("outer account/source");
                calls.borrow_mut().push("outer destination");
                Ok(())
            })?;
            observe_census_fence(SnapshotSource::Codex, CensusFencePhase::Inner, || {
                calls.borrow_mut().push("inner account/source");
                calls.borrow_mut().push("inner destination");
                Ok(())
            })
        });
        result.unwrap();
        assert_eq!(
            *calls.borrow(),
            vec![
                "outer account/source",
                "outer destination",
                "inner account/source",
                "inner destination",
            ]
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["counts"]["phase"], "outer");
        assert_eq!(rows[0]["counts"]["outcome"], "passed");
        assert_eq!(rows[1]["counts"]["phase"], "inner");
        assert_eq!(rows[1]["counts"]["outcome"], "passed");
        for row in &rows {
            assert_eq!(row["schema_version"], 2);
            assert_eq!(row["source"], "codex");
            assert_eq!(row["process_id"], std::process::id());
            assert!(row["observation"]["observed_unix_ms"].as_u64().is_some());
            assert_eq!(row["counts"].as_object().unwrap().len(), 2);
        }

        #[derive(Debug)]
        struct Original(std::sync::Arc<()>);
        impl std::fmt::Display for Original {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("PRIVATE_AUTHORITY_PATH_AND_ACCOUNT_CANARY")
            }
        }
        impl std::error::Error for Original {}
        let identity = std::sync::Arc::new(());
        calls.borrow_mut().clear();
        let (result, rows) = crate::local_resource_diagnostics::capture(|| -> Result<()> {
            observe_census_fence(SnapshotSource::Codex, CensusFencePhase::Outer, || {
                calls.borrow_mut().push("outer rejected");
                Err(anyhow::Error::new(Original(identity.clone())).context("PRIVATE_CONTEXT"))
            })?;
            panic!("outer rejection must prevent later checks");
        });
        let error = result.unwrap_err();
        assert!(std::sync::Arc::ptr_eq(
            &error.downcast_ref::<Original>().unwrap().0,
            &identity
        ));
        assert_eq!(error.to_string(), "PRIVATE_CONTEXT");
        assert_eq!(*calls.borrow(), vec!["outer rejected"]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["counts"]["phase"], "outer");
        assert_eq!(rows[0]["counts"]["outcome"], "rejected");
        assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));

        let (result, rows) = crate::local_resource_diagnostics::capture(|| {
            observe_census_fence(SnapshotSource::Codex, CensusFencePhase::Inner, || {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "PRIVATE_FENCE_ERROR",
                )
                .into())
            })
        });
        assert_eq!(
            result
                .unwrap_err()
                .downcast_ref::<std::io::Error>()
                .unwrap()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["counts"]["phase"], "inner");
        assert_eq!(rows[0]["counts"]["outcome"], "rejected");
        assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    }

    #[test]
    fn census_fence_runs_other_sources_without_a_row() {
        for source in [SnapshotSource::ClaudeCode, SnapshotSource::Pi] {
            let calls = std::cell::Cell::new(0);
            let (result, rows) = crate::local_resource_diagnostics::capture(|| {
                observe_census_fence(source, CensusFencePhase::Outer, || {
                    calls.set(calls.get() + 1);
                    Ok(())
                })?;
                observe_census_fence(source, CensusFencePhase::Inner, || {
                    calls.set(calls.get() + 1);
                    Err(anyhow::anyhow!("PRIVATE_OTHER_SOURCE"))
                })
            });
            assert!(result.is_err());
            assert_eq!(calls.get(), 2);
            assert!(rows.is_empty());
        }
    }
}
