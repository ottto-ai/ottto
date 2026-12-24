//! Private state store admitted by the index path and stored binding.
//! Storage rows convey custody, never acquisition, acceptance, or retirement authority.
//!
//! Keep the engine boundary here: callers must not depend on SQLite handles,
//! statements, SQL, or checkpoint tuples.
//!
//! Tail heads and pages are kinds of this store (`tail`), committed with the
//! index; the retired restart-record directory is only removed, never read.
use super::{scan_index_persistence, ScanIndex, SnapshotSource};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::{collections::BTreeMap, sync::Arc};

pub(super) const INTEGRITY_REPAIR: &str = "state_v2_integrity_requires_explicit_repair";

mod fence;
mod import;
mod runtime;

/// Rest-heap diagnostics: open store routes, or None while busy.
pub(crate) fn route_entries() -> Option<usize> {
    runtime::route_entries()
}
#[cfg(test)]
pub(crate) use runtime::retired_record_dir;
pub(crate) use runtime::source_erasure_alarm;
#[cfg(test)]
pub(crate) use runtime::{
    before_progress_import_for_test, claim_growth_for_test, damage_identity_row_for_test,
    drop_progress_ledger_chunk_for_test, edit_progress_rows_for_test,
    fail_next_progress_commit_for_test, identity_rows_for_test, import_progress_rows_for_test,
    lose_next_progress_commit_reply_for_test, take_progress_pages_for_test,
    take_progress_set_aside_for_test,
};
#[cfg(test)]
pub(crate) use runtime::{
    close_removed_routes_for_test, cold_close_for_test, mark_reload_for_test,
    release_collection_page_limit_for_test,
};
pub(super) mod telemetry;
#[cfg(test)]
pub(super) use runtime::erase_published;
#[cfg(any(test, target_os = "macos"))]
pub(super) use runtime::invalidate_tree;
pub(crate) use runtime::BaselineRelease;
pub(crate) use runtime::Hold;
pub(super) use runtime::{
    collection_page_limit, guard_external, head_read_ready, idle, load_locked, published,
    recovery_save_guard, runtime_path, save_locked,
};
mod catalogue;
mod codec;

/// The real exact stored-row decoder for the upgrade regression.
#[cfg(test)]
pub(super) fn terminal_loss_for_test(bytes: &[u8]) -> super::TerminalJsonlDisposition {
    codec::decode(bytes, 4096).unwrap()
}

mod ignored;
mod interning;
mod kinds;
mod kinds_accounts;
mod kinds_census;
mod kinds_files;
mod kinds_misc;
mod mapper;
mod progress;
mod sqlite;
pub(crate) use sqlite::history as upload_history;
#[cfg(test)]
pub(crate) use sqlite::sidecar as sqlite_sidecar;
mod tail;
use super::claude_request_money::e2::Carriers;
use kinds::KindCx;
#[allow(
    unused_imports,
    reason = "the acquisition cutover consumes this staged route"
)]
pub(in crate::snapshots) use runtime::tail_route::{
    carried_sessions, carry_tail, erase_tail, load_head, load_job_head, load_revisions,
    load_tail_pages, observe_tail, observe_tails, retire_tail, set_aside_tail, stage_job,
    stage_tail, tail_head_keys, tail_route_path, tail_set_aside, take_head_writes, unstage_tail,
    HeadLogConsumer,
};
#[cfg(test)]
pub(in crate::snapshots) use runtime::tail_route::{
    load_tail, staged_head_for_test, LOAD_HEAD_CALLS,
};
pub(in crate::snapshots) use sqlite::{sidecar, sqlite_uri};
#[allow(
    unused_imports,
    reason = "the acquisition cutover consumes these staged types"
)]
pub(in crate::snapshots) use tail::{
    CarryContents, Change, Collection, CollectionMeta, Common, DebtSummary, FileJob,
    InventoryFacts, JobUpdate, NoUploadRequired, Observation, PathCarry, Representation, SetAside,
    SetAsideCause, Shape, StagedFile, TailHead, UnreadableHead,
};

/// One lazy attachment keeps v2 custody, claim lineage and debt out of v1's
/// inline graph. An absent attachment borrows this immutable empty value.
#[derive(Clone, Debug, Default)]
pub(super) struct IndexState {
    pub(super) persistence_v2: Option<Arc<Runtime>>,
    pub(super) growth_claim_context: Option<Arc<super::sampled_audit::GrowthClaimContext>>,
    pub(super) growth_retention: BTreeMap<String, super::sampled_audit::GrowthRetention>,
}
pub(super) static EMPTY_INDEX: IndexState = IndexState {
    persistence_v2: None,
    growth_claim_context: None,
    growth_retention: BTreeMap::new(),
};
impl ScanIndex {
    pub(super) fn v2(&self) -> &IndexState {
        self.v2.as_deref().unwrap_or(&EMPTY_INDEX)
    }
    pub(super) fn v2_mut(&mut self) -> &mut IndexState {
        self.v2.get_or_insert_with(Box::default)
    }
}
crate::heap_layout_bound::fields!(IndexState; persistence_v2, growth_claim_context, growth_retention);

/// Runtime-only custody carrier. Only the verified v2 load route may install it.
/// Environment/sentinel state alone must never activate growth retention.
#[derive(Debug)]
pub(super) struct Runtime {
    active: bool,
    /// The route's source: its storage diagnostics carry it.
    source: crate::snapshots::SnapshotSource,
    session: std::sync::Mutex<Option<runtime::Session>>,
}
impl crate::heap_layout_bound::HeapLayoutBound for Runtime {
    fn heap_bound(&self, c: &mut crate::heap_layout_bound::Counter) -> Option<()> {
        // A live native connection is opaque to the Rust graph estimator.
        // Refuse overlap admission rather than claim an invented heap bound.
        if self.session.lock().ok()?.is_some() {
            return None;
        }
        c.add(0)
    }
}

/// `index`'s route made unreadable, as a poisoned session lock is: its
/// `runtime_path` reports `DbUnavailable` from now on.
#[cfg(test)]
pub(crate) fn poison_route_for_test(index: &ScanIndex) {
    let runtime = index.v2().persistence_v2.as_ref().expect("a routed index");
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _session = runtime.session.lock().unwrap();
        panic!("poisons the route's session lock");
    }));
}

/// Stable seam shared with selection and census retention. Derived/subset
/// indices carry the committed route; switch changes do not erase custody.
pub(crate) fn state_v2_growth_retention_active(index: &ScanIndex) -> bool {
    index
        .v2()
        .persistence_v2
        .as_ref()
        .is_some_and(|runtime| runtime.active)
}

const FORMAT: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    format: u32,
    db_id: String,
    binding: super::scan_index_persistence::Binding,
    fence_generation: u64,
}

impl scan_index_persistence::Source {
    // Lives here, not beside the enum: the integration tests compile that file alone.
    pub(crate) fn snapshot(self) -> SnapshotSource {
        match self {
            Self::Claude => SnapshotSource::ClaudeCode,
            Self::Codex => SnapshotSource::Codex,
            Self::Pi => SnapshotSource::Pi,
        }
    }
}

const INLINE_BYTES: usize = 512;
const PART_BYTES: usize = 256 * 1024;
const VALUE_BYTES: u64 = 64 * 1024 * 1024;
/// WAL length that triggers a PASSIVE checkpoint. A save rewrites the same
/// pages each pass, so checkpointing every few passes writes each database
/// page once for all of them. The WAL file shrinks back to the journal size
/// limit at the first commit after a checkpoint, so its length tracks live
/// frames only while that limit stays below this threshold.
const WAL_PASSIVE_BYTES: u64 = 32 * 1024 * 1024;
const WAL_ALARM_BYTES: u64 = 64 * 1024 * 1024;

/// Readable closed record catalogue (catalogue.rs). Field-backed kinds inherit
/// the original slot's privacy and presence contract.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(super) struct RecordKind(String);
impl RecordKind {
    fn parse(name: &str) -> Result<Self> {
        anyhow::ensure!(catalogue::accepts(name), Hold::UnknownRecordKind);
        Ok(Self(name.to_owned()))
    }
    fn name(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(super) enum RowKey {
    Meta(String),
    Record {
        kind: RecordKind,
        key_bytes: Vec<u8>,
        position: u64,
    },
    RequestSet(u64),
}
impl RowKey {
    fn record(kind: &str, key: impl Into<Vec<u8>>, position: u64) -> Result<Self> {
        Ok(Self::Record {
            kind: RecordKind::parse(kind)?,
            key_bytes: key.into(),
            position,
        })
    }
}

/// Shared lookup identity and lifetime are the only typed storage columns.
/// Record fields stay in their existing serde JSON value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Fixed {
    None,
    RequestSet { commitment: [u8; 32], refs: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(super) struct Header {
    key: RowKey,
    fixed: Fixed,
    value_version: u32,
    digest: [u8; 16],
    row_checksum: [u8; 16],
    len: u64,
    parts: u16,
}

/// Stored row bytes handed to path/reference extractors; a stored row is read
/// only if the extractor needs its value.
pub(super) trait Value {
    fn write(&self, out: &mut dyn Write) -> Result<()>;
}
/// One immutable encoded row: `value` is the exact stored (codec) bytes.
pub(super) struct RowInput<'a> {
    key: &'a RowKey,
    fixed: &'a Fixed,
    value_version: u32,
    value: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TxnMode {
    Read,
    Write,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CheckpointMode {
    Passive,
    Purge,
    IdleReclaim,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CheckpointState {
    Complete,
    Partial,
    Busy,
    Failed,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CheckpointResult {
    state: CheckpointState,
    log_frames: Option<u64>,
    checkpointed_frames: Option<u64>,
    wal_bytes: Option<u64>,
}
#[derive(Debug, PartialEq, Eq)]
pub(super) enum DurableCommitOutcome {
    Committed(u64),
    NotPublished,
    Published(u64),
    Ambiguous,
}

/// Physical owners, independent of source. Records retain a closed kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Table {
    Meta,
    Records,
    RequestSets,
}
impl Table {
    const ALL: [Self; 3] = [Self::Meta, Self::Records, Self::RequestSets];
}
#[derive(Clone, Copy, Debug)]
pub(super) struct RowPrefix {
    table: Table,
}

/// One verified row value, owned by the reader.
pub(super) enum ValueRead {
    /// The stored bytes, exactly as `read_value` writes them.
    Stored(Vec<u8>),
    /// The store's digest check expanded the stored zstd frame and hashed
    /// this expansion: exactly `codec::expand(stored, value_cap(key))`.
    Expanded(Vec<u8>),
}
pub(super) trait Transaction {
    fn get(&mut self, key: &RowKey) -> Result<Option<Header>>;
    fn read_value(&mut self, header: &Header, out: &mut dyn Write) -> Result<()>;
    /// `read_value` into one owned buffer bounded by the row's cap. A store
    /// may instead return the expansion its digest check verified, so the
    /// reader neither copies the stored bytes nor expands them again.
    fn read_owned(&mut self, header: &Header) -> Result<ValueRead> {
        let mut out = codec::Limited {
            inner: Vec::new(),
            len: 0,
            cap: value_cap(&header.key),
        };
        self.read_value(header, &mut out)?;
        Ok(ValueRead::Stored(out.inner))
    }
    fn put(&mut self, row: RowInput<'_>) -> Result<Header>;
    fn delete(&mut self, key: &RowKey) -> Result<bool>;
    /// Compare complete admitted bytes, never just a digest. Corruption errs.
    fn request_set_candidates(
        &mut self,
        commitment: &[u8; 32],
        after: u64,
        limit: usize,
    ) -> Result<Vec<Header>>;
    /// Changes only refs and its integrity digest; zero reclaims owner/parts.
    fn adjust_refs(&mut self, key: &RowKey, delta: i64) -> Result<u64>;
    /// The mapper decodes ONLY the replaced row's old packed reference list.
    /// New IDs already acquired by interning must be excluded from this diff;
    /// interning's acquisition is their +1. All changes share the row's txn.
    fn diff_refs(&mut self, old: &[RowKey], new: &[RowKey]) -> Result<()> {
        let mut deltas = std::collections::BTreeMap::<RowKey, i64>::new();
        for (refs, sign) in [(old, -1_i64), (new, 1_i64)] {
            for key in refs {
                anyhow::ensure!(
                    matches!(key, RowKey::RequestSet(_)),
                    "state_v2_reference_kind"
                );
                let count = deltas.entry(key.clone()).or_default();
                *count = count
                    .checked_add(sign)
                    .ok_or_else(|| anyhow::anyhow!("state_v2_reference_count"))?;
            }
        }
        for (key, delta) in deltas {
            if delta != 0 {
                self.adjust_refs(&key, delta)?;
            }
        }
        Ok(())
    }
    /// Header-only, key-ordered, one bounded page. `after` is exclusive.
    fn scan_prefix(
        &mut self,
        prefix: RowPrefix,
        after: Option<&RowKey>,
        limit: usize,
    ) -> Result<Vec<Header>>;
    fn scan_kind(
        &mut self,
        kind: &RecordKind,
        after: Option<&RowKey>,
        limit: usize,
    ) -> Result<Vec<Header>>;
    /// One exact key's rows in position order, from position 0 unless a cursor
    /// is given (exclusive). No other key's header is read.
    fn scan_record_key(
        &mut self,
        kind: &RecordKind,
        key_bytes: &[u8],
        after_position: Option<u64>,
        limit: usize,
    ) -> Result<Vec<Header>>;
    /// The one per-file error boundary. `Ok(Err(cause))`: the body's rows and
    /// this transaction's bookkeeping rolled back, and it stays usable. `Err`:
    /// a systemic failure no boundary can isolate; abandon the transaction.
    fn isolated(
        &mut self,
        body: &mut dyn FnMut(&mut dyn Transaction) -> Result<()>,
    ) -> Result<Result<()>>;
    /// An opaque value this transaction replaced or deleted may have held a
    /// private string: require the existing physical purge at commit.
    /// `bookkeeping`: only freshness bookkeeping rows went, so the purge's own
    /// epoch rows are bookkeeping too.
    fn mark_erasure(&mut self, bookkeeping: bool) -> Result<()>;
    fn commit(self, expected_generation: u64, next_generation: u64) -> DurableCommitOutcome;
}

const KEY_BYTES: usize = 4096;
const HEADER_BYTES: usize = 512;
const CONTROL_BYTES: u64 = 16 * 1024;
const MUTABLE_VALUE_BYTES: u64 = 1024 * 1024;

fn value_digest_start(version: u32) -> sha2::Sha256 {
    use sha2::Digest;
    let mut hash = sha2::Sha256::new();
    hash.update(b"ottto.scan-index.state-v2.value.v1\0");
    hash.update(version.to_be_bytes());
    hash
}
fn integrity(hash: sha2::Sha256) -> [u8; 16] {
    use sha2::Digest;
    hash.finalize()[..16]
        .try_into()
        .expect("fixed digest width")
}
/// Sizing target of one row's logical JSON: `row_cap` reports percent of it
/// and alarms at 75%. Mutable rows past their 1 MiB target still commit.
fn value_target(key: &RowKey) -> u64 {
    match key {
        RowKey::Meta(_) => CONTROL_BYTES,
        RowKey::Record { kind, .. } if kind.name().starts_with("raw_hold.") => VALUE_BYTES,
        // Tail fragments logical values well below this physical row limit.
        key if tail::owned(key) => VALUE_BYTES,
        // The two whole fields that exceed 1 MiB on real stores share the
        // value bound, so a large row commits without a standing alarm.
        RowKey::Record { kind, .. }
            if matches!(kind.name(), "scan_state.traversal" | "v1_field.birth_store") =>
        {
            VALUE_BYTES
        }
        RowKey::RequestSet(_) => VALUE_BYTES,
        _ => MUTABLE_VALUE_BYTES,
    }
}
/// Admission and decode bound, moved together so a row this build commits
/// also decodes on it.
fn value_cap(key: &RowKey) -> u64 {
    match key {
        RowKey::Meta(_) => CONTROL_BYTES,
        _ => VALUE_BYTES,
    }
}
fn admit_key(key: &RowKey) -> Result<()> {
    match key {
        RowKey::Meta(name) => anyhow::ensure!(
            control_name(name) && name.len() <= KEY_BYTES,
            "state_v2_control_admission"
        ),
        RowKey::Record {
            key_bytes,
            position,
            ..
        } => anyhow::ensure!(
            key_bytes.len() <= KEY_BYTES && *position <= i64::MAX as u64,
            "state_v2_key_admission"
        ),
        RowKey::RequestSet(id) => anyhow::ensure!(
            *id > 0 && *id <= i64::MAX as u64,
            "state_v2_number_admission"
        ),
    }
    Ok(())
}
fn admit_header(key: &RowKey, fixed: &Fixed) -> Result<()> {
    admit_key(key)?;
    anyhow::ensure!(
        match fixed {
            Fixed::None => !matches!(key, RowKey::RequestSet(_)),
            Fixed::RequestSet { refs, .. } =>
                matches!(key, RowKey::RequestSet(_)) && *refs > 0 && *refs <= i64::MAX as u64,
        },
        "state_v2_fixed_type"
    );
    Ok(())
}
fn value_version_supported(key: &RowKey, version: u32) -> bool {
    version == 1 || tail::owned(key) && tail::version_supported(version)
}
fn preflight(row: &RowInput<'_>) -> Result<Header> {
    admit_header(row.key, row.fixed)?;
    anyhow::ensure!(
        value_version_supported(row.key, row.value_version),
        "scan_index_representation_refused"
    );
    let len = row.value.len() as u64;
    anyhow::ensure!(len <= value_cap(row.key), "state_v2_value_admission");
    let logical_digest = codec::stored_digest(row.key, row.value_version, row.value)?;
    let parts = if matches!(row.key, RowKey::Meta(_)) || len <= INLINE_BYTES as u64 {
        0
    } else {
        len.div_ceil(PART_BYTES as u64) as u16
    };
    let mut header = Header {
        key: row.key.clone(),
        fixed: row.fixed.clone(),
        value_version: row.value_version,
        digest: logical_digest,
        row_checksum: [0; 16],
        len,
        parts,
    };
    header.row_checksum = if let RowKey::Meta(name) = row.key {
        control_checksum(name, row.value_version, row.value)
    } else {
        row_checksum(&header)?
    };
    Ok(header)
}

/// Canonical header bytes are explicitly versioned; serde names/order never
/// participate in this persistent contract. Optional zero stays distinct.
fn decode_projection(
    key: &RowKey,
    bytes: Option<&[u8]>,
    shared: Option<([u8; 32], u64)>,
) -> Result<Fixed> {
    anyhow::ensure!(bytes.is_none(), "state_v2_header_shape");
    if matches!(key, RowKey::RequestSet(_)) {
        let (commitment, refs) = shared.ok_or_else(|| anyhow::anyhow!("state_v2_shared_shape"))?;
        Ok(Fixed::RequestSet { commitment, refs })
    } else {
        anyhow::ensure!(shared.is_none(), "state_v2_header_shape");
        Ok(Fixed::None)
    }
}
fn row_checksum(h: &Header) -> Result<[u8; 16]> {
    use sha2::Digest;
    let mut hash = sha2::Sha256::new();
    hash.update(b"ottto.scan-index.state-v2.row.v1\0");
    fn bytes(hash: &mut sha2::Sha256, bytes: &[u8]) {
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    match &h.key {
        RowKey::Meta(name) => {
            hash.update([0]);
            bytes(&mut hash, name.as_bytes());
        }
        RowKey::Record {
            kind,
            key_bytes,
            position,
        } => {
            hash.update([1]);
            bytes(&mut hash, kind.name().as_bytes());
            bytes(&mut hash, key_bytes);
            hash.update(position.to_be_bytes());
        }
        RowKey::RequestSet(id) => {
            hash.update([2]);
            bytes(&mut hash, b"request_hash_set");
            hash.update(id.to_be_bytes());
        }
    }
    hash.update(h.value_version.to_be_bytes());
    if let Fixed::RequestSet { commitment, refs } = &h.fixed {
        hash.update(commitment);
        hash.update(refs.to_be_bytes());
    }
    hash.update([0]); // Reserved nullable header has no record projection.
    hash.update(h.digest);
    hash.update(h.len.to_be_bytes());
    hash.update(h.parts.to_be_bytes());
    hash.update([u8::from(h.parts == 0)]);
    Ok(integrity(hash))
}

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::upgrade_rows::seed_published_rows_for_test;

/// Recreate a retired raw slot and its inventory in a published fixture.
#[cfg(test)]
pub(crate) fn seed_retired_raw_hold_for_test(index: &ScanIndex, field: &str, key: &str, raw: &str) {
    runtime::with_session_db(index, |db| {
        let generation = db.read_control::<u64>("generation").unwrap().unwrap();
        let mut tx = db.begin(TxnMode::Write).unwrap();
        let kind = format!("raw_hold.{field}");
        assert!(catalogue::retired(&kind));
        let hold = mapper::key(&kind, key, 0).unwrap();
        tx.put(RowInput {
            key: &hold,
            fixed: &Fixed::None,
            value_version: 1,
            value: raw.as_bytes(),
        })
        .unwrap();
        let metadata = mapper::key("v1_field.repair_provenance", "", 0).unwrap();
        let header = tx.get(&metadata).unwrap().unwrap();
        let mut value: serde_json::Value = mapper::read(&mut tx, &header, None).unwrap();
        value["entries"][field] = serde_json::json!({
            key: {"charge": raw.len() + key.len() + 1024, "owner": null}
        });
        mapper::put(&mut tx, &metadata, &value).unwrap();
        assert_eq!(
            tx.commit(generation, generation + 1),
            DurableCommitOutcome::Committed(generation + 1)
        );
    });
}

/// Controls are stored as plain serde JSON, bounded before allocation grows.
fn control_json<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    codec::json(value, CONTROL_BYTES)
}
fn control_checksum(name: &str, version: u32, value: &[u8]) -> [u8; 16] {
    use sha2::Digest;
    let mut hash = sha2::Sha256::new();
    hash.update(b"ottto.scan-index.state-v2.control.v1\0");
    hash.update((name.len() as u64).to_be_bytes());
    hash.update(name.as_bytes());
    hash.update(version.to_be_bytes());
    hash.update((value.len() as u64).to_be_bytes());
    hash.update(value);
    integrity(hash)
}

fn control_name(name: &str) -> bool {
    matches!(
        name,
        "identity"
            | "schema_version"
            | "catalogue_layout"
            | "job_template_since"
            | "generation"
            | "phase"
            | "erasure_success"
            | "erasure_failures"
            | "erasure_purged_epoch"
            | "reference_check_success"
            | "reference_check_attempt"
            | "reference_drift"
            | "store_growth_success"
            | "minimum_writer_capability"
            | "erasure_pending"
            | "erasure_since"
            | "erasure_attempt"
            | "next_request_set_id"
            | "baseline_bytes"
            | "baseline_digest"
            | "repair_commitment"
            | "field_presence"
            | "limits"
            | "progress_generation"
            | "progress_import"
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StorageLimits {
    inline_bytes: u64,
    header_bytes: u64,
    chunk_bytes: u64,
    mutable_value_bytes: u64,
    raw_value_bytes: u64,
}
impl StorageLimits {
    fn current() -> Self {
        Self {
            inline_bytes: INLINE_BYTES as u64,
            header_bytes: HEADER_BYTES as u64,
            chunk_bytes: PART_BYTES as u64,
            mutable_value_bytes: MUTABLE_VALUE_BYTES,
            raw_value_bytes: VALUE_BYTES,
        }
    }
}

// Upload progress as keyed rows, for the source's progress owner.
pub(crate) use progress::{
    import_progress_rows, read_progress_ledger, read_progress_rows, Marker as ProgressMarker,
    Point as ProgressPoint, ProgressPage, ProgressRead, ProgressRows,
};
// OPS-only maintenance and counts/bytes/times diagnostics seams.
pub(super) use runtime::before_collection;

#[cfg(test)]
mod codex_on_tests;
#[cfg(test)]
mod money_fault_tests;
#[cfg(test)]
pub(super) mod money_test_support;
#[cfg(test)]
mod vacuum_swap_tests;
#[cfg(test)]
pub(crate) use runtime::{
    seed_tail_kinds_for_test, seed_tail_literals_for_test, stage_tail_for_test,
    tail_kind_counts_for_test, tail_published_for_test, TAIL_FACT_LITERALS,
};
// Growth receipts attest confirmed DB custody, independently of the root fence.
pub(super) use runtime::{claim_growth_locked, confirmed_growth_stamp};

pub(super) fn growth_claim_refused(reason: &'static str) {
    telemetry::event("growth_claim_refused", &reason);
}

/// The synthetic money oracle reads identical files through separate stores.
/// Give each fixture store a cutoff predating those inputs.
#[cfg(test)]
pub(crate) fn seed_job_fixture_cutoff(index: &ScanIndex) {
    runtime::with_session_db(index, |db| {
        db.control("job_template_since", &1_u64).unwrap();
    });
}

#[cfg(test)]
pub(crate) fn fail_next_carrier_save_for_test(index: &ScanIndex) {
    runtime::with_session_db(index, |db| sqlite::fence_commit_writing(db, "generation"));
}

#[cfg(test)]
pub(crate) use import::{with_carrier_head_error_for_test, with_carrier_store_error_for_test};

#[cfg(test)]
pub(crate) fn seed_unreadable_tail_head_for_test(index: &ScanIndex, key: &str) {
    replace_tail_head_bytes_for_test(index, key, &[0]);
}

/// Replace only the persisted head. The fixture reloads the index afterward.
#[cfg(test)]
pub(crate) fn replace_tail_head_bytes_for_test(index: &ScanIndex, key: &str, head: &[u8]) {
    seed_tail_head_for_test(index, |tx| {
        tail::put_head_for_test(tx, key.as_bytes(), head)
    });
}

#[cfg(test)]
pub(crate) fn seed_future_carrier_head_for_test(index: &ScanIndex, key: &str) {
    seed_tail_head_for_test(index, |tx| tail::future_head_for_test(tx, key.as_bytes()));
}

#[cfg(test)]
pub(crate) fn tail_head_bytes_for_test(index: &ScanIndex, key: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    runtime::with_session_db(index, |db| {
        let mut tx = db.begin(TxnMode::Read).unwrap();
        bytes = tail::head_bytes_for_test(&mut tx, key.as_bytes()).unwrap();
    });
    bytes
}

/// Fold the store's WAL into its database file, as a carry fixture leaves
/// the store for another build to open.
#[cfg(test)]
pub(crate) fn clean_checkpoint_for_test(index: &ScanIndex) {
    runtime::with_session_db(index, |db| db.clean_checkpoint().unwrap());
}

/// The committed head's reduction, revision and reduction membership, without
/// the freshness debt (`Revisions`), which a held file's debt bookkeeping may
/// change.
#[cfg(test)]
pub(crate) fn tail_head_reduction_for_test(
    index: &ScanIndex,
    key: &str,
) -> (u32, Vec<u8>, Vec<(String, u64)>) {
    let head = load_head(index, key, u32::MAX).unwrap().unwrap();
    let table = head
        .table
        .iter()
        .filter(|(collection, _)| **collection != Collection::Revisions)
        .map(|(collection, entry)| (format!("{collection:?}"), entry.pages))
        .collect();
    (head.revision, head.body, table)
}

#[cfg(test)]
pub(crate) fn tail_set_aside_attempts_for_test(index: &ScanIndex, key: &str) -> Option<u32> {
    tail_set_aside(index, key)
        .unwrap()
        .map(|marker| marker.attempts)
}

#[cfg(test)]
fn seed_tail_head_for_test(
    index: &ScanIndex,
    write: impl FnOnce(&mut dyn Transaction) -> Result<()>,
) {
    runtime::with_session_db(index, |db| {
        let mut tx = db.begin(TxnMode::Write).unwrap();
        write(&mut tx).unwrap();
        let next = index.generation + 1;
        assert_eq!(
            tx.commit(index.generation, next),
            DurableCommitOutcome::Committed(next)
        );
    });
}

/// A historical store fixture: ordinary layout-2 archive manifest and members,
/// including an attempt counter that the new reader must never apply.
#[cfg(test)]
pub(in crate::snapshots) fn seed_0217_archive_for_test(index: &ScanIndex, key: &str) {
    runtime::with_session_db(index, |db| {
        let mut tx = db.begin(TxnMode::Write).unwrap();
        mapper::put(
            &mut tx,
            &mapper::key("v1_field.archives", "", 0).unwrap(),
            &1_u64,
        )
        .unwrap();
        mapper::put(
            &mut tx,
            &mapper::key("v1_field.archives", key, 1).unwrap(),
            &serde_json::json!({
                "context":null,"owner":null,"stamp":null,
                "disposition":{"Held":{"cause":"CompressedAdmissionRefused","quiet":false}},
                "work":{"attempts":1,"header_attempts":4}
            }),
        )
        .unwrap();
        mapper::put(
            &mut tx,
            &mapper::key("v1_field.archive_deferred_alarm_count", "", 0).unwrap(),
            &1_u64,
        )
        .unwrap();
        assert_eq!(
            tx.commit(index.generation, index.generation + 1),
            DurableCommitOutcome::Committed(index.generation + 1)
        );
    });
}

#[cfg(test)]
pub(in crate::snapshots) fn assert_0217_archive_rows_for_test(
    index: &ScanIndex,
    key: &str,
    present: bool,
) {
    runtime::with_session_db(index, |db| {
        let mut tx = db.begin(TxnMode::Read).unwrap();
        for (kind, member, position) in [
            ("v1_field.archives", "", 0),
            ("v1_field.archives", key, 1),
            ("v1_field.archive_deferred_alarm_count", "", 0),
        ] {
            let row = mapper::key(kind, member, position).unwrap();
            assert_eq!(tx.get(&row).unwrap().is_some(), present, "{row:?}");
        }
    });
}
