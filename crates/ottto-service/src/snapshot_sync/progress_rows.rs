//! Upload progress of a routed source as keyed rows of its custody store: the
//! two keyed cache maps and the ledger (every other durable field). A
//! route's first load commits its empty progress under the import marker;
//! the rows are the only progress the source reads or writes.
//!
//! A page COMMIT is the receipt: a crash before it re-offers the exact body,
//! and once it is durable the graph may settle against it.
use super::*;
use crate::local_resource_diagnostics::stage_memory;
use crate::snapshots::claude_request_identity::{AcceptedSession, IdentityScope};
use crate::snapshots::{ProgressMarker, ProgressPage, ProgressPoint, ProgressRead};

/// Fields the ledger never holds: the keyed maps and the generation.
const KEYED: [&str; 3] = [
    "accepted_cache_states",
    "accepted_cache_heads",
    "generation",
];

pub(super) fn valid_cache_state(key: &str, state: &serde_json::Value) -> bool {
    is_snapshot_fingerprint(key)
        && state
            .get("observations")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|rows| rows.len() <= crate::snapshots::cache_observations::MAX_ROWS)
        && serde_json::to_vec(state)
            .is_ok_and(|bytes| bytes.len() <= crate::snapshots::cache_observations::MAX_STATE_BYTES)
}

pub(super) fn valid_cache_head(key: &str, head: &str) -> bool {
    is_snapshot_fingerprint(key) && is_snapshot_fingerprint(head)
}

impl SnapshotUploadProgress {
    /// A pass's progress for its loaded index: the route's rows when the
    /// source has native custody. Older on-disk progress files are not read.
    pub(super) fn load_for_index(
        index: &ScanIndex,
        index_path: &Path,
        path: &Path,
        namespace: &str,
        witness: SnapshotQuarantineWitness,
    ) -> Result<Self> {
        if !crate::snapshots::state_v2_growth_retention_active(index) {
            return Err(crate::snapshots::state_v2::Hold::ReloadRequired.into());
        }
        // The prepare's `progress` stage is the lock and read; a first
        // import and its commit are `progress_import`, after it.
        let read_stage = stage_memory::interval(stage_memory::Stage::Progress);
        let owner = SnapshotProgressLock::acquire(path)?.for_v2(path);
        let read = crate::snapshots::read_progress_rows(index_path, &owner)?;
        let mut progress = if read.ledger.is_none() && read.marker.is_none() {
            drop(read_stage);
            let _import = stage_memory::interval(stage_memory::Stage::ProgressImport);
            Self::init_rows(index, index_path, &owner, namespace, &witness)?
        } else {
            let progress = Self::from_rows(read, namespace, &witness)?;
            drop(read_stage);
            progress
        };
        progress.finish_load(witness);
        Ok(progress)
    }

    /// The ledger of this progress. Identity hints are rows of their own
    /// (`accepted_identity_scope` holds their barriers).
    pub(super) fn ledger_row(&mut self) -> Result<serde_json::Value> {
        let states = std::mem::take(&mut self.accepted_cache_states);
        let heads = std::mem::take(&mut self.accepted_cache_heads);
        let hints = std::mem::take(&mut self.accepted_identity_buckets);
        let ledger = serde_json::to_value(&*self);
        self.accepted_cache_states = states;
        self.accepted_cache_heads = heads;
        self.accepted_identity_buckets = hints;
        let mut ledger = ledger.context("encode snapshot upload progress ledger")?;
        let fields = ledger
            .as_object_mut()
            .context("snapshot upload progress ledger is an object")?;
        for field in KEYED {
            fields.remove(field);
        }
        Ok(ledger)
    }

    /// Rebuild from hydrated rows. Invalid keyed rows are set aside, counted
    /// and stay stored; an invalid ledger holds the whole source.
    fn from_rows(
        read: ProgressRead,
        namespace: &str,
        witness: &SnapshotQuarantineWitness,
    ) -> Result<Self> {
        let ProgressRead {
            cache_state,
            cache_head,
            ledger,
            mut rows,
            ..
        } = read;
        let mut ledger = ledger.context("state_v2 upload progress rows lack their ledger")?;
        let (mut states, mut heads) = (BTreeMap::new(), BTreeMap::new());
        let (mut bad_states, mut bad_heads) = (Vec::new(), Vec::new());
        for (key, state) in cache_state {
            if valid_cache_state(&key, &state) {
                states.insert(key, state);
            } else {
                bad_states.push(key);
            }
        }
        for (key, head) in cache_head {
            match head.as_str() {
                Some(head) if valid_cache_head(&key, head) => {
                    heads.insert(key, head.to_owned());
                }
                _ => bad_heads.push(key),
            }
        }
        rows.set_aside(&bad_states, &bad_heads)?;
        ledger
            .as_object_mut()
            .context("state_v2 upload progress ledger is an object")?
            .insert("generation".into(), rows.generation().into());
        let mut progress: Self =
            serde_json::from_value(ledger).context("parse state_v2 upload progress ledger")?;
        progress.accepted_cache_states = states;
        progress.accepted_cache_heads = heads;
        if progress.destination_namespace_hash != namespace {
            // Another destination's progress, as the JSON load clears it.
            progress = Self::new(namespace.to_owned(), witness.clone());
            progress.generation = rows.generation();
        } else {
            anyhow::ensure!(
                progress.valid(namespace),
                "state_v2 upload progress ledger is invalid"
            );
        }
        progress.rows = Some(Box::new(rows));
        Ok(progress)
    }

    /// A route's first progress load: its empty progress becomes the first
    /// rows with the import marker at P = 1. A failed COMMIT holds this pass,
    /// and the next load tries again.
    fn init_rows(
        index: &ScanIndex,
        index_path: &Path,
        owner: &SnapshotProgressLock,
        namespace: &str,
        witness: &SnapshotQuarantineWitness,
    ) -> Result<Self> {
        let mut progress = Self::new(namespace.to_owned(), witness.clone());
        if progress.commit_first_rows(index, index_path, owner, b"")? {
            return Ok(progress);
        }
        // Another writer's first load committed first: its rows win.
        Self::from_rows(
            crate::snapshots::read_progress_rows(index_path, owner)?,
            namespace,
            witness,
        )
    }

    /// Commit this progress as the route's first rows: its keyed maps, its
    /// ledger and its identity hints, with the import marker over `input`,
    /// at P = 1 in one transaction; the rows attach to `self`. `false`:
    /// another writer's rows are already there and nothing was written.
    fn commit_first_rows(
        &mut self,
        index: &ScanIndex,
        index_path: &Path,
        owner: &SnapshotProgressLock,
        input: &[u8],
    ) -> Result<bool> {
        let marker = ProgressMarker {
            sha256: crate::hex::encode(&Sha256::digest(input)),
            generation: self.generation,
        };
        self.accepted_identity_scope = IdentityScope {
            key_epoch: self.accepted_identity_buckets.resident_epoch(),
            ..IdentityScope::default()
        };
        let ledger = self.ledger_row()?;
        let points = self.accepted_identity_buckets.dirty();
        let page = (
            &self.accepted_cache_states,
            &self.accepted_cache_heads,
            &ledger,
        );
        let Some(rows) = crate::snapshots::import_progress_rows(
            index, index_path, owner, page, &points, &marker,
        )?
        else {
            return Ok(false);
        };
        self.generation = rows.generation();
        self.rows = Some(Box::new(rows));
        self.accepted_identity_buckets.release();
        Ok(true)
    }

    /// Write one progress page: the changed keyed rows and the ledger, at
    /// this pass's progress generation. Nothing durable on NotPublished: RAM
    /// keeps every change and the next save writes it again.
    /// Identity hints whose encoded value changed ride the same commit as
    /// rows; once durable every resident hint is released.
    pub(super) fn save_rows(&mut self, path: &Path) -> Result<()> {
        let owner = SnapshotProgressLock::acquire(path)?.for_v2(path);
        let ledger = self.ledger_row()?;
        let points = self.accepted_identity_buckets.dirty();
        let rows = self
            .rows
            .as_mut()
            .context("snapshot upload progress rows are not loaded")?;
        if rows.generation() != self.generation {
            return Err(anyhow!("snapshot upload progress changed concurrently"));
        }
        let page = (
            &self.accepted_cache_states,
            &self.accepted_cache_heads,
            &ledger,
        );
        match rows.commit(&owner, page, &points)? {
            ProgressPage::Committed(generation) => self.generation = generation,
            ProgressPage::Unchanged => {}
            ProgressPage::NotPublished => {
                return Err(anyhow!("snapshot upload progress page was not published"))
            }
        }
        self.accepted_identity_buckets.release();
        Ok(())
    }

    /// Before a consumer reads identity hints: load the stored rows of
    /// `sessions` not resident, under the stored scope. A row from before a
    /// key epoch change or under another epoch stays unloaded; one from
    /// before a replay change loads without retained proof.
    pub(super) fn load_identity<'s>(
        &mut self,
        sessions: impl IntoIterator<Item = &'s str>,
    ) -> Result<()> {
        let Some(rows) = self.rows.as_deref() else {
            return Ok(());
        };
        let hints = &mut self.accepted_identity_buckets;
        let scope = &mut self.accepted_identity_scope;
        let epoch = hints.epoch();
        if scope.key_epoch != epoch {
            hints.discard_resident(scope.key_epoch.is_some());
            scope.key_epoch = epoch;
            scope.discard_before = self.generation.saturating_add(1);
        }
        let keys = (sessions.into_iter())
            .filter_map(|session| hints.row_name(session))
            .filter(|name| !hints.holds_row(name))
            .collect::<BTreeSet<_>>();
        let discard_before = scope.discard_before;
        let points = rows.read_points::<ProgressPoint<AcceptedSession>>(&keys, |_, point| {
            point.progress_generation >= discard_before && hints.admissible(&point.accepted)
        })?;
        for (name, point) in points {
            hints.admit(name, point.accepted);
        }
        Ok(())
    }

    /// The committed ledger, as a durable-state read (partial checkpoint).
    pub(super) fn durable_rows(
        &self,
        index_path: &Path,
        owner: &SnapshotProgressLock,
    ) -> Result<Self> {
        let (ledger, generation) = crate::snapshots::read_progress_ledger(index_path, owner)?;
        let mut ledger = ledger.context("state_v2 upload progress rows lack their ledger")?;
        ledger
            .as_object_mut()
            .context("state_v2 upload progress ledger is an object")?
            .insert("generation".into(), generation.into());
        serde_json::from_value(ledger).context("parse state_v2 upload progress ledger")
    }
}

pub(super) const SNAPSHOT_UPLOAD_PROGRESS_SCHEMA_VERSION: u16 = 3;

/// Durable, privacy-minimal progress for one policy-scoped scan index.
///
/// The scanner cannot commit its final `ScanIndex` until every changed
/// snapshot is accepted: committing it earlier would silently drop the files
/// represented by a later failed batch. Persisting only the stable semantic
/// snapshot fingerprints lets a restart skip already-accepted pages without
/// retaining titles, paths, or prompts. Numeric cache evidence and opaque accepted
/// head tokens survive cycle cleanup for later corrections; session keys are hashes.
/// A subset of the current file/entity incidence table, containing only cache
/// evidence actually deferred for missing accepted predecessor authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct PendingCacheHeadFile {
    pub(super) source_file_fingerprint: String,
    pub(super) group_fingerprint: String,
    /// Semantic entity -> hashed session key; no source body or authority.
    pub(super) entities: BTreeMap<String, String>,
    /// Sessions whose head arrival already reached a saved current file group.
    /// Failed bodies remain owed, but normal quarantine drives their retry.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) reselected_heads: BTreeMap<String, String>,
    /// Exact cache-bearing settlements recorded only after the index save.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(super) settled_entities: BTreeSet<String>,
}

/// A server head-CAS challenge this session still owes an answer. The
/// challenge binds the server's current head to the exact refused revision v2
/// hash, so the next upload can replace the stale base through the backend's
/// existing rescan handshake instead of conflicting on it forever.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct HeadConflictChallenge {
    pub(super) challenge: String,
    pub(super) stale_revision_v2_hash: String,
    /// Answers the server refused again. Counted and logged; never terminal,
    /// so an unrecovered session keeps today's retryable conflict hold.
    #[serde(default)]
    pub(super) answer_attempts: u32,
    /// When an answer to THIS challenge and revision was last refused; 0 when
    /// none was. A re-send of the same held body waits its conflict probe
    /// after it; a new challenge or revision resets it.
    #[serde(default)]
    pub(super) last_answer_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct PermanentSnapshotRejection {
    pub(super) body_witness: String,
    /// Old enum vocabulary only: `original_pair_candidate_unproved` is
    /// written as `other`, so an older daemon keeps reading and suppressing it.
    pub(super) reason: crate::upload_receipts::RejectedUsageReason,
    /// Optional daily/one-time re-offer schedule for this exact body. Older
    /// daemons ignore it; a malformed value disables only this record's retry.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "reason_reoffer::serialize",
        deserialize_with = "reason_reoffer::deserialize"
    )]
    pub(super) reoffer: Option<reason_reoffer::RefusalReoffer>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "stale_owed::decode_exposure"
    )]
    pub(super) exposure: Option<stale_owed::Exposure>,
    /// Exact older revisions remain with their existing refusal owner.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) revisions: BTreeMap<String, PermanentSnapshotRejection>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct SnapshotUploadProgress {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) telemetry_only: Option<Box<telemetry_only::Ledger>>,
    pub(super) schema_version: u16,
    /// A routed source's progress rows; never serialized into the ledger.
    #[serde(skip)]
    pub(super) rows: Option<Box<crate::snapshots::ProgressRows>>,
    #[serde(default)]
    pub(super) generation: u64,
    pub(super) destination_namespace_hash: String,
    /// Full replay generation whose ACKs populate this ledger. A new reviewed
    /// replay must not inherit ACKs for identical entities from an older
    /// generation, while a restart of the same generation must still resume.
    #[serde(default)]
    pub(super) historical_replay_generation: Option<String>,
    #[serde(default)]
    pub(super) accepted_fingerprints: BTreeSet<String>,
    /// Exact local body witness accepted for each semantic entity. Schema v3
    /// prevents a crash-resume ledger for curve A from suppressing corrected
    /// curve B, while the backend continues to ACK the stable semantic
    /// fingerprint.
    #[serde(default)]
    pub(super) accepted_body_witnesses: BTreeMap<String, String>,
    /// Exact context of each durable stored-body ACK; absent means unknown.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) accepted_body_contexts: BTreeMap<String, String>,
    #[serde(skip)]
    pub(super) context_resend: upload_context_resend::Cycle,
    /// Admission only: current live incidence plus bounded unsettled ACK debt.
    #[serde(skip, default = "ack_retention::default_ack_capacity")]
    pub(super) ack_capacity: usize,
    /// ACKs outside known live incidence; includes valid unindexed debt.
    #[serde(skip)]
    pub(super) retained_stale_ack_count: usize,
    #[serde(default)]
    pub(super) accepted_cache_states: BTreeMap<String, serde_json::Value>,
    /// Class L bucket/share fingerprints, written only for stored-body ACKs.
    #[serde(
        default,
        skip_serializing_if = "crate::snapshots::claude_request_identity::AcceptedBuckets::is_empty"
    )]
    pub(super) accepted_identity_buckets:
        crate::snapshots::claude_request_identity::AcceptedBuckets,
    /// Routed progress: the stored identity rows' barriers. The hints
    /// themselves are rows of their own, loaded per page.
    #[serde(
        default,
        skip_serializing_if = "crate::snapshots::claude_request_identity::IdentityScope::is_unset"
    )]
    pub(super) accepted_identity_scope: crate::snapshots::claude_request_identity::IdentityScope,
    #[serde(default)]
    pub(super) accepted_cache_heads: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) pending_cache_heads: BTreeMap<String, PendingCacheHeadFile>,
    /// Head-CAS conflict challenges keyed like `accepted_cache_heads`. Any
    /// accepted or unchanged ACK for the session clears its entry.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) head_conflict_challenges: BTreeMap<String, HeadConflictChallenge>,
    #[serde(default)]
    pub(super) quarantined_fingerprints: BTreeMap<String, SnapshotQuarantineRecord>,
    /// Exact server-permanent refusals. Same destination, entity and body only;
    /// parser/replay epochs and premature retry timers cannot erase this fact.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) permanent_rejections: BTreeMap<String, PermanentSnapshotRejection>,
    #[serde(skip)]
    pub(super) active_quarantine_witness: Option<SnapshotQuarantineWitness>,
    /// Runtime leases for quarantine entries selected this cycle. The durable
    /// record stays armed with its next future deadline until an exact ACK
    /// clears it; this set only bypasses suppression for the current request.
    #[serde(skip)]
    pub(super) active_quarantine_retries: BTreeSet<String>,
    /// Runtime leases for refusals re-offered this cycle: fingerprint -> the
    /// exact refused body witness. Only that body passes permanent
    /// suppression, once per logical offer; the refusal stays durable.
    #[serde(skip)]
    pub(super) active_reason_reoffers: BTreeMap<String, String>,
    #[serde(skip)]
    pub(super) attempted_reason_reoffers: BTreeSet<String>,
    #[serde(skip)]
    pub(super) reason_reoffer_counts: reason_reoffer::ReofferCounts,
    #[serde(skip)]
    pub(super) terminal_contract_retry_pending_save: bool,
    /// Only exact entity ACKs observed in this cycle; never restored from disk.
    #[serde(skip)]
    pub(super) fresh_context_body_acks: BTreeMap<String, String>,
    #[serde(skip)]
    pub(super) context_receipt_candidates: Vec<crate::snapshots::UploadContextReceiptCandidate>,
    #[serde(skip)]
    pub(super) request_contributions:
        BTreeMap<String, (String, crate::snapshots::upload_context_receipt::SlotRows)>,
    /// Sessions whose identity-503 deferral still owes a later main-upload
    /// ACK (`cache_session_key`). Absent is unknown or nothing owed; only an
    /// empty set clears the walk's `Isolated503` cause.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "decode_identity_503_pending"
    )]
    pub(super) identity_503_pending: Option<BTreeSet<String>>,
    /// Main page upload only: this pass's identity-503 inserts. `None`
    /// elsewhere (bootstrap probes, retries), which neither record nor drain.
    #[serde(skip)]
    pub(super) identity_503_pass: Option<BTreeSet<String>>,
}

/// Malformed custody decodes as absent (unknown), never as an empty set.
fn decode_identity_503_pending<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<Option<BTreeSet<String>>, D::Error> {
    let value = serde_json::Value::deserialize(decoder)?;
    Ok(serde_json::from_value::<BTreeSet<String>>(value)
        .ok()
        .filter(|keys| keys.iter().all(|key| is_snapshot_fingerprint(key))))
}

impl SnapshotUploadProgress {
    /// A server-attested record of an earlier upload to this destination: an
    /// accepted, quarantined or refused body, or accepted cache evidence
    /// (prior history). A saved generation, a replay claim or a
    /// pending cache head is this daemon's own claim, saved before any upload,
    /// so it is not evidence.
    pub(super) fn records_server_attested_upload(&self) -> bool {
        !self.accepted_fingerprints.is_empty()
            || !self.accepted_body_witnesses.is_empty()
            || !self.accepted_cache_states.is_empty()
            || !self.accepted_cache_heads.is_empty()
            || !self.quarantined_fingerprints.is_empty()
            || !self.permanent_rejections.is_empty()
    }

    pub(super) fn new(
        destination_namespace_hash: String,
        active_quarantine_witness: SnapshotQuarantineWitness,
    ) -> Self {
        Self {
            schema_version: SNAPSHOT_UPLOAD_PROGRESS_SCHEMA_VERSION,
            telemetry_only: None,
            rows: None,
            generation: 0,
            destination_namespace_hash,
            historical_replay_generation: None,
            accepted_fingerprints: BTreeSet::new(),
            accepted_body_witnesses: BTreeMap::new(),
            accepted_body_contexts: BTreeMap::new(),
            context_resend: upload_context_resend::Cycle::default(),
            ack_capacity: ack_retention::default_ack_capacity(),
            retained_stale_ack_count: 0,
            accepted_cache_states: BTreeMap::new(),
            accepted_identity_buckets: Default::default(),
            accepted_identity_scope: Default::default(),
            accepted_cache_heads: BTreeMap::new(),
            pending_cache_heads: BTreeMap::new(),
            head_conflict_challenges: BTreeMap::new(),
            quarantined_fingerprints: BTreeMap::new(),
            permanent_rejections: BTreeMap::new(),
            active_quarantine_witness: Some(active_quarantine_witness),
            active_quarantine_retries: BTreeSet::new(),
            active_reason_reoffers: BTreeMap::new(),
            attempted_reason_reoffers: BTreeSet::new(),
            reason_reoffer_counts: reason_reoffer::ReofferCounts::default(),
            terminal_contract_retry_pending_save: false,
            fresh_context_body_acks: BTreeMap::new(),
            context_receipt_candidates: Vec::new(),
            request_contributions: BTreeMap::new(),
            identity_503_pending: None,
            identity_503_pass: None,
        }
    }

    /// Every durable field but the keyed cache maps is admissible for this
    /// destination.
    pub(super) fn valid(&self, namespace: &str) -> bool {
        self.schema_version == SNAPSHOT_UPLOAD_PROGRESS_SCHEMA_VERSION
            && self.destination_namespace_hash == namespace
            && is_snapshot_fingerprint(&self.destination_namespace_hash)
            && self
                .accepted_fingerprints
                .iter()
                .all(|value| is_snapshot_fingerprint(value))
            && self.accepted_body_witnesses.len() == self.accepted_fingerprints.len()
            && self.accepted_body_witnesses.keys().all(|value| {
                is_snapshot_fingerprint(value) && self.accepted_fingerprints.contains(value)
            })
            && self
                .accepted_body_witnesses
                .values()
                .all(|value| is_snapshot_fingerprint(value))
            && self.accepted_body_contexts.iter().all(|(key, context)| {
                self.accepted_body_witnesses.contains_key(key) && is_snapshot_fingerprint(context)
            })
            && self.pending_cache_heads.iter().all(|(file, pending)| {
                let sessions = pending.entities.values().collect::<BTreeSet<_>>();
                is_snapshot_fingerprint(file)
                    && is_snapshot_fingerprint(&pending.source_file_fingerprint)
                    && is_snapshot_fingerprint(&pending.group_fingerprint)
                    && !pending.entities.is_empty()
                    && pending.reselected_heads.iter().all(|(key, witness)| {
                        is_snapshot_fingerprint(witness) && sessions.contains(key)
                    })
                    && pending
                        .settled_entities
                        .iter()
                        .all(|entity| pending.entities.contains_key(entity))
                    && pending.entities.iter().all(|(entity, session)| {
                        is_snapshot_fingerprint(entity) && is_snapshot_fingerprint(session)
                    })
            })
            && self
                .quarantined_fingerprints
                .keys()
                .all(|value| is_snapshot_fingerprint(value))
            && self
                .permanent_rejections
                .iter()
                .all(|(fingerprint, record)| {
                    is_snapshot_fingerprint(fingerprint)
                        && is_snapshot_fingerprint(&record.body_witness)
                })
            && self.quarantined_fingerprints.values().all(|record| {
                snapshot_quarantine_deadline_is_bounded(record)
                    && record
                        .upload_body_witness
                        .as_deref()
                        .map_or(true, is_snapshot_fingerprint)
            })
    }

    /// Runtime state a loaded ledger starts every pass with.
    pub(super) fn finish_load(&mut self, active_quarantine_witness: SnapshotQuarantineWitness) {
        let permanent = &self.permanent_rejections;
        self.terminal_contract_retry_pending_save = crate::snapshots::terminal_contract_retry::rearm(
            self.quarantined_fingerprints
                .iter_mut()
                .filter(|(fingerprint, record)| {
                    !permanent.get(*fingerprint).is_some_and(|refusal| {
                        record.upload_body_witness.as_deref() == Some(refusal.body_witness.as_str())
                    })
                }),
            Some(&active_quarantine_witness),
        ) > 0;
        self.active_quarantine_witness = Some(active_quarantine_witness);
        self.active_quarantine_retries.clear();
        self.active_reason_reoffers.clear();
    }

    /// Rearm every current entity exactly once for a new historical replay.
    ///
    /// The scan index independently clears its file checkpoints, but stable
    /// semantic fingerprints mean an older accepted/quarantined progress entry
    /// could otherwise suppress the re-derived upload. Keep same-generation
    /// progress intact so page ACKs and conflict retries remain resumable.
    pub(super) fn prepare_historical_replay(&mut self, generation: &str) -> bool {
        if self.historical_replay_generation.as_deref() == Some(generation) {
            return false;
        }
        self.historical_replay_generation = Some(generation.to_string());
        // The removed retained-identity barrier: still written so the stored
        // scope keeps its bytes; nothing reads it.
        if self.rows.is_some() && !self.accepted_identity_scope.is_unset() {
            self.accepted_identity_scope.retained_before = self.generation.saturating_add(1);
        }
        self.accepted_fingerprints.clear();
        self.accepted_body_witnesses.clear();
        self.accepted_body_contexts.clear();
        self.quarantined_fingerprints.clear();
        for pending in self.pending_cache_heads.values_mut() {
            pending.settled_entities.clear();
            pending.reselected_heads.clear();
        }
        true
    }

    pub(super) fn save(&mut self, path: &Path) -> Result<()> {
        if self.rows.is_none() {
            return Err(crate::snapshots::state_v2::Hold::ReloadRequired.into());
        }
        self.accepted_body_contexts
            .retain(|fp, _| self.accepted_body_witnesses.contains_key(fp));
        self.save_rows(path)
    }

    /// The concurrent-writer stamp of every progress write: the on-disk stamp
    /// is this owner's last save and nobody has saved since.
    pub(super) fn same_writer(
        &self,
        (schema_version, generation, namespace): (u16, u64, &str),
    ) -> bool {
        schema_version == SNAPSHOT_UPLOAD_PROGRESS_SCHEMA_VERSION
            && generation == self.generation
            && namespace == self.destination_namespace_hash
    }

    pub(super) fn stamp(&self) -> (u16, u64, &str) {
        let namespace = self.destination_namespace_hash.as_str();
        (self.schema_version, self.generation, namespace)
    }

    /// Fixture persistence through the route's rows, as the service saves. A
    /// rowless fixture first takes its route's rows (`attach_fixture_rows`).
    #[cfg(test)]
    pub(super) fn save_fixture(&mut self, path: &Path) -> Result<()> {
        if self.rows.is_none() && self.attach_fixture_rows(path)? {
            return Ok(());
        }
        self.save(path)
    }

    /// The pass's finish for a fixture. A rowless fixture first takes its
    /// route's rows as a pass's first load does (the empty progress at P = 1,
    /// or the route's rows at this fixture's generation); the real finish
    /// then writes the fixture's state in one transaction, so a failed finish
    /// leaves only a state production writes.
    #[cfg(test)]
    pub(super) fn finish_cycle_fixture(&mut self, path: &Path) -> Result<()> {
        if self.rows.is_none() {
            let witness = (self.active_quarantine_witness.clone())
                .context("fixture upload progress lacks a source witness")?;
            let mut first = Self::new(self.destination_namespace_hash.clone(), witness);
            first.generation = self.generation;
            if first.attach_fixture_rows(path)? {
                self.accepted_identity_scope = IdentityScope {
                    key_epoch: self.accepted_identity_buckets.resident_epoch(),
                    ..IdentityScope::default()
                };
            }
            self.generation = first.generation;
            self.rows = first.rows;
        }
        self.finish_cycle(path)
    }

    /// The route's progress at the canonical progress `path`, as the next
    /// pass loads it for the route's graph (`load_for_index`).
    #[cfg(test)]
    pub(super) fn load_fixture(
        path: &Path,
        namespace: &str,
        witness: SnapshotQuarantineWitness,
    ) -> Result<Self> {
        let index_path = fixture_index_path(path)?;
        let index = crate::snapshots::e2_pipeline_scan_fixture::open_route_for_test(
            &index_path,
            Some(&witness),
        )?;
        Self::load_for_index(&index, &index_path, path, namespace, witness)
    }

    /// Make every identity row of this progress's route resident, for a
    /// fixture that discards the route and keeps the progress in RAM. Only
    /// rows a load admits: written at or after the stored discard barrier
    /// and, once a key is bound, under its epoch. A resident hint stays.
    #[cfg(test)]
    pub(super) fn load_every_identity_row(&mut self) -> Result<()> {
        let Some(rows) = self.rows.as_deref() else {
            return Ok(());
        };
        let stored = crate::snapshots::state_v2::identity_rows_for_test::<
            ProgressPoint<AcceptedSession>,
        >(rows.index_path_for_test())?;
        let discard_before = self.accepted_identity_scope.discard_before;
        let hints = &mut self.accepted_identity_buckets;
        let unbound = hints.epoch().is_none();
        for (name, point) in stored {
            if point.progress_generation >= discard_before
                && (unbound || hints.admissible(&point.accepted))
            {
                hints.admit(name, point.accepted);
            }
        }
        Ok(())
    }

    /// Give a rowless fixture its route's rows. The route's graph opens first
    /// (an empty one is published if it has none) and its CheckpointLock is
    /// released; then, under the progress owner, a route without progress
    /// commits this fixture as its first rows at P = 1 (`true`), as a first
    /// load does. A route that holds rows attaches them only at this
    /// fixture's own generation: a stale fixture never overwrites them.
    #[cfg(test)]
    fn attach_fixture_rows(&mut self, path: &Path) -> Result<bool> {
        let index_path = fixture_index_path(path)?;
        let index = crate::snapshots::e2_pipeline_scan_fixture::open_route_for_test(
            &index_path,
            self.active_quarantine_witness.as_ref(),
        )?;
        let owner = SnapshotProgressLock::acquire(path)?.for_v2(path);
        let read = crate::snapshots::read_progress_rows(&index_path, &owner)?;
        if read.ledger.is_some() || read.marker.is_some() {
            if read.rows.generation() != self.generation {
                return Err(anyhow!("snapshot upload progress changed concurrently"));
            }
            self.rows = Some(Box::new(read.rows));
            return Ok(false);
        }
        self.accepted_body_contexts
            .retain(|fp, _| self.accepted_body_witnesses.contains_key(fp));
        let input = serde_json::to_vec(&*self).context("encode fixture upload progress")?;
        if !self.commit_first_rows(&index, &index_path, &owner, &input)? {
            return Err(anyhow!("snapshot upload progress changed concurrently"));
        }
        Ok(true)
    }

    /// A retired walk's custody ends with it, except this pass's own
    /// deferrals (its page was sent after the walk's terminal verdict, so
    /// they hold the walk that follows). An owed or unknown cause becomes
    /// explicit custody, so the next reconcile settles it; one blocked walk
    /// bounds a session that is never ACKed.
    pub(super) fn retire_identity_503_custody(&mut self, this_pass: BTreeSet<String>, owed: bool) {
        let pending = self.identity_503_pending.take();
        self.identity_503_pending = pending
            .or_else(|| owed.then(BTreeSet::new))
            .map(|pending| &pending & &this_pass);
    }

    pub(super) fn finish_cycle(&mut self, path: &Path) -> Result<()> {
        if self.rows.is_none() {
            return Err(crate::snapshots::state_v2::Hold::ReloadRequired.into());
        }
        // Unadopted ACKs survive until a successful index save transfers them.
        // A later conflict on the refused bytes is the stronger settlement
        // fact, even while the retained refusal gates its next daily offer.
        // Keep it in the same atomic ledger so an older index-only timer can
        // still be distinguished from this newer server answer on restart.
        self.quarantined_fingerprints.retain(|fingerprint, record| {
            record.disposition == SnapshotQuarantineDisposition::RetryPending
                && self
                    .permanent_rejections
                    .get(fingerprint)
                    .is_some_and(|refusal| {
                        record.upload_body_witness.as_deref() == Some(refusal.body_witness.as_str())
                    })
        });
        self.active_quarantine_retries.clear();
        self.active_reason_reoffers.clear();
        self.save(path)
    }
}

pub(crate) struct SnapshotProgressLock {
    pub(super) file: std::fs::File,
    pub(super) path: Option<Box<Path>>,
}

impl SnapshotProgressLock {
    pub(super) fn acquire(path: &Path) -> Result<Self> {
        let lock_path = path.with_extension("lock");
        if let Some(parent) = lock_path.parent() {
            std::fs::create_dir_all(parent).context("create snapshot upload progress directory")?;
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)
            .context("open snapshot upload progress lock")?;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .context("snapshot upload progress is owned by another daemon");
            }
        }
        Ok(Self { file, path: None })
    }

    pub(super) fn for_v2(mut self, path: &Path) -> Self {
        self.path = Some(path.into());
        self
    }
}

impl Drop for SnapshotProgressLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe {
            use std::os::fd::AsRawFd;
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

pub(super) fn sync_progress_parent(path: &Path) -> Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    std::fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .context("sync snapshot upload progress directory")
}

/// The index path whose canonical progress path is `path`
/// (`<stem>-upload-progress.json`); any other progress name has no route.
#[cfg(test)]
fn fixture_index_path(path: &Path) -> Result<PathBuf> {
    let index_path = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_suffix("-upload-progress.json"))
        .map(|stem| path.with_file_name(format!("{stem}.json")));
    match index_path {
        Some(index_path) if snapshot_upload_progress_path(&index_path) == path => Ok(index_path),
        _ => Err(anyhow!(
            "fixture upload progress {} is not a canonical progress path",
            path.display()
        )),
    }
}

crate::heap_layout_bound::fields!(SnapshotUploadProgress; telemetry_only, schema_version, rows, generation, destination_namespace_hash, historical_replay_generation, accepted_fingerprints, accepted_body_witnesses, accepted_body_contexts, context_resend, ack_capacity, retained_stale_ack_count, accepted_cache_states, accepted_identity_buckets, accepted_identity_scope, accepted_cache_heads, pending_cache_heads, head_conflict_challenges, quarantined_fingerprints, permanent_rejections, active_quarantine_witness, active_quarantine_retries, active_reason_reoffers, attempted_reason_reoffers, reason_reoffer_counts, terminal_contract_retry_pending_save, fresh_context_body_acks, context_receipt_candidates, identity_503_pending, identity_503_pass, request_contributions);

crate::heap_layout_bound::fields!(PendingCacheHeadFile; source_file_fingerprint, group_fingerprint, entities, reselected_heads, settled_entities);

crate::heap_layout_bound::fields!(PermanentSnapshotRejection; body_witness, reason, reoffer, exposure, revisions);

crate::heap_layout_bound::fields!(HeadConflictChallenge; challenge, stale_revision_v2_hash, answer_attempts, last_answer_unix);
