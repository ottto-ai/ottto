//! Verified graph publication and the semantic mapper boundary.
use super::*;
use anyhow::bail;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

fn map_graph_at(store: &mut sqlite::Sqlite, index: &ScanIndex, generation: u64) -> Result<KindCx> {
    let mut tx = store.begin(TxnMode::Write)?;
    let identity = identity(&mut tx)?;
    anyhow::ensure!(
        identity.fence_generation == generation,
        Hold::ReloadRequired
    );
    let mut cx = KindCx::default();
    cx.binding = Some(identity.binding.clone());
    // Store-local control belongs to the publication transaction. Read-back
    // replays only the deterministic graph mapping.
    kinds::initialize_job_template_since(&mut tx)?;
    kinds::populate(index, &mut tx, &mut cx)?;
    anyhow::ensure!(
        tx.commit(index.generation, generation) == DurableCommitOutcome::Committed(generation),
        Hold::ReloadRequired
    );
    // Compare the normalized graph at its published generation.
    let mut tx = store.begin(TxnMode::Read)?;
    verify_normalized_at(&mut tx, index, identity.binding, generation)
}
/// Map and verify the graph before making its fence visible.
pub(super) fn publish_graph(
    path: &Path,
    index: &ScanIndex,
    generation: u64,
    latched: &mut bool,
    pending: &mut Option<(Identity, Option<fence::InputStamp>)>,
) -> Result<KindCx> {
    let parent = path.parent().ok_or(Hold::DbUnavailable)?;
    anyhow::ensure!(
        std::fs::symlink_metadata(parent)?.mode() & 0o022 == 0,
        Hold::DbUnavailable
    );
    sqlite::private_parent(path)?;
    let input = fence::input_stamp(path)?;
    telemetry::event(
        "orphan_removed",
        &fence::cleanup_unpublished(path, *latched)?,
    );
    let mut random = [0_u8; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
    let identity = Identity {
        format: FORMAT,
        db_id: crate::hex::encode(&random),
        binding: super::super::scan_index_integration::scan_index_storage_binding(path)
            .ok_or(Hold::ForeignBinding)?,
        fence_generation: generation,
    };
    let mut db = sqlite::Sqlite::create_import(&fence::sibling(path, ".v2.sqlite.import"))?;
    db.control("identity", &identity)?;
    db.control("generation", &index.generation)?;
    let cx = map_graph_at(&mut db, index, generation)?;
    db.finish_import()?;
    anyhow::ensure!(fence::input_stamp(path)? == input, Hold::ReloadRequired);
    *pending = Some((identity.clone(), input));
    fence::publish(path, &identity, latched)?;
    *pending = None;
    Ok(cx)
}
/// Read every semantic row through Transaction::read_value, verifying
/// value digests while decoding. Never return
/// a partially hydrated graph or normalize unknown raw holds away.
pub(super) fn hydrate_context(store: &mut sqlite::Sqlite) -> Result<(ScanIndex, KindCx)> {
    let mut tx = store.begin(TxnMode::Read)?;
    let header = tx
        .get(&RowKey::Meta("identity".into()))?
        .ok_or(Hold::ForeignBinding)?;
    anyhow::ensure!(header.len <= CONTROL_BYTES, Hold::DbUnavailable);
    let mut bytes = Vec::new();
    tx.read_value(&header, &mut bytes)?;
    let identity: Identity = serde_json::from_slice(&bytes)?;
    anyhow::ensure!(v2_on(identity.binding.source), Hold::ForeignBinding);
    kinds::hydrate_txn(&mut tx, identity.binding)
}
/// The one production save: merge current CAS custody, then run the
/// semantic delta under the resident committed context. Emit the complete
/// dirty delta with per-key SQLite header reads. Saves above 5k rows /
/// 32 MiB reduce the next collection page; above 256 MiB, charged work alarms
/// without refusing the save. KEEP persisted shared refs: decode only each
/// changed row's old refs, diff against new refs, adjust/reclaim in this
/// transaction. Never perform whole-history GC during a save.
pub(super) fn save(
    db: &mut sqlite::Sqlite,
    identity: &Identity,
    previous: kinds::Baseline,
    next: &mut ScanIndex,
    cx: &mut KindCx,
) -> Result<kinds::Baseline> {
    use super::super::claude_request_money::e2::record_carrier_repairs;
    let mut carried = {
        let mut tx = db.begin(TxnMode::Read)?;
        kinds_misc::merge_cas_at(&mut tx, next, previous.generation)?;
        kinds_files::merge_growth_cas(&mut tx, next)?;
        if matches!(
            identity.binding.source,
            super::super::scan_index_persistence::Source::Claude
        ) {
            previous.copy_ownership.reconcile(next, &mut |keys| {
                session_links(&mut tx, keys, previous.generation, cx.tail.as_ref())
            })
        } else {
            Carriers::default()
        }
    };
    super::super::sampled_audit::prune_growth_retention(
        next,
        super::super::sampled_scan::now_seconds(),
    );
    next.prune_request_contributions();
    let due = carried.due_repairs();
    for key in &due {
        cx.tail
            .get_or_insert_with(Default::default)
            .set_aside(key, tail::SetAsideCause::Row);
    }
    let mut saved = match kinds::save_graph(db, identity, previous, next, cx) {
        Ok(saved) => saved,
        Err(error) => {
            // A retry must still see the committed head as unknown.
            if let Some(stage) = &mut cx.tail {
                for key in due {
                    stage.clear_set_aside(key);
                }
            }
            return Err(error);
        }
    };
    record_carrier_repairs(due.len());
    next.deleted_holders.clear();
    saved.copy_ownership.1 = carried;
    Ok(saved)
}
pub(super) fn baseline(
    db: &mut sqlite::Sqlite,
    index: &ScanIndex,
    cx: &mut KindCx,
) -> Result<kinds::Baseline> {
    let mut baseline = kinds::baseline(index, cx)?;
    let mut tx = db.begin(TxnMode::Read)?;
    baseline
        .copy_ownership
        .seed(&mut |keys| session_links(&mut tx, keys, index.generation, None));
    Ok(baseline)
}

#[cfg(test)]
thread_local! {
    static FAIL_CARRIER_HEAD: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn with_carrier_head_error_for_test<T>(key: &str, run: impl FnOnce() -> T) -> T {
    FAIL_CARRIER_HEAD.with(|fault| assert!(fault.replace(Some(key.to_owned())).is_none()));
    let result = run();
    FAIL_CARRIER_HEAD.with(|fault| assert!(fault.take().is_none(), "carrier was not read"));
    result
}

#[cfg(test)]
thread_local! {
    static FAIL_CARRIER_STORE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Every committed carrier read inside `run` fails as the store would, not as
/// one head would.
#[cfg(test)]
pub(crate) fn with_carrier_store_error_for_test<T>(run: impl FnOnce() -> T) -> T {
    FAIL_CARRIER_STORE.with(|fault| assert!(!fault.replace(true)));
    let result = run();
    FAIL_CARRIER_STORE.with(|fault| fault.set(false));
    result
}

pub(super) fn session_links(
    tx: &mut dyn Transaction,
    keys: &[&str],
    generation: u64,
    stage: Option<&tail::TailStage>,
) -> Carriers {
    use super::super::tail_source::{self, claude::Claude, TailSource};
    use tail::EffectiveHead;
    // Only `Unreadable`, a failure of this one committed head, may lead to a
    // repair read. A store error is not about the head and never does.
    enum Unknown {
        Future,
        Staged,
        Store,
        Unreadable,
    }
    let mut carriers = Carriers::default();
    let mut load = |key: &str| {
        #[cfg(test)]
        if FAIL_CARRIER_HEAD.with(|fault| {
            let mut fault = fault.borrow_mut();
            if fault.as_deref() != Some(key) {
                return false;
            }
            fault.take();
            true
        }) {
            return Err(Unknown::Unreadable);
        }
        #[cfg(test)]
        if FAIL_CARRIER_STORE.with(std::cell::Cell::get) {
            return Err(Unknown::Store);
        }
        // load_head also reports a higher reduction revision as Hold::Future.
        tail::load_head(tx, key.as_bytes(), Claude::REDUCTION_REVISION, generation).map_err(
            |error| {
                if error.downcast_ref::<Hold>() == Some(&Hold::Future) {
                    Unknown::Future
                } else if error.is::<tail::UnreadableHead>() {
                    Unknown::Unreadable
                } else {
                    Unknown::Store
                }
            },
        )
    };
    for &key in keys {
        let session = match stage.map_or(EffectiveHead::Committed, |s| s.effective(key)) {
            EffectiveHead::Removed => Ok(None),
            EffectiveHead::Staged(revision, head) => {
                tail_source::claude_head_session(revision, &head).map_err(|_| Unknown::Staged)
            }
            EffectiveHead::Committed => load(key).and_then(|head| match head {
                Some(head) if !head.metadata_only => {
                    tail_source::claude_head_session(head.revision, &head.body)
                        .map_err(|_| Unknown::Unreadable)
                }
                _ => Ok(None),
            }),
        };
        match session {
            Ok(Some(session)) => {
                carriers.links.insert(key.to_owned(), session);
            }
            Ok(None) => {}
            Err(reason) => {
                carriers.unknown.insert(key.to_owned());
                if matches!(reason, Unknown::Unreadable) {
                    carriers.unreadable.insert(key.to_owned());
                }
            }
        }
    }
    carriers
}

fn identity(tx: &mut dyn Transaction) -> Result<Identity> {
    let h = tx
        .get(&RowKey::Meta("identity".into()))?
        .ok_or(Hold::ForeignBinding)?;
    anyhow::ensure!(h.len <= CONTROL_BYTES, Hold::ForeignBinding);
    let mut bytes = Vec::new();
    tx.read_value(&h, &mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Re-emit normalized semantic rows into a read-only comparator. This consumes
/// every value through the backend's checked streaming comparison, without
/// hydrating a second ScanIndex or retaining any packed history payloads.
/// The returned context is the one installed for the verified graph.
fn verify_normalized_at(
    tx: &mut dyn Transaction,
    index: &ScanIndex,
    binding: super::super::scan_index_persistence::Binding,
    generation: u64,
) -> Result<KindCx> {
    let mut proof = ReadBack {
        inner: tx,
        generation,
        records: 0,
        refs: std::collections::BTreeMap::new(),
    };
    let mut cx = KindCx::default();
    cx.binding = Some(binding);
    kinds::populate(index, &mut proof, &mut cx)?;
    let mut count = 0_u64;
    let mut after = None;
    loop {
        let page = proof.inner.scan_prefix(
            RowPrefix {
                table: Table::Records,
            },
            after.as_ref(),
            128,
        )?;
        if page.is_empty() {
            break;
        }
        count = count
            .checked_add(page.len() as u64)
            .ok_or(Hold::DbUnavailable)?;
        after = page.last().map(|h| h.key.clone());
    }
    anyhow::ensure!(count == proof.records, Hold::ReloadRequired);
    let mut after = None;
    loop {
        let page = proof.inner.scan_prefix(
            RowPrefix {
                table: Table::RequestSets,
            },
            after.as_ref(),
            128,
        )?;
        if page.is_empty() {
            break;
        }
        for h in &page {
            let Fixed::RequestSet { refs, .. } = h.fixed else {
                bail!(Hold::ReloadRequired);
            };
            anyhow::ensure!(
                proof.refs.remove(&h.key) == Some(refs),
                Hold::ReloadRequired
            );
        }
        after = page.last().map(|h| h.key.clone());
    }
    anyhow::ensure!(proof.refs.is_empty(), Hold::ReloadRequired);
    Ok(cx)
}
struct ReadBack<'a> {
    inner: &'a mut dyn Transaction,
    generation: u64,
    records: u64,
    refs: std::collections::BTreeMap<RowKey, u64>,
}
impl Transaction for ReadBack<'_> {
    // Present a fresh graph to the semantic encoders. The real rows are read
    // only by put/candidate lookup, never rewritten by the proof.
    fn get(&mut self, _: &RowKey) -> Result<Option<Header>> {
        Ok(None)
    }
    fn read_value(&mut self, h: &Header, out: &mut dyn Write) -> Result<()> {
        self.inner.read_value(h, out)
    }
    fn put(&mut self, row: RowInput<'_>) -> Result<Header> {
        let h = self.inner.get(row.key)?.ok_or(Hold::ReloadRequired)?;
        let generation = control_json(&self.generation)?;
        let expected = if row.key == &RowKey::Meta("generation".into()) {
            generation.as_slice()
        } else {
            row.value
        };
        anyhow::ensure!(
            h.value_version == row.value_version && &h.fixed == row.fixed && {
                let mut actual = Vec::new();
                self.inner.read_value(&h, &mut actual)?;
                if matches!(row.key,RowKey::Record{kind,..} if kind.name().starts_with("raw_hold."))
                {
                    actual == expected
                } else {
                    codec::expand(&actual, value_cap(row.key))?
                        == codec::expand(expected, value_cap(row.key))?
                }
            },
            Hold::ReloadRequired
        );
        if matches!(row.key, RowKey::Record { .. }) {
            self.records = self.records.checked_add(1).ok_or(Hold::DbUnavailable)?;
        }
        Ok(h)
    }
    fn delete(&mut self, _: &RowKey) -> Result<bool> {
        bail!(Hold::ReloadRequired)
    }
    fn isolated(
        &mut self,
        _: &mut dyn FnMut(&mut dyn Transaction) -> Result<()>,
    ) -> Result<Result<()>> {
        bail!(Hold::ReloadRequired)
    }
    fn mark_erasure(&mut self, _: bool) -> Result<()> {
        bail!(Hold::ReloadRequired)
    }
    fn request_set_candidates(
        &mut self,
        digest: &[u8; 32],
        after: u64,
        limit: usize,
    ) -> Result<Vec<Header>> {
        self.inner.request_set_candidates(digest, after, limit)
    }
    fn adjust_refs(&mut self, key: &RowKey, delta: i64) -> Result<u64> {
        anyhow::ensure!(delta > 0, Hold::ReloadRequired);
        anyhow::ensure!(
            self.refs.contains_key(key) || self.refs.len() < 8 * 1024 * 1024 / 128,
            Hold::DbUnavailable
        );
        let count = self.refs.entry(key.clone()).or_default();
        *count = count.checked_add(delta as u64).ok_or(Hold::DbUnavailable)?;
        Ok(*count)
    }
    fn scan_prefix(&mut self, _: RowPrefix, _: Option<&RowKey>, _: usize) -> Result<Vec<Header>> {
        Ok(Vec::new())
    }
    fn scan_kind(&mut self, _: &RecordKind, _: Option<&RowKey>, _: usize) -> Result<Vec<Header>> {
        Ok(Vec::new())
    }
    fn scan_record_key(
        &mut self,
        _: &RecordKind,
        _: &[u8],
        _: Option<u64>,
        _: usize,
    ) -> Result<Vec<Header>> {
        Ok(Vec::new())
    }
    fn commit(self, _: u64, _: u64) -> DurableCommitOutcome {
        DurableCommitOutcome::NotPublished
    }
}

#[cfg(test)]
mod codec_mapper_regressions {
    use super::*;
    /// [format] Read-back checks raw custody and rejects extra rows.
    #[test]
    fn normalized_readback_checks_raw_custody_and_extra_rows() {
        let scratch = crate::test_scratch::ScratchDir::canonical("readback-custody");
        let mut index = ScanIndex::default();
        index
            .decode_holds
            .v2_insert(
                "claude_usage_family_witnesses",
                "synthetic-raw".into(),
                br#"{ "retry_after_unix_seconds": "bad", "text": "\u0061" }"#.to_vec(),
                None,
                128,
            )
            .unwrap();
        index.decode_holds.v2_finish((u128::MAX, 7));
        index.accepted_snapshot_fingerprints.insert("f".repeat(64));
        let source = super::super::super::scan_index_persistence::Source::Claude;
        let binding = money_test_support::binding(source);
        let mut db = money_test_support::populate(
            source,
            &scratch.join("state.v2.sqlite.import"),
            &index,
            Default::default(),
        );
        index.generation = 1;
        let mut tx = db.begin(TxnMode::Read).unwrap();
        let verified = verify_normalized_at(&mut tx, &index, binding.clone(), 1).unwrap();
        drop(tx);
        let (restored, loaded) = kinds::hydrate(&mut db, binding.clone()).unwrap();
        assert!(restored.decode_holds.same_as(&index.decode_holds));
        assert_eq!(restored.decode_holds.v2_provenance(), (u128::MAX, 7));
        assert_eq!(loaded.presence, verified.presence);
        assert_eq!(
            serde_json::to_vec(&restored).unwrap(),
            serde_json::to_vec(&index).unwrap()
        );

        let mut tx = db.begin(TxnMode::Write).unwrap();
        tx.put(RowInput {
            key: &RowKey::record("file.confirmed_empty", b"orphan", 0).unwrap(),
            fixed: &Fixed::None,
            value_version: 1,
            value: &control_json(&true).unwrap(),
        })
        .unwrap();
        assert_eq!(tx.commit(1, 2), DurableCommitOutcome::Committed(2));
        index.generation = 2;
        let mut tx = db.begin(TxnMode::Read).unwrap();
        assert!(verify_normalized_at(&mut tx, &index, binding, 2).is_err());
    }

    /// [format] Streaming read-back verifies a nonempty graph with shared memberships.
    #[test]
    fn normalized_readback_preserves_shared_membership() {
        let scratch = crate::test_scratch::ScratchDir::canonical("readback-shared-members");
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/scan_index/real-shaped-v1.json"
        ))
        .unwrap();
        let mut index: ScanIndex = serde_json::from_value(fixture["logical"].clone()).unwrap();
        index.generation = 0;
        let source = super::super::super::scan_index_persistence::Source::Claude;
        let binding = money_test_support::binding(source);
        let mut db = money_test_support::populate(
            source,
            &scratch.join("state.v2.sqlite.import"),
            &index,
            Default::default(),
        );
        let mut tx = db.begin(TxnMode::Read).unwrap();
        let verified = verify_normalized_at(&mut tx, &index, binding.clone(), 1).unwrap();
        assert_eq!(verified.binding, Some(binding));
        assert!(!verified.presence.is_empty());
    }

    /// [format] read back counts aggregated references to repeated empty evidence.
    #[test]
    fn read_back_counts_aggregated_references_to_repeated_empty_evidence() {
        let scratch = crate::test_scratch::ScratchDir::canonical("codec-ref-readback");
        let index: ScanIndex = serde_json::from_value(serde_json::json!({
            "schema_version":2,"files":{},"claude_usage_family_witnesses":{"f":{
                "evidence_fingerprint":"A","member_request_id_fingerprints":{},
                "assigned_request_id_fingerprints":{},
                "legacy_excluded_request_id_hashes":{"a":[],"b":[]}
            }}
        }))
        .unwrap();
        let mut db = money_test_support::populate(
            super::super::super::scan_index_persistence::Source::Claude,
            &scratch.join("state.v2.sqlite.import"),
            &index,
            Default::default(),
        );
        let mut tx = db.begin(TxnMode::Read).unwrap();
        verify_normalized_at(
            &mut tx,
            &index,
            money_test_support::binding(
                super::super::super::scan_index_persistence::Source::Claude,
            ),
            1,
        )
        .unwrap();
    }
}
