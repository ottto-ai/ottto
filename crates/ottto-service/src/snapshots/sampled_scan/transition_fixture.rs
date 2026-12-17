//! Shared test-only transition vocabulary and emitted-money oracle.
//!
//! Drivers must use native scanning and upload/ACK. New drivers supply their
//! native order rather than changing this oracle. Cheap/raw I/O stays
//! unmeasured until the acquisition owner supplies a real observation.
use crate::snapshots::{
    snapshot_semantic_envelope, SnapshotItem, SnapshotSource, SnapshotUploadPolicy,
};
use serde_json::{json, Value};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

/// Only the current copy is read. The earlier path comes from the same
/// membership and traversal lookup as an ordinary Claude page.
pub(crate) fn observe_indexed_twin(
    folders: &mut crate::snapshot_roots::folders::Page,
    item: &SnapshotItem,
    read: &std::path::Path,
    indexed: &std::path::Path,
    stem: &str,
) {
    use super::super::*;
    let mut index = ScanIndex::default();
    let file = format!("{stem}.jsonl");
    let key = local_index_key(&indexed.join("project").join(&file));
    index.files.insert(key, ScanIndexEntry::default());
    index.traversal = Some(ScanTraversalCheckpoint {
        scan_roots: vec![read.to_owned(), indexed.to_owned()],
        ..super::super::tests::traversal_checkpoint()
    });
    let members = BTreeSet::from([stem.to_owned()]);
    let groups = claude_history_upgrade::claude_path_twin_groups(&index, &members);
    let history = HistoryPage::with_twin_groups(groups.into(), BTreeSet::new());
    let path = read.join("project").join(file);
    let twins = history.indexed_twin_roots(&index, &path);
    folders.observe(std::iter::once(Some(read)).chain(twins), item);
}

/// Apply the source-aware loader's existing Codex owed-group hook after a
/// fixture restores custody, without exposing the private join module.
pub(crate) fn codex_rearm_unsettled(index: &mut super::super::ScanIndex) {
    super::super::codex_file_join::rearm_unsettled(index);
}

/// Seed the prior archive-singleton path through native parsers and per-file
/// finalization. Only combined-group construction is bypassed: headers still
/// prove each file's owner, and every source revision remains independent.
pub(crate) fn codex_legacy_singletons(
    roots: &[std::path::PathBuf],
    support: &std::path::Path,
    index: super::super::ScanIndex,
) -> (super::super::ScanIndex, super::super::SourceScanResult) {
    use super::super::*;
    let cache = std::sync::Arc::new(super::SharedCache::default());
    let mut scan = OwnedSourceScan::new(
        SnapshotSource::Codex,
        roots,
        index,
        "2026-10-27T08:00:00Z",
        183,
        100,
        Some(support),
        &[],
        false,
    )
    .with_sampled_acquisition(
        cache.clone(),
        crate::transcript_acquisition::Scope("money-equivalence".into()),
    );
    if let Some(inventory) = scan.codex_join_inventory.as_mut() {
        while !inventory.step_selected(
            &scan.codex_title_metadata,
            &mut scan.index,
            &scan.selected_flags,
            Some(&cache),
        ) {}
    }
    scan.codex_join_prepared = true;
    for _ in 0..100_000 {
        match scan.step(None) {
            OwnedSourceScanStep::Pending(next) => scan = next,
            OwnedSourceScanStep::Complete { index, scan, .. } => return (index, scan),
        }
    }
    panic!("native legacy singleton seed did not finish");
}

/// Seed the real saved session-start binding for a Codex transition row.
pub(crate) fn codex_start_binding(
    index: &mut super::super::ScanIndex,
    machine: &str,
    session: &str,
    account: String,
    workspace: Option<String>,
) -> String {
    let key = super::super::sha256_hex(&["session_owner:v1", machine, session]);
    index.session_account_bindings.insert(
        key.clone(),
        super::super::SessionAccountBinding {
            account_identifier_hash: account,
            workspace_identifier_hash: workspace,
        },
    );
    key
}

/// Emitted-body comparison for native scan fixtures without a transport driver.
pub(crate) fn scan_money(
    source: SnapshotSource,
    index: &super::super::ScanIndex,
    scan: &super::super::SourceScanResult,
) -> RouteResult {
    let batches = if scan.snapshots.is_empty() {
        Vec::new()
    } else {
        let mut request = super::super::tests::valid_v6_batch_request();
        request.source = source.api_slug().into();
        request.snapshots = scan.snapshots.clone();
        vec![serde_json::to_vec(&request).unwrap()]
    };
    let mut route = RouteResult::emitted(Mode::Ram, source, batches, &scan.snapshots);
    if source == SnapshotSource::Codex {
        route.codex_evidence = codex_evidence(index, scan);
    }
    route
}

/// The actual post-scan tier/ownership state and emitted token counts. Shared
/// by ordinary scan and durable-transition adapters; absence is collected too.
pub(crate) fn codex_evidence(
    index: &super::super::ScanIndex,
    scan: &super::super::SourceScanResult,
) -> Value {
    codex_evidence_of_items(index, &scan.snapshots)
}

/// [`codex_evidence`] for a driver that holds the emitted items without a
/// scan result (the Tail transition rows' native finishes).
pub(crate) fn codex_evidence_of_items(
    index: &super::super::ScanIndex,
    items: &[SnapshotItem],
) -> Value {
    json!({
        "TierReplay": index.files.iter().map(|(key, entry)| (key.clone(), json!({
            "applied": entry.codex_applied_tier_receipt,
            "required": entry.codex_applied_tier_receipt_required,
            "captured": entry.codex_captured_tier_receipt,
            "owner": entry.codex_protected_owner,
            "v2": entry.codex_counting_v2,
        }))).collect::<BTreeMap<_, _>>(),
        "token_count": items.iter().map(|item| (item.source_session_id.clone(), json!([
            item.input_tokens, item.output_tokens, item.cache_read_tokens,
            item.reasoning_output_tokens, item.request_count,
        ]))).collect::<BTreeMap<_, _>>(),
    })
}

/// The store release 0.1.217 left mid-walk: `index` as a standalone index
/// file in which every transcript's family still carries the retired
/// per-family pending usage evidence and every file entry the retired owed
/// bit, the walk carries every family (stale-family carry roots, with each
/// file queued for replay), the full re-arm progress names them structural
/// and held with another invalidation observed, and the duplicate fence and
/// identity-contract latch are set, in that release's field shapes. A routed
/// index is written as its resident copy without the route, as a standalone
/// file holds it.
pub(crate) fn legacy_pending_store(index: &super::super::ScanIndex) -> Value {
    let copy = if super::super::e2_pipeline_scan_fixture::route_of(index).is_some() {
        let mut copy = index.clone();
        copy.v2_mut().persistence_v2 = None;
        copy.generation = 0;
        copy
    } else {
        index.clone()
    };
    let mut legacy = serde_json::to_value(&copy).expect("encode the index");
    let mut pending = serde_json::Map::new();
    let mut roots = BTreeSet::new();
    let mut replay = Vec::new();
    let files = legacy["files"]
        .as_object_mut()
        .expect("the index encodes its file entries");
    for (key, entry) in files.iter_mut() {
        entry["evidence_owed"] = true.into();
        let session = std::path::Path::new(key)
            .file_stem()
            .and_then(|stem| stem.to_str())
            .expect("a transcript key")
            .to_string();
        roots.insert(session.clone());
        replay.push(json!({
            "scan_root": std::path::Path::new(key).parent().expect("a transcript directory"),
            "path": key,
            "census_member": true,
            "watcher_hint": false,
        }));
        let mut members = serde_json::Map::new();
        members.insert(session.clone(), json!(["0".repeat(64)]));
        pending.insert(
            session,
            json!({
                "census_window_end": "2026-08-02T08:00:00Z",
                "member_request_id_hashes": members,
                "member_occurrences": {},
                "invalid": false,
            }),
        );
    }
    legacy["claude_usage_family_pending"] = Value::Object(pending);
    let digests = roots
        .iter()
        .map(|root| {
            use sha2::Digest;
            format!("{:x}", sha2::Sha256::digest(root.as_bytes()))[..16].to_string()
        })
        .collect::<BTreeSet<_>>();
    legacy["claude_stale_family_carry"] = json!({
        "origin": {
            "context_fingerprint": "c".repeat(64),
            "process": 1,
            "full_rearm_window": true,
        },
        "roots": roots,
        "replay": replay,
    });
    legacy["claude_full_rearm_progress"] = json!({
        "observed_window": "2026-08-02T08:00:00Z",
        "structural_roots": digests,
        "other_invalidation_observed": true,
        "held_family_roots": digests,
    });
    legacy["claude_duplicate_request_witness_overflowed"] = json!(true);
    legacy["claude_request_identity_contract_changed"] = json!(true);
    legacy
}

/// Seed the live projection of a historical fixture and reopen its native route cold.
pub(crate) fn upgrade_from_legacy_store(
    index: &super::super::ScanIndex,
    path: &std::path::Path,
) -> super::super::ScanIndex {
    use crate::snapshots::e2_pipeline_scan_fixture as fixture;
    let legacy = legacy_pending_store(index);
    assert!(!legacy["claude_usage_family_pending"]
        .as_object()
        .unwrap()
        .is_empty());
    assert!(
        !legacy["claude_stale_family_carry"]["roots"]
            .as_array()
            .unwrap()
            .is_empty(),
        "a carrying walk"
    );
    fixture::bind_source_for_test(path, SnapshotSource::ClaudeCode);
    let seeded = fixture::replace_index_for_test(&serde_json::from_value(legacy).unwrap(), path);
    fixture::cold_restart(seeded)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Mode {
    ColdFull,
    Ram,
    DiskRestore,
    Restart,
    EvictRetry,
}

// Consumed bytes at the real BoundedJsonlReader::consume boundary, including
// skipped lines and codec re-derivation readers. This is not an OS read counter:
// prefetch, raw head reads and certificate samples are reported separately.
thread_local! { static CONSUMED: Cell<Option<u64>> = const { Cell::new(None) }; }
pub(crate) fn record_consumed(bytes: u64) {
    CONSUMED.with(|c| {
        if let Some(n) = c.get() {
            c.set(Some(n + bytes));
        }
    });
}
pub(crate) fn observe_consumed<T>(f: impl FnOnce() -> T) -> (T, u64) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            CONSUMED.with(|c| c.set(None));
        }
    }
    CONSUMED.with(|c| assert!(c.replace(Some(0)).is_none(), "nested byte observer"));
    let _reset = Reset;
    let result = f();
    let bytes = CONSUMED.with(|c| c.get().unwrap());
    (result, bytes)
}

/// Serialize fixtures that require the process-wide paid decoder owner.
pub(crate) fn codex_decoder_test_lock() -> std::sync::MutexGuard<'static, ()> {
    super::super::codex_compressed_input::tests::DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Observe the same independent byte-reading seams as the Codex archive
/// transition driver: object samples, header/decoder construction and JSONL.
/// Unknown/nonzero byte classes never become a fabricated zero receipt.
pub(crate) fn observe_codex_quiet<T>(run: impl FnOnce() -> T) -> (T, IoBytes) {
    observe_codex_quiet_with_bytes(|| observe_consumed(run))
}

/// Same observer for a driver whose page already measures consumption.
pub(crate) fn observe_codex_quiet_with_bytes<T>(run: impl FnOnce() -> (T, u64)) -> (T, IoBytes) {
    use crate::snapshots::{codex_zst_refusal_tests, START_IDENTITY_SAMPLE_FOR_TEST};
    let samples = START_IDENTITY_SAMPLE_FOR_TEST.with(Cell::get);
    let activity = codex_zst_refusal_tests::activity();
    let (value, consumed) = run();
    let after = START_IDENTITY_SAMPLE_FOR_TEST.with(Cell::get);
    let identity_sample_calls = after.0.checked_sub(samples.0);
    let anchor_bytes = after.1.checked_sub(samples.1);
    // Identity samples have their own byte counter. Report those bytes even
    // when nonzero: the zero-byte assertion still rejects them, while the
    // explicit anchor-window assertion can check its independently bounded
    // allowance. Decoder activity or parser bytes remain unmeasured/refused.
    let measured = (activity == codex_zst_refusal_tests::activity() && consumed == 0).then_some(0);
    (
        value,
        IoBytes {
            consumed,
            cheap_checks: measured,
            anchor_reads: measured.and(anchor_bytes),
            identity_sample_calls,
            other_reads: measured,
            ..Default::default()
        },
    )
}

/// Activity counts are independent of byte receipts. Header reads decode only
/// the bounded first record; JSONL attempts also include body lines and probes.
#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub(crate) struct ParseActivity {
    pub(crate) header_reads: u64,
    pub(crate) jsonl_parses: u64,
    pub(crate) decoders: u64,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct IoBytes {
    pub(crate) consumed: u64,
    pub(crate) rederive_head: u64,
    pub(crate) rederive_named: u64,
    /// None is UNMEASURED, never a zero-byte receipt. Future acquisition seams
    /// must measure cheap checks/raw reads before claiming I/O accounting complete.
    pub(crate) cheap_checks: Option<u64>,
    /// Head/boundary identity hashes detect mtime-restored replacement. These
    /// are separate from body/fragment re-derivation and other cheap/raw reads;
    /// None is unmeasured, not zero. Quiet callers must supply the exact window.
    pub(crate) anchor_reads: Option<u64>,
    /// Identity-sample calls, measured independently of bytes.
    pub(crate) identity_sample_calls: Option<u64>,
    pub(crate) other_reads: Option<u64>,
    /// None means this driver did not capture the existing activity counters.
    pub(crate) parse_activity: Option<ParseActivity>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Accepted {
    pub(crate) body: Value,
    pub(crate) witness: String,
}

#[derive(Clone, Debug)]
pub(crate) struct RouteResult {
    pub(crate) mode: Mode,
    pub(crate) source: SnapshotSource,
    pub(crate) batches: Vec<Vec<u8>>,
    pub(crate) normalized: Value,
    pub(crate) snapshots: BTreeMap<String, Value>,
    pub(crate) accepted: BTreeMap<String, Accepted>,
    /// Observed destination ledger by entity AFTER stored-body ACK; None for scan-only drivers.
    pub(crate) accepted_identity_buckets: Option<Value>,
    /// Codex drivers collect the REAL index applied/captured receipts, owner
    /// proofs and counting state. Empty only for sources without Codex state.
    pub(crate) codex_evidence: Value,
    pub(crate) io: IoBytes,
    pub(crate) modes: (usize, usize, usize),
}
impl RouteResult {
    /// Exact existing cross-build sentinel: only physical fingerprint and its
    /// two derived revision hashes may change. Verify typed/wire correspondence
    /// first, then recompute through production envelope functions.
    pub(crate) fn emitted(
        mode: Mode,
        source: SnapshotSource,
        batches: Vec<Vec<u8>>,
        items: &[SnapshotItem],
    ) -> Self {
        Self::emitted_under(
            mode,
            source,
            batches,
            items,
            SnapshotUploadPolicy::default(),
        )
    }
    /// `emitted` for a page the upload filter applied `policy` to.
    pub(crate) fn emitted_under(
        mode: Mode,
        source: SnapshotSource,
        batches: Vec<Vec<u8>>,
        items: &[SnapshotItem],
        policy: SnapshotUploadPolicy,
    ) -> Self {
        let mut seen = BTreeSet::new();
        let mut snapshots = BTreeMap::new();
        let envelopes = batches
            .iter()
            .map(|bytes| {
                let mut wire: Value = serde_json::from_slice(bytes).unwrap();
                assert_eq!(wire["source"], source.api_slug());
                for snapshot in wire["snapshots"].as_array_mut().expect("batch snapshots") {
                    let item = items
                        .iter()
                        .find(|item| snapshot["snapshot_fingerprint"] == item.snapshot_fingerprint)
                        .expect("wire snapshot has its production item");
                    assert!(
                        seen.insert(item.snapshot_fingerprint.clone()),
                        "duplicate emission"
                    );
                    let raw = snapshot.clone();
                    let mut fields = raw.as_object().unwrap().clone();
                    fields
                        .remove("semantic_envelope")
                        .expect("production envelope");
                    let expected = if item.evidence_basis == Some("otel_only") {
                        let mut projected =
                            serde_json::to_value(super::super::wire::SnapshotItemWire {
                                snapshot: item,
                                semantic_envelope: snapshot_semantic_envelope(source, item, policy),
                            })
                            .unwrap();
                        projected
                            .as_object_mut()
                            .unwrap()
                            .remove("semantic_envelope");
                        projected
                    } else {
                        serde_json::to_value(item).unwrap()
                    };
                    assert_eq!(Value::Object(fields), expected);
                    assert_eq!(
                        raw["semantic_envelope"],
                        serde_json::to_value(snapshot_semantic_envelope(source, item, policy))
                            .unwrap()
                    );
                    if item.evidence_basis != Some("otel_only") {
                        let mut neutral = item.clone();
                        neutral.source_file_fingerprint = Some("physical-identity:excluded".into());
                        snapshot["source_file_fingerprint"] =
                            json!(neutral.source_file_fingerprint);
                        snapshot["semantic_envelope"] = serde_json::to_value(
                            snapshot_semantic_envelope(source, &neutral, policy),
                        )
                        .unwrap();
                        let mut restored = snapshot.clone();
                        for path in [
                            "/source_file_fingerprint",
                            "/semantic_envelope/revision_v2_hash",
                        ] {
                            *restored.pointer_mut(path).expect("existing sentinel path") =
                                raw.pointer(path).expect("existing raw path").clone();
                        }
                        assert_eq!(restored, raw, "normalization escaped sentinel scope");
                    }
                    assert!(
                        snapshots
                            .insert(item.source_session_id.clone(), snapshot.clone())
                            .is_none(),
                        "duplicate entity"
                    );
                }
                wire
            })
            .collect::<Vec<_>>();
        assert_eq!(seen.len(), items.len(), "every item must reach upload");
        Self {
            mode,
            source,
            batches,
            normalized: json!(envelopes),
            snapshots,
            accepted: BTreeMap::new(),
            accepted_identity_buckets: None,
            codex_evidence: Value::Null,
            io: IoBytes::default(),
            modes: (0, 0, 0),
        }
    }
}

pub(crate) mod money_oracle {
    use super::*;

    thread_local! {
        /// The base rule's request-1 split a kept v1 start's breakdown must
        /// equal for the cold read to omit it (see `kept_v1_start_difference`).
        static V1_BASE_SPLIT: Cell<Option<[u64; 2]>> = const { Cell::new(None) };
    }

    /// Resets the expected v1 split when dropped.
    pub(crate) struct V1BaseSplit;
    impl Drop for V1BaseSplit {
        fn drop(&mut self) {
            V1_BASE_SPLIT.with(|split| split.set(None));
        }
    }

    /// Sets the split a kept v1 start's breakdown must equal, until the
    /// returned guard drops.
    pub(crate) fn expect_v1_base_split(split: Option<[u64; 2]>) -> V1BaseSplit {
        V1_BASE_SPLIT.with(|cell| cell.set(split));
        V1BaseSplit
    }

    /// The base rule's request-1 split of the rollout at `path`, derived from
    /// its rows alone (not by the session-start code): the first `token_count`
    /// with a positive last-usage input, as [input - cached, cached], the
    /// cached reads by the money path's alias order.
    pub(crate) fn base_first_request_split(path: &std::path::Path) -> Option<[u64; 2]> {
        let text = std::fs::read_to_string(path).ok()?;
        text.lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find_map(|row| {
                let last = row
                    .pointer("/payload/info/last_token_usage")
                    .filter(|_| row["payload"]["type"] == "token_count")?;
                let input = last
                    .get("input_tokens")?
                    .as_u64()
                    .filter(|input| *input > 0)?;
                let cached = [
                    "cache_read_tokens",
                    "cached_input_tokens",
                    "cachedInputTokens",
                ]
                .iter()
                .find_map(|key| last.get(*key).and_then(Value::as_u64))
                .or_else(|| {
                    last.pointer("/input_tokens_details/cached_tokens")?
                        .as_u64()
                })
                .unwrap_or(0);
                Some([input.checked_sub(cached)?, cached])
            })
    }
    pub(crate) const FIELDS: &[&str] = &[
        "input_tokens",
        "output_tokens",
        "cache_read_tokens",
        "cache_creation_5m_tokens",
        "cache_creation_1h_tokens",
        "reasoning_output_tokens",
        "unattributed_total_tokens",
        "request_count",
        "cost",
        "usage_buckets",
        "model_usage",
        "removed_usage",
        "removed_request_count",
        "usage_accounting_contract",
        "telemetry_owned_complete",
    ];

    /// Structural, per-field diagnostics even when the final bytes differ.
    pub(crate) fn diff(path: &str, a: &Value, b: &Value, out: &mut Vec<String>) {
        if a == b {
            return;
        }
        match (a, b) {
            (Value::Object(a), Value::Object(b)) => {
                for key in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
                    diff(
                        &format!("{path}/{key}"),
                        a.get(key).unwrap_or(&Value::Null),
                        b.get(key).unwrap_or(&Value::Null),
                        out,
                    );
                    if a.contains_key(key) != b.contains_key(key) {
                        out.push(format!("{path}/{key}: field presence differs"));
                    }
                }
            }
            (Value::Array(a), Value::Array(b)) if a.len() == b.len() => {
                for (i, (a, b)) in a.iter().zip(b).enumerate() {
                    diff(&format!("{path}/{i}"), a, b, out);
                }
            }
            _ => out.push(format!("{path}: expected {a}, got {b}")),
        }
    }
    /// Per-entity money FIELDS differences, plus missing/extra entities.
    pub(crate) fn entity_differences(
        cold: &RouteResult,
        other: &RouteResult,
        out: &mut Vec<String>,
    ) {
        for entity in cold
            .snapshots
            .keys()
            .chain(other.snapshots.keys())
            .collect::<BTreeSet<_>>()
        {
            let (a, b) = (cold.snapshots.get(entity), other.snapshots.get(entity));
            match (a, b) {
                (Some(a), Some(b)) => {
                    for field in FIELDS {
                        diff(
                            &format!("entity/{entity}/{field}"),
                            &a[*field],
                            &b[*field],
                            out,
                        );
                    }
                }
                _ => out.push(format!("entity/{entity}: missing/extra emitted entity")),
            }
        }
    }
    pub(crate) fn assert_equivalent(cold: &RouteResult, other: &RouteResult) {
        equivalent(cold, other, false);
    }
    /// `assert_equivalent` for a Codex route that may resume a head written
    /// at reduction revision 1: a body there carries none of the five counted
    /// request positions, and the cold Full's are set aside for it. A body
    /// with any position compares exactly, as does everything else.
    pub(crate) fn assert_equivalent_resuming_revision_one(cold: &RouteResult, other: &RouteResult) {
        assert_eq!(cold.source, SnapshotSource::Codex);
        equivalent(cold, other, true);
    }
    fn equivalent(cold: &RouteResult, other: &RouteResult, resumes_revision_one: bool) {
        assert_placement_equivalent(cold, other);
        assert_eq!(cold.source, other.source);
        assert!(
            !cold.snapshots.is_empty(),
            "empty cold Full is no money proof"
        );
        let mut differences = Vec::new();
        if cold.source == SnapshotSource::Codex {
            for route in [cold, other] {
                for field in ["TierReplay", "token_count"] {
                    assert!(
                        route.codex_evidence.get(field).is_some(),
                        "{:?}: Codex evidence/{field} not collected",
                        route.mode
                    );
                }
            }
        }
        entity_differences(cold, other, &mut differences);
        diff(
            "codex/TierReplay_receipts_ownership_token_count",
            &cold.codex_evidence,
            &other.codex_evidence,
            &mut differences,
        );
        let mut cold_normalized = cold.normalized.clone();
        set_aside_counted_before_update(&mut cold_normalized, &other.normalized);
        if resumes_revision_one {
            set_aside_unknown_positions(&mut cold_normalized, &other.normalized);
        }
        diff(
            "normalized_batch",
            &cold_normalized,
            &other.normalized,
            &mut differences,
        );
        assert!(
            differences.is_empty(),
            "{:?} vs {:?}:\n{}",
            cold.mode,
            other.mode,
            differences.join("\n")
        );
        assert_eq!(
            crate::canonical_json::canonicalize(&cold_normalized).unwrap(),
            crate::canonical_json::canonicalize(&other.normalized).unwrap(),
            "normalized bytes"
        );
    }

    /// Remove the five counted request positions from one wire body; whether
    /// any was there.
    fn strip_positions(snapshot: &mut Value) -> bool {
        let mut present = false;
        let mut remove = |object: &mut Value, keys: &[&str]| {
            for key in keys {
                present |= object
                    .as_object_mut()
                    .is_some_and(|object| object.remove(*key).is_some());
            }
        };
        remove(snapshot, &["context_request_count"]);
        if let Some(start) = snapshot.get_mut("session_start") {
            let sizes = [
                "counted_request_10_context_tokens",
                "counted_request_20_context_tokens",
                "counted_request_50_context_tokens",
            ];
            remove(start, &sizes);
        }
        let events = snapshot.get_mut("compaction_events");
        for event in events.and_then(Value::as_array_mut).into_iter().flatten() {
            remove(event, &["request_index"]);
        }
        present
    }

    /// Each cold body whose counterpart in `other` carries no counted request
    /// position loses its own (a Tail on a revision-1 head knows none).
    /// A Codex start a build that did not count began keeps its reason
    /// (`counted_before_update`) on a route that resumes or re-reads its
    /// stored state; a cold read derives a reason fresh. That reason is the
    /// one start-token difference a route may show: the request-1 breakdown
    /// (`first_request_*`) is still compared exactly.
    fn set_aside_counted_before_update(cold: &mut Value, other: &Value) {
        let batches = cold.as_array_mut().into_iter().flatten();
        for (batch, other) in batches.zip(other.as_array().into_iter().flatten()) {
            let snapshots = batch.get_mut("snapshots").and_then(Value::as_array_mut);
            let others = other.get("snapshots").and_then(Value::as_array);
            for (snapshot, other) in snapshots
                .into_iter()
                .flatten()
                .zip(others.into_iter().flatten())
            {
                kept_v1_start_difference(snapshot, other);
            }
        }
    }

    /// A start an earlier build began keeps `counted_before_update` and today's
    /// first-request rule (the base predicate) on a route that resumes or
    /// re-reads its stored state; a cold read derives it fresh. Set aside the
    /// reason; the breakdown stays compared, and the cold read may omit it only
    /// where its own pairing failed and the kept one is the base rule's
    /// (uncached + read == the first-turn total, no cache writes).
    /// Canonical wires (`kept`, `cold`) with [`kept_v1_start_difference`]
    /// applied to `cold` per snapshot, for a start a non-counting build began
    /// (`legacy`); every other byte must match.
    pub(crate) fn kept_v1_pair(legacy: bool, kept: Vec<u8>, cold: Vec<u8>) -> (Vec<u8>, Vec<u8>) {
        if !legacy {
            return (kept, cold);
        }
        let kept_bytes = kept;
        let kept: Value = serde_json::from_slice(&kept_bytes).unwrap();
        let mut cold: Value = serde_json::from_slice(&cold).unwrap();
        let pairs = cold["snapshots"]
            .as_array_mut()
            .into_iter()
            .flatten()
            .zip(kept["snapshots"].as_array().into_iter().flatten());
        for (cold, kept) in pairs {
            kept_v1_start_difference(cold, kept);
        }
        (
            kept_bytes,
            crate::canonical_json::canonicalize(&cold).unwrap(),
        )
    }

    pub(crate) fn kept_v1_start_difference(cold: &mut Value, kept_snapshot: &Value) {
        let Some(kept) = kept_snapshot
            .get("session_start")
            .and_then(Value::as_object)
        else {
            return;
        };
        if kept.get("start_tokens_unavailable").and_then(Value::as_str)
            != Some("counted_before_update")
        {
            return;
        }
        let first_turn = kept_snapshot
            .get("first_turn_context_tokens")
            .and_then(Value::as_u64);
        let Some(start) = cold.get_mut("session_start").and_then(Value::as_object_mut) else {
            return;
        };
        let cold_unproven = start
            .get("start_tokens_unavailable")
            .and_then(Value::as_str)
            == Some("request1_unproven");
        start.retain(|key, _| !key.starts_with("start_tokens_"));
        for (key, value) in kept {
            if key.starts_with("start_tokens_") {
                start.insert(key.clone(), value.clone());
            }
        }
        const BREAKDOWN: [&str; 4] = [
            "first_request_uncached_input_tokens",
            "first_request_cache_read_tokens",
            "first_request_cache_write_5m_tokens",
            "first_request_cache_write_1h_tokens",
        ];
        let field = |key: &str| kept.get(key).and_then(Value::as_u64);
        // Exactly the split the base rule gives for this rollout, derived
        // independently from its rows (`expect_v1_base_split`); none set, no
        // omission is allowed.
        let expected = V1_BASE_SPLIT.with(Cell::get);
        let base_rule = match (field(BREAKDOWN[0]), field(BREAKDOWN[1]), first_turn) {
            (Some(uncached), Some(read), Some(total)) => {
                expected == Some([uncached, read])
                    && uncached.checked_add(read) == Some(total)
                    && !kept.contains_key(BREAKDOWN[2])
                    && !kept.contains_key(BREAKDOWN[3])
            }
            _ => false,
        };
        let cold_has = BREAKDOWN.iter().any(|key| start.contains_key(*key));
        if !cold_has && cold_unproven {
            assert!(
                base_rule,
                "a kept v1 split {:?} the cold read omits must be the base split {expected:?} \
                 (first-turn total {first_turn:?})",
                (field(BREAKDOWN[0]), field(BREAKDOWN[1]))
            );
        }
        if !cold_has && cold_unproven && base_rule {
            for key in BREAKDOWN {
                if let Some(value) = kept.get(key) {
                    start.insert(key.to_string(), value.clone());
                }
            }
        }
    }

    fn set_aside_unknown_positions(cold: &mut Value, other: &Value) {
        let batches = cold.as_array_mut().into_iter().flatten();
        for (batch, other) in batches.zip(other.as_array().into_iter().flatten()) {
            let snapshots = batch.get_mut("snapshots").and_then(Value::as_array_mut);
            let others = other.get("snapshots").and_then(Value::as_array);
            for (snapshot, other) in snapshots
                .into_iter()
                .flatten()
                .zip(others.into_iter().flatten())
            {
                if !strip_positions(&mut other.clone()) {
                    strip_positions(snapshot);
                }
            }
        }
    }

    /// [behaviour] The exact comparator fails on one missing counted size;
    /// the revision-1 comparator accepts a body that knows no position and
    /// still fails a body that lost only some.
    #[test]
    fn counted_positions_compare_exactly_unless_all_unknown() {
        let batch = |snapshot: Value| json!([{ "snapshots": [snapshot] }]);
        let cold = batch(json!({
            "context_request_count": 12,
            "compaction_events": [{"at": "a", "before": 9, "request_index": 11}],
            "session_start": {"client_version": "1", "counted_request_10_context_tokens": 9},
        }));
        let mut missing_size = cold.clone();
        missing_size[0]["snapshots"][0]["session_start"]
            .as_object_mut()
            .unwrap()
            .remove("counted_request_10_context_tokens");
        let mut unknown = cold.clone();
        assert!(strip_positions(&mut unknown[0]["snapshots"][0]));
        assert!(!strip_positions(&mut unknown[0]["snapshots"][0].clone()));
        for (label, other, resumes, equal) in [
            ("exact, missing size", &missing_size, false, false),
            ("exact, all unknown", &unknown, false, false),
            ("revision 1, missing size", &missing_size, true, false),
            ("revision 1, all unknown", &unknown, true, true),
            ("revision 1, same", &cold, true, true),
        ] {
            let mut compared = cold.clone();
            if resumes {
                set_aside_unknown_positions(&mut compared, other);
            }
            let mut differences = Vec::new();
            diff("normalized_batch", &compared, other, &mut differences);
            assert_eq!(differences.is_empty(), equal, "{label}: {differences:?}");
        }
    }

    // Placement oracle: keep this block beside the existing totals comparator.
    const COUNTS: &[&str] = &[
        "input_tokens",
        "output_tokens",
        "cache_read_tokens",
        "cache_creation_5m_tokens",
        "cache_creation_1h_tokens",
        "reasoning_output_tokens",
        "unattributed_total_tokens",
        "request_count",
    ];
    const COSTS: &[&str] = &[
        "cost_usd",
        "input_cost_usd",
        "output_cost_usd",
        "cache_read_cost_usd",
        "cache_creation_cost_usd",
    ];

    fn placement_row(row: &Value, evidence: &Value) -> Value {
        let mut row = row.clone();
        let fields = row.as_object_mut().expect("placement row object");
        if let Some(reference) = fields.remove("evidence_ref") {
            let index = reference
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .expect("integer evidence_ref");
            let resolved = evidence
                .as_array()
                .and_then(|entries| entries.get(index))
                .filter(|entry| entry.is_object())
                .expect("unresolved evidence_ref");
            fields.insert("resolved_evidence".into(), resolved.clone());
        }
        if let Some(parts) = fields.get_mut("identity_parts") {
            let parts = parts.as_array_mut().expect("identity_parts array");
            assert!(!parts.is_empty(), "empty identity_parts");
            *parts = parts
                .iter()
                .map(|part| placement_row(part, evidence))
                .collect();
            parts.sort_by_key(Value::to_string);
        }
        row
    }

    fn assert_row_conserved(row: &Value) {
        let Some(parts) = row.get("identity_parts") else {
            return;
        };
        let parts = parts.as_array().expect("identity_parts array");
        // Missing evidence is an explicit untagged part, never invented account
        // credit or a silently computed residual that would mask lost shares.
        for field in COUNTS {
            let total = row[*field].as_u64().unwrap_or(0) as u128;
            let sum: u128 = parts
                .iter()
                .map(|part| part[*field].as_u64().expect("part counter present") as u128)
                .sum();
            assert_eq!(sum, total, "placement conservation/{field}");
        }
        for field in COSTS {
            let amount = |value: &Value| {
                let text = value.as_str().expect("present cost string");
                let (picos, rounded) =
                    super::super::super::parse_pi_usd_picos(text).expect("valid cost decimal");
                assert!(!rounded, "sub-pico placement cost");
                picos
            };
            match row.get(*field) {
                None => assert!(
                    parts.iter().all(|part| part.get(*field).is_none()),
                    "placement conservation/{field}: absent row cost has priced parts"
                ),
                Some(total) => {
                    let sum = parts
                        .iter()
                        .try_fold(0u128, |sum, part| {
                            sum.checked_add(amount(part.get(*field).expect("priced part")))
                        })
                        .expect("placement cost sum overflow");
                    assert_eq!(sum, amount(total), "placement conservation/{field}");
                }
            }
        }
    }

    fn placement_snapshot(snapshot: &Value) -> Value {
        let evidence = &snapshot["request_evidence"];
        let rows = |rows: &Value| -> Value {
            json!(rows
                .as_array()
                .into_iter()
                .flatten()
                .map(|row| {
                    assert_row_conserved(row);
                    placement_row(row, evidence)
                })
                .collect::<Vec<_>>())
        };
        let mut entries = evidence.as_array().cloned().unwrap_or_default();
        entries.sort_by_key(Value::to_string);
        json!({
            "session_account_evidence": snapshot.get("session_account_evidence"),
            "request_evidence": entries,
            "request_identity_refusals": snapshot.get("request_identity_refusals"),
            "model_usage": rows(&snapshot["model_usage"]),
            "usage_buckets": snapshot["usage_buckets"].as_array().into_iter().flatten()
                .map(|bucket| json!({"bucket_start": bucket["bucket_start"],
                    "model_usage": rows(&bucket["model_usage"])})).collect::<Vec<_>>()
        })
    }

    /// Compare account AND organization placement for every counter/cost in
    /// every emitted entity. Evidence indexes are local to a body; resolve them
    /// before comparing. All row fields survive, including billing dimensions,
    /// retained/copy-invalidated markers and each untagged share.
    /// ACK drivers attach the actual destination ledger, never a replay inferred
    /// from emitted bodies. Scan-only drivers cannot prove post-ACK equivalence.
    pub(crate) fn assert_placement_equivalent(cold: &RouteResult, other: &RouteResult) {
        assert_eq!(cold.source, other.source);
        assert!(
            !cold.snapshots.is_empty(),
            "empty cold Full is no placement proof"
        );
        let mut differences = Vec::new();
        for entity in cold
            .snapshots
            .keys()
            .chain(other.snapshots.keys())
            .collect::<BTreeSet<_>>()
        {
            match (cold.snapshots.get(entity), other.snapshots.get(entity)) {
                (Some(a), Some(b)) => diff(
                    &format!("placement/entity/{entity}"),
                    &placement_snapshot(a),
                    &placement_snapshot(b),
                    &mut differences,
                ),
                _ => differences.push(format!("placement/entity/{entity}: missing/extra entity")),
            }
        }
        // Presence matters: a route must not silently lose ACK observations.
        assert_eq!(
            cold.accepted_identity_buckets.is_some(),
            other.accepted_identity_buckets.is_some(),
            "post-ACK placement observation missing on one route"
        );
        if let (Some(a), Some(b)) = (
            &cold.accepted_identity_buckets,
            &other.accepted_identity_buckets,
        ) {
            for entity in cold.snapshots.keys() {
                // Held entities are checked by assert_held; compare only emitted
                // siblings here, exactly like the body portion of this oracle.
                let (a, b) = (a.get(entity), b.get(entity));
                assert!(
                    a.is_some() && b.is_some(),
                    "post-ACK entity observation missing: {entity}"
                );
                diff(
                    &format!("placement/accepted_identity_buckets/{entity}"),
                    a.unwrap(),
                    b.unwrap(),
                    &mut differences,
                );
            }
        }
        assert!(
            differences.is_empty(),
            "{:?} vs {:?}:\n{}",
            cold.mode,
            other.mode,
            differences.join("\n")
        );
    }

    #[cfg(test)]
    pub(crate) mod placement_tests {
        use super::*;
        use crate::snapshots::claude_request_identity::{AcceptedBuckets, COLLECTOR};

        // Synthetic emitted requests in time order: A, switch to B, side call
        // under B, then an evidence gap. Independent weights expose any move.
        pub(crate) fn placement_fixture() -> RouteResult {
            let evidence = json!([
                {"identity_basis":"telemetry_login", "provider_workspace_hash":"c".repeat(64)},
                {"identity_basis":"telemetry_login", "provider_workspace_hash":"d".repeat(64)}
            ]);
            let share = |weight: u64, account: Option<(&str, u64)>| {
                let mut row = json!({});
                for (i, field) in COUNTS.iter().enumerate() {
                    row[*field] = json!(weight * (i as u64 + 1));
                }
                for field in COSTS {
                    row[*field] = json!(format!("0.{weight:06}"));
                }
                if let Some((account, reference)) = account {
                    row["account_identifier_hash"] = json!(account.repeat(64));
                    row["evidence_ref"] = json!(reference);
                }
                row
            };
            let main_parts = vec![
                share(1, Some(("a", 0))),
                share(2, Some(("b", 1))),
                share(4, None),
            ];
            let row = |weight, parts: Option<Vec<Value>>, account| {
                let mut row = share(weight, account);
                row["model"] = json!("claude-synthetic");
                row["auth_mode"] = json!("api_key");
                row["billing_channel"] = json!("api");
                row["billing_provider"] = json!("anthropic");
                row["subscription_product"] = json!("synthetic");
                if let Some(parts) = parts {
                    row["identity_parts"] = json!(parts);
                }
                row
            };
            let main = row(7, Some(main_parts.clone()), None);
            let side = row(3, None, Some(("b", 1)));
            let mut snapshots = BTreeMap::new();
            for (entity, total, requests) in [
                ("main", main, main_parts),
                ("side-call", side.clone(), vec![side]),
            ] {
                snapshots.insert(entity.to_string(), json!({
                    "source_session_id": entity,
                    "provenance": {"collector": COLLECTOR},
                    "session_account_evidence": {"account_identifier_hash":"a".repeat(64),
                        "provider_workspace_hash":"c".repeat(64), "identity_disposition":"creator"},
                    "request_evidence": evidence,
                    "request_identity_refusals": u64::from(entity == "main"),
                    "model_usage": [total],
                    "usage_buckets": requests.into_iter().enumerate().map(|(i, mut request)| {
                        request["model"] = json!("claude-synthetic");
                        let hour = if entity == "side-call" { 2 } else if i == 2 { 3 } else { i };
                        json!({"bucket_start": format!("2026-10-31T0{hour}:00:00Z"), "model_usage":[request]})
                    }).collect::<Vec<_>>()
                }));
            }
            let mut accepted = AcceptedBuckets::for_test();
            for snapshot in snapshots.values() {
                accepted.record(snapshot);
            }
            let ledger = snapshots
                .keys()
                .map(|entity| {
                    let state = serde_json::to_value(accepted.get(entity).unwrap()).unwrap();
                    assert!(
                        !state["shares"].as_array().unwrap().is_empty(),
                        "nonvacuous accepted shares"
                    );
                    (entity.clone(), state)
                })
                .collect::<BTreeMap<_, _>>();
            let mut result =
                RouteResult::emitted(Mode::ColdFull, SnapshotSource::ClaudeCode, vec![], &[]);
            result.snapshots = snapshots;
            result.accepted_identity_buckets = Some(json!(ledger));
            result
        }

        /// [money] Placement detects account/org/share/ACK corruption despite identical totals.
        #[test]
        fn money_oracle_placement_positive_control() {
            let cold = placement_fixture();
            let tagged = &cold.snapshots["main"]["model_usage"][0]["identity_parts"][0];
            assert_eq!(tagged["account_identifier_hash"], "a".repeat(64));
            for mode in [
                Mode::Ram,
                Mode::DiskRestore,
                Mode::Restart,
                Mode::EvictRetry,
            ] {
                let mut route = cold.clone();
                route.mode = mode;
                assert_equivalent(&cold, &route);
                // Reindex evidence and reverse parts without changing placement.
                for snapshot in route.snapshots.values_mut() {
                    snapshot["request_evidence"]
                        .as_array_mut()
                        .unwrap()
                        .reverse();
                    for row in snapshot["model_usage"].as_array_mut().unwrap() {
                        if let Some(parts) =
                            row.get_mut("identity_parts").and_then(Value::as_array_mut)
                        {
                            for part in parts.iter_mut() {
                                if let Some(n) = part["evidence_ref"].as_u64() {
                                    part["evidence_ref"] = json!(1 - n);
                                }
                            }
                            parts.reverse();
                        }
                        if let Some(n) = row["evidence_ref"].as_u64() {
                            row["evidence_ref"] = json!(1 - n);
                        }
                    }
                    for bucket in snapshot["usage_buckets"].as_array_mut().unwrap() {
                        for row in bucket["model_usage"].as_array_mut().unwrap() {
                            if let Some(n) = row["evidence_ref"].as_u64() {
                                row["evidence_ref"] = json!(1 - n);
                            }
                        }
                    }
                }
                assert_placement_equivalent(&cold, &route);
            }
            let mutations = [
                (
                    "/model_usage/0/identity_parts/0/account_identifier_hash",
                    json!("b".repeat(64)),
                ),
                ("/model_usage/0/identity_parts/0/evidence_ref", json!(1)),
                (
                    "/request_evidence/0/provider_workspace_hash",
                    json!("e".repeat(64)),
                ),
                ("/model_usage/0/identity_parts/0/input_tokens", json!(9)),
                (
                    "/model_usage/0/identity_parts/0/cost_usd",
                    json!("0.000009"),
                ),
                (
                    "/usage_buckets/0/model_usage/0/account_identifier_hash",
                    json!("b".repeat(64)),
                ),
                ("/request_identity_refusals", json!(0)),
            ];
            for (path, value) in mutations {
                let mut wrong = cold.clone();
                let snapshot = wrong.snapshots.get_mut("main").unwrap();
                *snapshot.pointer_mut(path).unwrap() = value;
                assert!(
                    std::panic::catch_unwind(|| assert_placement_equivalent(&cold, &wrong))
                        .is_err(),
                    "{path}"
                );
            }
            for field in [
                "identity_retained",
                "copy_invalidated",
                "auth_mode",
                "billing_channel",
                "billing_provider",
                "subscription_product",
            ] {
                let mut wrong = cold.clone();
                wrong.snapshots.get_mut("main").unwrap()["model_usage"][0][field] =
                    json!("changed");
                assert!(
                    std::panic::catch_unwind(|| assert_placement_equivalent(&cold, &wrong))
                        .is_err(),
                    "{field}"
                );
            }
            for field in COUNTS.iter().chain(COSTS) {
                let mut wrong = cold.clone();
                wrong.snapshots.get_mut("main").unwrap()["model_usage"][0]["identity_parts"][0]
                    [*field] = if COUNTS.contains(field) {
                    json!(99)
                } else {
                    json!("0.000099")
                };
                assert!(
                    std::panic::catch_unwind(|| assert_placement_equivalent(&wrong, &wrong))
                        .is_err(),
                    "conservation/{field}"
                );
            }
            let mut wrong = cold.clone();
            wrong.accepted_identity_buckets = Some(json!({"main": {}, "side-call": {}}));
            assert!(
                std::panic::catch_unwind(|| assert_placement_equivalent(&cold, &wrong)).is_err()
            );
            wrong.accepted_identity_buckets = None;
            assert!(
                std::panic::catch_unwind(|| assert_placement_equivalent(&cold, &wrong)).is_err()
            );
            // Even identical routes must fail if their shared allocator lost a
            // part: conservation is checked against each row's own totals.
            let mut wrong = cold.clone();
            wrong.snapshots.get_mut("main").unwrap()["model_usage"][0]["identity_parts"]
                .as_array_mut()
                .unwrap()
                .pop();
            assert!(
                std::panic::catch_unwind(|| assert_placement_equivalent(&wrong, &wrong)).is_err()
            );
        }
    }

    /// Every emitted request is class-pure: it declares head CAS exactly when
    /// its bodies carry a cache patch, and then every body does. An unpatched
    /// body never travels under another body's CAS contract. (A legacy
    /// reconciliation page is CAS without a patch; its drivers check it.)
    pub(crate) fn assert_class_pure_requests(result: &RouteResult) {
        assert!(!result.batches.is_empty(), "no request is no class proof");
        for bytes in &result.batches {
            let wire: Value = serde_json::from_slice(bytes).unwrap();
            let cas = wire.get("head_cas_contract").is_some();
            for snapshot in wire["snapshots"].as_array().expect("batch snapshots") {
                let patched = snapshot
                    .get("cache_observations")
                    .is_some_and(|value| !value.is_null());
                assert_eq!(
                    patched, cas,
                    "{:?}: request mixes cache-patch classes",
                    result.mode
                );
            }
        }
    }

    #[allow(dead_code, reason = "commit 6's oracle rows hold this comparator")]
    /// Caller supplies independently known extent/revision regression; money
    /// shrink is not inferred from tokens (legitimate corrections exist).
    pub(crate) fn assert_no_smaller_reemit(
        entity: &str,
        prior: &RouteResult,
        candidate: &RouteResult,
        cold: &RouteResult,
        behind_accepted: bool,
    ) {
        if behind_accepted {
            assert_held(entity, prior, candidate, cold);
        } else {
            assert_equivalent(cold, candidate);
        }
    }

    fn retain_envelope_entities(normalized: &mut Value, mut keep: impl FnMut(&Value) -> bool) {
        for envelope in normalized.as_array_mut().unwrap().iter_mut() {
            envelope["snapshots"]
                .as_array_mut()
                .unwrap()
                .retain(&mut keep);
        }
        normalized
            .as_array_mut()
            .unwrap()
            .retain(|e| !e["snapshots"].as_array().unwrap().is_empty());
    }

    /// `entity` is held in `other`; every emitted sibling must still equal cold.
    pub(crate) fn assert_held(
        entity: &str,
        prior: &RouteResult,
        other: &RouteResult,
        cold: &RouteResult,
    ) {
        assert_held_set(&[entity], prior, other, cold);
    }

    /// `entities` are held together in `other`, as on a page an incomplete
    /// inventory held: none emits a body (including $0), each previously
    /// accepted one keeps its accepted body and witness, a never-accepted one
    /// stays unaccepted, and every emitted sibling still equals cold.
    pub(crate) fn assert_held_set(
        entities: &[&str],
        prior: &RouteResult,
        other: &RouteResult,
        cold: &RouteResult,
    ) {
        let held = |id: &Value| entities.iter().any(|entity| id == *entity);
        assert!(
            entities
                .iter()
                .any(|entity| prior.accepted.contains_key(*entity)),
            "prior accepted body + witness"
        );
        for entity in entities {
            assert!(
                !other.snapshots.contains_key(*entity),
                "held entity emitted a body (including $0)"
            );
            let Some(before) = prior.accepted.get(*entity) else {
                assert!(
                    !other.accepted.contains_key(*entity),
                    "a never-accepted held entity was accepted"
                );
                continue;
            };
            assert!(
                before.body["request_count"].as_u64().unwrap_or(0) > 0,
                "fixture must start with nonempty accepted money"
            );
            assert!(
                !before.witness.is_empty(),
                "fixture must have accepted witness"
            );
            assert_eq!(
                other.accepted.get(*entity),
                Some(before),
                "held accepted body/witness changed"
            );
        }
        let mut expected = cold.clone();
        expected
            .snapshots
            .retain(|entity, _| !entities.contains(&entity.as_str()));
        let mut actual = other.clone();
        // Filter whole envelopes, preserving every field of each emitted sibling.
        for result in [&mut expected, &mut actual] {
            retain_envelope_entities(&mut result.normalized, |s| !held(&s["source_session_id"]));
        }
        if !expected.snapshots.is_empty() {
            assert_equivalent(&expected, &actual);
        } else {
            assert!(actual.snapshots.is_empty());
            assert_eq!(expected.normalized, actual.normalized);
        }
    }

    /// `other` left unchanged entities off its page: each carries its accepted
    /// body (`other.accepted`). Each carried body equals cold's money fields
    /// and placement; the emitted ones equal cold with the carried filtered
    /// out, as `assert_held` filters. An entity cold emits that `other`
    /// neither emits nor carries is still missing.
    pub(crate) fn assert_carried_equivalent(cold: &RouteResult, other: &RouteResult) {
        let mut expected = cold.clone();
        let mut differences = Vec::new();
        for (entity, body) in &cold.snapshots {
            if other.snapshots.contains_key(entity) {
                continue;
            }
            expected.snapshots.remove(entity);
            let Some(carried) = other.accepted.get(entity) else {
                differences.push(format!("entity/{entity}: missing/extra emitted entity"));
                continue;
            };
            for field in FIELDS {
                let path = format!("carried/{entity}/{field}");
                diff(
                    &path,
                    &body[*field],
                    &carried.body[*field],
                    &mut differences,
                );
            }
            diff(
                &format!("carried/placement/{entity}"),
                &placement_snapshot(body),
                &placement_snapshot(&carried.body),
                &mut differences,
            );
        }
        assert!(
            differences.is_empty(),
            "{:?} carried vs {:?}:\n{}",
            other.mode,
            cold.mode,
            differences.join("\n")
        );
        retain_envelope_entities(&mut expected.normalized, |s| {
            expected
                .snapshots
                .contains_key(s["source_session_id"].as_str().unwrap())
        });
        // An off-page member awaiting verification leaves its family's context
        // posture uncertified, as for a main with one copy: the emitted main
        // withholds as `unknown_birth` where cold withholds as `multi_file`.
        // Both clear the same context scalars; every other byte still matches.
        let label = |result: &RouteResult, id: &Value| {
            let snapshots = result.normalized.as_array().unwrap().iter();
            let mut snapshots = snapshots.flat_map(|e| e["snapshots"].as_array().unwrap());
            snapshots
                .find(|s| &s["source_session_id"] == id)
                .map(|s| s["context_posture_withheld"].clone())
        };
        let other_labels = expected.normalized.as_array().unwrap().iter();
        let other_labels = other_labels
            .flat_map(|e| e["snapshots"].as_array().unwrap())
            .map(|s| label(other, &s["source_session_id"]))
            .collect::<Vec<_>>();
        let snapshots = expected.normalized.as_array_mut().unwrap().iter_mut();
        let snapshots = snapshots.flat_map(|e| e["snapshots"].as_array_mut().unwrap());
        for (snapshot, other_label) in snapshots.zip(other_labels) {
            if snapshot["context_posture_withheld"] == "multi_file"
                && other_label.is_some_and(|label| label == "unknown_birth")
            {
                snapshot["context_posture_withheld"] = "unknown_birth".into();
            }
        }
        assert_equivalent(&expected, other);
    }

    pub(crate) fn assert_quiet_restart_zero_bytes(result: &RouteResult) {
        assert_quiet_restart_with_anchor_window(result, 0);
    }

    /// Identity head/boundary hashes are required to detect mtime-restored
    /// replacement, not a body/fragment read leak. Permit exactly the caller's
    /// computed anchor window for this assertion only; all body/other bytes
    /// remain forbidden. The default zero-byte assertion passes a zero window.
    pub(crate) fn assert_quiet_restart_with_anchor_window(
        result: &RouteResult,
        anchor_window: u64,
    ) {
        assert!(matches!(
            result.mode,
            Mode::DiskRestore | Mode::Restart | Mode::EvictRetry
        ));
        assert_eq!(result.modes.0, 0, "quiet restart read Full");
        assert_eq!(
            result.io.consumed, 0,
            "actual parser consumed transcript bytes"
        );
        assert_eq!(result.io.rederive_head, 0, "card-F head bytes remain");
        assert_eq!(result.io.rederive_named, 0, "named-line bytes remain");
        assert_eq!(
            result.io.cheap_checks,
            Some(0),
            "cheap checks unmeasured/nonzero"
        );
        assert_eq!(
            result.io.anchor_reads,
            Some(anchor_window),
            "identity anchor I/O unmeasured or outside exact window"
        );
        assert_eq!(
            result.io.other_reads,
            Some(0),
            "other I/O unmeasured/nonzero"
        );
        assert!(
            result.batches.is_empty(),
            "quiet restart emitted a new body"
        );
    }

    #[cfg(test)]
    mod quiet_tests {
        use super::*;

        // Synthetic measured I/O premises exercise the shared assertion; these
        // unit controls do not claim that a native scan measured these bytes.
        const ANCHOR_WINDOW: u64 = 8192;

        fn quiet_result(anchor_reads: u64) -> RouteResult {
            let mut result =
                RouteResult::emitted(Mode::Restart, SnapshotSource::ClaudeCode, Vec::new(), &[]);
            result.io = IoBytes {
                cheap_checks: Some(0),
                anchor_reads: Some(anchor_reads),
                other_reads: Some(0),
                ..IoBytes::default()
            };
            result
        }

        /// [format] quiet default accepts zero anchor reads.
        #[test]
        fn quiet_default_accepts_zero_anchor_reads() {
            assert_quiet_restart_zero_bytes(&quiet_result(0));
        }

        /// [format] quiet default rejects anchor reads.
        #[test]
        #[should_panic(expected = "identity anchor I/O unmeasured or outside exact window")]
        fn quiet_default_rejects_anchor_reads() {
            assert_quiet_restart_zero_bytes(&quiet_result(ANCHOR_WINDOW));
        }

        /// [format] quiet anchor window accepts exact count.
        #[test]
        fn quiet_anchor_window_accepts_exact_count() {
            assert_quiet_restart_with_anchor_window(&quiet_result(ANCHOR_WINDOW), ANCHOR_WINDOW);
        }

        /// [format] quiet anchor window rejects short count.
        #[test]
        #[should_panic(expected = "identity anchor I/O unmeasured or outside exact window")]
        fn quiet_anchor_window_rejects_short_count() {
            assert_quiet_restart_with_anchor_window(
                &quiet_result(ANCHOR_WINDOW - 1),
                ANCHOR_WINDOW,
            );
        }

        /// [format] quiet anchor window rejects excess count.
        #[test]
        #[should_panic(expected = "identity anchor I/O unmeasured or outside exact window")]
        fn quiet_anchor_window_rejects_excess_count() {
            assert_quiet_restart_with_anchor_window(
                &quiet_result(ANCHOR_WINDOW + 1),
                ANCHOR_WINDOW,
            );
        }

        /// [format] quiet anchor window rejects body bytes.
        #[test]
        fn quiet_anchor_window_rejects_body_bytes() {
            let baseline = quiet_result(ANCHOR_WINDOW);
            for io in [
                IoBytes {
                    consumed: 1,
                    ..baseline.io.clone()
                },
                IoBytes {
                    rederive_head: 1,
                    ..baseline.io.clone()
                },
                IoBytes {
                    rederive_named: 1,
                    ..baseline.io.clone()
                },
            ] {
                let mut changed = baseline.clone();
                changed.io = io;
                assert!(std::panic::catch_unwind(|| {
                    assert_quiet_restart_with_anchor_window(&changed, ANCHOR_WINDOW);
                })
                .is_err());
            }
        }

        /// [format] quiet anchor window rejects other reads.
        #[test]
        #[should_panic(expected = "other I/O unmeasured/nonzero")]
        fn quiet_anchor_window_rejects_other_reads() {
            let mut result = quiet_result(ANCHOR_WINDOW);
            result.io.other_reads = Some(1);
            assert_quiet_restart_with_anchor_window(&result, ANCHOR_WINDOW);
        }

        /// [format] quiet anchor window rejects unmeasured anchors.
        #[test]
        #[should_panic(expected = "identity anchor I/O unmeasured or outside exact window")]
        fn quiet_anchor_window_rejects_unmeasured_anchors() {
            let mut result = quiet_result(ANCHOR_WINDOW);
            result.io.anchor_reads = None;
            assert_quiet_restart_with_anchor_window(&result, ANCHOR_WINDOW);
        }
    }
}

/// Reuses the acquisition clock. This changes neither a process allowance nor
/// a daily budget: those owners must consume the same clock when implemented.
pub(crate) fn with_scan_clock<T>(now: u64, run: impl FnOnce() -> T) -> T {
    struct Reset(Option<u64>);
    impl Drop for Reset {
        fn drop(&mut self) {
            super::TEST_NOW.with(|clock| clock.set(self.0));
        }
    }
    let _reset = Reset(super::TEST_NOW.with(|clock| clock.replace(Some(now))));
    crate::scan_clock::with_clock(now, run)
}

/// [format] scan clock restores after nested scope and unwind.
#[test]
fn scan_clock_restores_after_nested_scope_and_unwind() {
    with_scan_clock(100, || {
        assert_eq!(super::now_seconds(), 100);
        with_scan_clock(200, || assert_eq!(super::now_seconds(), 200));
        assert_eq!(super::now_seconds(), 100);
        assert!(std::panic::catch_unwind(|| with_scan_clock(300, || panic!("cancel"))).is_err());
        assert_eq!(super::now_seconds(), 100);
    });
}

/// Native cold-store setup shared by transition tests. Scans stop before
/// policy finalization, ACK and save; each driver chooses its settlement.
pub(crate) mod native_cold {
    use crate::snapshots::*;
    use crate::transcript_acquisition::Scope;

    pub(in crate::snapshots) fn parser(
        source: SnapshotSource,
        path: &Path,
        file: std::fs::File,
    ) -> OwnedJsonlParser {
        OwnedJsonlParser::open_plain(file, path, source, None).unwrap()
    }
    pub(in crate::snapshots) fn finish_record(
        parser: &mut OwnedJsonlParser,
        scope: &Scope,
        now: u64,
    ) -> (
        crate::snapshots::sampled_jsonl::CachedJsonlReduction,
        crate::transcript_acquisition::Checkpoint,
    ) {
        while !parser.step().unwrap() {}
        let reduction = parser.durable_test_reduction_copy();
        let checkpoint = parser
            .retain_reduction(scope, now)
            .unwrap()
            .expect("a clean native fixture is certified")
            .checkpoint;
        (reduction, checkpoint)
    }
}

/// Seed the compared Codex transition from the pre-change writer's frozen head.
pub(crate) fn codex_legacy_transition_seed(
    index: &mut super::super::ScanIndex,
    path: &std::path::Path,
    root: &std::path::Path,
) {
    use super::super::tail_source::historical_codex::{self, Frozen};
    historical_codex::seed(index, path, root, Frozen::StickyLegacy);
}

/// Newline-complete cuts shared by the native PRE and transport fixtures.
pub(crate) mod line_restart {
    use super::*;
    use serial_test::serial;

    pub(crate) const SESSION: &str = "1338a80a-f36e-4cbc-a5bb-50fc66430ba5";
    const HOUR: &str = "2026-11-01T07:00:00Z";

    pub(crate) struct Transcript {
        pub(crate) source: SnapshotSource,
        pub(crate) prefix: Vec<Value>,
        pub(crate) suffix: Vec<Value>,
    }

    impl Transcript {
        pub(crate) fn new(source: SnapshotSource) -> Self {
            let (prefix, suffix) = match source {
                SnapshotSource::ClaudeCode => {
                    let response = |input, at| {
                        json!({"type":"assistant","version":"2.1.309",
                    "sessionId":SESSION,"requestId":"req_progress","timestamp":at,
                    "message":{"id":"msg_progress","model":"claude-haiku-4-5",
                    "usage":{"input_tokens":input,"output_tokens":1}}})
                    };
                    (
                        vec![response(10, "2026-11-01T07:01:00Z")],
                        vec![response(30, "2026-11-01T07:02:00Z")],
                    )
                }
                SnapshotSource::Codex => {
                    let event = |kind, turn, at| {
                        json!({"timestamp":at,"type":"event_msg",
                    "payload":{"type":kind,"turn_id":turn}})
                    };
                    let context = |turn, at| {
                        json!({"timestamp":at,"type":"turn_context",
                    "payload":{"turn_id":turn,"model":"gpt-5.2"}})
                    };
                    let usage = |n| {
                        json!({"input_tokens":n,"cached_input_tokens":0,
                    "output_tokens":0,"reasoning_output_tokens":0,"total_tokens":n})
                    };
                    let count = |last, total, at| {
                        json!({"timestamp":at,
                    "type":"event_msg","payload":{"type":"token_count","info":{"model":"gpt-5.2",
                    "last_token_usage":usage(last),"total_token_usage":usage(total)}}})
                    };
                    (
                        vec![
                            json!({"timestamp":HOUR,"type":"session_meta","payload":{"id":SESSION,
                    "creator_user_id":"fixture-user","creator_account_id":"fixture-workspace"}}),
                            event("task_started", "seed", "2026-11-01T07:00:01Z"),
                            context("seed", "2026-11-01T07:00:02Z"),
                            count(10, 10, "2026-11-01T07:01:00Z"),
                            event("task_complete", "seed", "2026-11-01T07:02:00Z"),
                            event("task_started", "pending", "2026-11-01T07:03:00Z"),
                            context("pending", "2026-11-01T07:03:01Z"),
                            count(20, 30, "2026-11-01T07:04:00Z"),
                        ],
                        vec![event("task_complete", "pending", "2026-11-01T08:01:00Z")],
                    )
                }
                SnapshotSource::Pi => {
                    let turn = |response, input, at| {
                        json!({"type":"message",
                    "timestamp":"2026-11-01T09:01:00Z","message":{"role":"assistant",
                    "provider":"openai","model":"gpt-5","responseId":response,
                    "timestamp":at,"usage":{"input":input,"output":1}}})
                    };
                    let mut copy = turn("copy", 99, "2026-11-01T06:59:00Z");
                    copy["timestamp"] = json!("2026-11-01T06:59:00Z");
                    let owned = turn("first", 10, "2026-11-01T07:02:00Z");
                    let mut mate = owned.clone();
                    mate["type"] = json!("message_end");
                    (
                        vec![
                            json!({"type":"session","id":SESSION,"timestamp":HOUR,
                    "parentSession":"/synthetic/parent.jsonl"}),
                            copy,
                            owned,
                        ],
                        vec![mate, turn("second", 20, "2026-11-01T08:02:00Z")],
                    )
                }
            };
            Self {
                source,
                prefix,
                suffix,
            }
        }
    }

    pub(crate) fn jsonl(rows: &[Value]) -> String {
        rows.iter().map(|row| row.to_string() + "\n").collect()
    }

    pub(crate) fn assert_offer(route: &RouteResult, reference: &Value, grown: bool) {
        let body = &route.accepted[SESSION].body;
        assert_eq!(route.accepted.len(), 1);
        assert_eq!(body["source_session_id"], SESSION);
        assert_eq!(reference["source_session_id"], SESSION);
        assert_eq!(
            reference["snapshot_fingerprint"],
            body["snapshot_fingerprint"]
        );
        assert_eq!(reference["occurrence_count"], 1);

        let (model, output, requests) = match route.source {
            SnapshotSource::ClaudeCode => {
                let version =
                    if body["usage_accounting_contract"] == "session_exclusive_reported_usage:v1" {
                        8
                    } else {
                        7
                    };
                assert_eq!(reference["body_witness_version"], version);
                assert_eq!(
                    body["session_account_evidence"]["identity_disposition"],
                    "missing"
                );
                ("claude-haiku-4-5", 1, 1)
            }
            SnapshotSource::Codex => {
                // Both offers declare just the same creator pair and creation time.
                const CREATOR_DIGEST: &str =
                    "b0ebe1d9e0f8e84936c63241e81374bb1c3a232c8acde43b068d44277fba8c55";
                assert_eq!(reference["body_witness_version"], 8);
                assert_eq!(reference["body_witness_digest"], CREATOR_DIGEST);
                assert_eq!(
                    body["session_account_evidence"]["evidence_source"],
                    "codex_creator_header:v1"
                );
                ("gpt-5.2", 0, if grown { 2 } else { 1 })
            }
            SnapshotSource::Pi => {
                assert!(body.get("session_account_evidence").is_none());
                assert!(reference["body_witness_version"].is_null());
                assert!(reference["body_witness_digest"].is_null());
                (
                    "gpt-5",
                    if grown { 2 } else { 1 },
                    if grown { 2 } else { 1 },
                )
            }
        };
        if route.source != SnapshotSource::Pi {
            assert_eq!(
                reference["body_witness_digest"].as_str(),
                Some(route.accepted[SESSION].witness.as_str())
            );
        }
        let input = if grown { 30 } else { 10 };
        assert_eq!(body["input_tokens"], input);
        assert_eq!(body["output_tokens"], output);
        assert_eq!(body["request_count"], requests);
        let buckets = body["usage_buckets"].as_array().unwrap();
        let expected = match (route.source, grown) {
            (SnapshotSource::Pi, true) => vec![(HOUR, 10, 1), ("2026-11-01T08:00:00Z", 20, 1)],
            _ => vec![(HOUR, input, requests)],
        };
        assert_eq!(buckets.len(), expected.len());
        for (bucket, (hour, tokens, count)) in buckets.iter().zip(expected) {
            assert_eq!(bucket["bucket_start"], hour);
            let [row] = bucket["model_usage"].as_array().unwrap().as_slice() else {
                panic!("one model per hour")
            };
            assert_eq!(row["model"], model);
            assert_eq!(row["input_tokens"], tokens);
            assert_eq!(row["request_count"], count);
            if route.source == SnapshotSource::ClaudeCode {
                assert!(row["account_identifier_hash"].is_null());
            }
        }
    }

    pub(crate) fn assert_same_offer(full: &RouteResult, continued: &RouteResult) {
        assert_eq!(full.batches, continued.batches, "raw HTTP request bodies");
        assert_eq!(full.accepted, continued.accepted);
        money_oracle::assert_equivalent(full, continued);
    }

    pub(crate) fn assert_modes(
        full: &RouteResult,
        continued: &RouteResult,
        prefix: u64,
        suffix: u64,
    ) {
        assert!(full.modes.0 >= 1 && full.modes.1 == 0, "{:?}", full.modes);
        assert!(
            continued.modes.1 >= 1 && continued.modes.0 == 0,
            "{:?}",
            continued.modes
        );
        assert_eq!(full.io.consumed, prefix + suffix);
        assert_eq!(continued.io.consumed, suffix);
    }

    pub(crate) fn assert_pi_replacement(prior: &Value, replacement: &Value) {
        for (body, input, output, requests) in [(prior, 99, 1, 1), (replacement, 0, 0, 0)] {
            assert_eq!(body["source_session_id"], SESSION);
            assert_eq!(body["input_tokens"], input);
            assert_eq!(body["output_tokens"], output);
            assert_eq!(body["request_count"], requests);
        }
        assert_ne!(
            prior["snapshot_fingerprint"],
            replacement["snapshot_fingerprint"]
        );
    }

    /// The only permitted wire difference is one additional item leaf.
    /// Strip exactly those bytes before the existing raw equality check.
    pub(crate) fn take_default_folder(batch: &mut Vec<u8>) {
        let wire: Value = serde_json::from_slice(batch).unwrap();
        assert_eq!(wire["snapshots"].as_array().unwrap().len(), 1);
        assert_eq!(wire["snapshots"][0]["config_root_id"], "default");
        let leaf = br#","config_root_id":"default""#;
        let at = batch.windows(leaf.len()).position(|w| w == leaf).unwrap();
        batch.drain(at..at + leaf.len());
    }

    /// [money] Compare real Full, post-upgrade Tail, retry and quiet restarts
    /// to the same file under the opposite live capability.
    #[test]
    #[serial]
    #[serial(source_cadences, source_manifests, client_report)]
    fn folder_labels_only_add_one_leaf() {
        for source in [SnapshotSource::ClaudeCode, SnapshotSource::Codex] {
            Transcript::new(source).check_restart(true);
        }
    }

    #[test]
    #[serial]
    #[serial(source_cadences, source_manifests, client_report)]
    fn line_restart_claude_progressive() {
        Transcript::new(SnapshotSource::ClaudeCode).assert_restart();
    }

    #[test]
    #[serial]
    #[serial(source_cadences, source_manifests, client_report)]
    fn line_restart_codex_ui_close() {
        Transcript::new(SnapshotSource::Codex).assert_restart();
    }

    #[test]
    #[serial]
    #[serial(source_cadences, source_manifests, client_report)]
    fn line_restart_pi_fork_pair() {
        Transcript::new(SnapshotSource::Pi).assert_restart();
    }

    #[test]
    #[serial]
    #[serial(source_cadences, source_manifests, client_report)]
    fn pi_copied_only_fork_replaces_accepted_usage() {
        let source = SnapshotSource::Pi;
        let mut rows = Transcript::new(source).prefix;
        rows.truncate(2);
        let mut inflated = rows.clone();
        inflated[0].as_object_mut().unwrap().remove("parentSession");
        Transcript::assert_replacement(source, &inflated, &rows);
    }
}
