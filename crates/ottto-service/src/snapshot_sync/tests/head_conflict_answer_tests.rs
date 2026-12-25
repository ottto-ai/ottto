//! Offline head-CAS conflict-recovery fixtures. Synthetic items and a fake
//! server only; no installed state, transcripts or providers.
use super::*;
use crate::snapshot_client::{SnapshotBatchResponse, SnapshotEntityRef};
use serde_json::Value;

pub(super) const SCOPE: &str = "codex-head-conflict-answer-test";

pub(super) fn stale_head() -> String {
    "1".repeat(64)
}

pub(super) fn challenge(n: u8) -> String {
    format!("{n:x}").repeat(64)
}

pub(super) fn item() -> SnapshotItem {
    let item = crate::snapshots::cache_adapter_tests::cache_fixture_item();
    assert!(
        item.cache_observations.is_some(),
        "fixture carries a cache patch"
    );
    item
}

fn progress_with_stale_head(item: &SnapshotItem) -> SnapshotUploadProgress {
    let mut progress = SnapshotUploadProgress::new(
        "a".repeat(64),
        snapshot_quarantine_witness(SnapshotSource::Codex),
    );
    progress
        .accepted_cache_heads
        .insert(cache_session_key(&item.source_session_id), stale_head());
    progress
}

pub(super) fn request<T: std::borrow::Borrow<SnapshotItem>>(
    items: Vec<T>,
) -> SnapshotBatchRequest<T> {
    SnapshotBatchRequest {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        source: if items.iter().all(|item| {
            crate::snapshots::claude_request_money::is_request_owned_literal(
                std::borrow::Borrow::borrow(item),
            )
        }) {
            SnapshotSource::ClaudeCode.api_slug()
        } else {
            SnapshotSource::Codex.api_slug()
        }
        .into(),
        machine_id: "a".repeat(64),
        collector_version: None,
        snapshots: items,
        upload_policy: SnapshotUploadPolicy::default(),
        client_report: crate::client_report::ClientReport::empty(),
    }
}

pub(super) fn reference(item: &SnapshotItem) -> SnapshotEntityRef {
    SnapshotEntityRef {
        source_session_id: item.source_session_id.clone(),
        snapshot_fingerprint: item.snapshot_fingerprint.clone(),
        occurrence_count: 1,
        body_witness_version: None,
        body_witness_digest: None,
        head_etag: None,
        head_challenge: None,
        unchanged_basis: None,
        cache_observations_state: None,
    }
}

pub(super) fn empty_ack() -> SnapshotBatchResponse {
    SnapshotBatchResponse {
        conflict_rescans: Default::default(),
        accepted: 0,
        disabled: false,
        disabled_reason: None,
        entity_ack_contract: Some(crate::snapshots::SNAPSHOT_ENTITY_ACK_CONTRACT.into()),
        accepted_entities: Vec::new(),
        unchanged_entities: Vec::new(),
        rejected_entities: Vec::new(),
        conflict_entities: Vec::new(),
    }
}

/// The server stored the body and returns its new head with the exact echo.
pub(super) fn accepted(item: &SnapshotItem, head: &str) -> SnapshotBatchResponse {
    let version = crate::snapshot_client::snapshot_ack_body_witness_version(item).unwrap();
    let mut ack = empty_ack();
    ack.accepted = 1;
    ack.accepted_entities.push(SnapshotEntityRef {
        body_witness_version: version,
        body_witness_digest: version.map(|_| snapshot_upload_body_witness(item)),
        head_etag: Some(head.to_string()),
        ..reference(item)
    });
    ack
}

/// The server's CAS check refused the base and minted a rescan challenge.
pub(super) fn conflict(item: &SnapshotItem, challenge: &str) -> SnapshotBatchResponse {
    let mut ack = empty_ack();
    ack.conflict_entities.push(SnapshotEntityRef {
        head_challenge: Some(challenge.to_string()),
        ..reference(item)
    });
    ack
}

/// One production-shaped single-body page: see `cycle_with_transport`. Every
/// request declares head CAS.
fn cycle(
    progress: &mut SnapshotUploadProgress,
    item: &SnapshotItem,
    now: u64,
    server: impl Fn(&SnapshotItem) -> SnapshotBatchResponse,
) -> (Result<ResumableUploadResult>, Value) {
    let (result, mut wires) = cycle_with_transport(
        progress,
        std::slice::from_ref(item),
        now,
        |_| 0,
        |_| true,
        |request, _| Ok(server(request.snapshots[0])),
    );
    (result, wires.pop().unwrap_or(Value::Null))
}

/// One production-shaped source page: each body's base from its saved head,
/// owed answers attached at `now`, the batch `class`, the normal ACK validator
/// and conflict binding, and the normal page settlement saved at each page
/// boundary. Held conflict bodies are offered under their bounded retry
/// lease, as the quarantine retry selection does. A request that `enforce`
/// accepts declares head CAS on the wire (the single-body cycle); any other declares it for a body with a cache patch, a
/// saved head or telemetry-only evidence.
/// Returns the result and each request's wire, in send order.
pub(super) fn cycle_with_transport(
    progress: &mut SnapshotUploadProgress,
    items: &[SnapshotItem],
    now: u64,
    class: impl Fn(&SnapshotItem) -> u8,
    enforce: impl Fn(&[&SnapshotItem]) -> bool,
    server: impl FnMut(&SnapshotBatchRequest<&SnapshotItem>, &Value) -> Result<SnapshotBatchResponse>,
) -> (Result<ResumableUploadResult>, Vec<Value>) {
    for item in items {
        progress
            .active_quarantine_retries
            .insert(item.snapshot_fingerprint.clone());
    }
    let page = selected_page(progress, items, now, class, enforce, server, false);
    progress.active_quarantine_retries.clear();
    page
}

/// `cycle_with_transport` under only the retry leases already in `progress`,
/// as the real quarantine retry selection left them.
fn selected_page(
    progress: &mut SnapshotUploadProgress,
    items: &[SnapshotItem],
    now: u64,
    class: impl Fn(&SnapshotItem) -> u8,
    enforce: impl Fn(&[&SnapshotItem]) -> bool,
    mut server: impl FnMut(
        &SnapshotBatchRequest<&SnapshotItem>,
        &Value,
    ) -> Result<SnapshotBatchResponse>,
    replacement: bool,
) -> (Result<ResumableUploadResult>, Vec<Value>) {
    let root = crate::test_scratch::ScratchDir::canonical("head-conflict-cycle");
    let native_index = progress
        .rows
        .as_ref()
        .map(|rows| rows.index_path_for_test().to_owned());
    let scratch = native_index.is_none();
    let path = native_index
        .as_deref()
        .map(snapshot_upload_progress_path)
        .unwrap_or_else(|| snapshot_upload_progress_path(&root.join("index.json")));
    // A bound ledger keeps its actual native baseline. An isolated fixture
    // still starts from this view, then saves at the real page boundary.
    let mut durable = progress.clone();
    if native_index.is_none() {
        durable.generation = 0;
    }
    durable.save_fixture(&path).unwrap();
    progress.generation = durable.generation;
    progress.accepted_identity_scope = durable.accepted_identity_scope;
    progress.rows = durable.rows;
    let mut items = items.to_vec();
    for item in &mut items {
        item.cache_base_head_etag = progress
            .accepted_cache_heads
            .get(&cache_session_key(&item.source_session_id))
            .cloned();
    }
    attach_head_conflict_answers(&mut items, progress, now, |_| replacement);
    let mut wires = Vec::new();
    let mut accepted_count = 0;
    let result = upload_resumable_batches_with_literal_families(
        &items,
        SCOPE,
        progress,
        &mut accepted_count,
        |item| item.snapshot_fingerprint.as_str(),
        snapshot_upload_body_witness,
        |item| Some(item.source_session_id.as_str()),
        class,
        |_| None,
        &mut InplaceRetryBudget::default(),
        |batch| {
            let request = request(batch.to_vec());
            let cas = enforce(request.snapshots.as_slice());
            let wire = if cas {
                serde_json::to_value(request.wire_with_head_cas())?
            } else {
                serde_json::to_value(&request)?
            };
            wires.push(wire.clone());
            let mut response = server(&request, &wire)?;
            response.validate_entity_ack_with_head_cas(&request, cas)?;
            response.bind_conflict_rescans(&request);
            Ok(response)
        },
        |state| state.save_fixture(&path),
    );
    if result.is_ok() {
        let restored = match native_index {
            Some(index_path) => SnapshotUploadProgress::load_for_index(
                &ScanIndex::load(&index_path).unwrap(),
                &index_path,
                &path,
                &progress.destination_namespace_hash,
                progress.active_quarantine_witness.clone().unwrap(),
            ),
            None => SnapshotUploadProgress::load_fixture(
                &path,
                &progress.destination_namespace_hash,
                snapshot_quarantine_witness(SnapshotSource::Codex),
            ),
        }
        .unwrap();
        assert_eq!(
            restored.head_conflict_challenges,
            progress.head_conflict_challenges
        );
        assert_eq!(
            restored.accepted_body_witnesses,
            progress.accepted_body_witnesses
        );
    }
    if scratch {
        // The scratch route ends with this call; the caller keeps the whole
        // logical progress in RAM, including the hints its saves released
        // into the route's identity rows, and its next cycle saves it into
        // a fresh route.
        progress.load_every_identity_row().unwrap();
        progress.accepted_identity_buckets.forget_stored_for_test();
        progress.rows = None;
    }
    (result, wires)
}

pub(super) fn envelope(wire: &Value) -> &Value {
    &wire["snapshots"][0]["semantic_envelope"]
}

pub(super) fn revision_v2(item: &SnapshotItem) -> String {
    crate::snapshots::snapshot_semantic_envelope(
        SnapshotSource::Codex,
        item,
        SnapshotUploadPolicy::default(),
    )
    .revision_v2_hash
}

#[test]
fn conflict_challenge_is_answered_once_and_replaces_the_server_head() {
    {
        super::tests::claude_money_e2_pipeline_tests::money_equivalence_tests::assert_head_conflict_account_placement();
    }
    let item = item();
    let key = cache_session_key(&item.source_session_id);
    let mut progress = progress_with_stale_head(&item);

    // Stale base: the server refuses it and returns a challenge.
    let (result, refused_wire) = cycle(&mut progress, &item, 1_000, |item| {
        conflict(item, &challenge(0xc))
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::deferred(1, 1));
    assert_eq!(envelope(&refused_wire)["base_head_etag"], stale_head());
    assert_eq!(
        progress.accepted_cache_heads[&key],
        stale_head(),
        "no head invented"
    );
    let record = &progress.head_conflict_challenges[&key];
    assert_eq!(record.challenge, challenge(0xc));
    assert_eq!(record.stale_revision_v2_hash, revision_v2(&item));
    assert_eq!(record.answer_attempts, 0);
    assert!(progress
        .quarantined_fingerprints
        .contains_key(&item.snapshot_fingerprint));
    // [money] The owed answer does not wait behind the 6-12 h quarantine
    // timer: the real selection leases the held body for the next page.
    assert!(
        progress.quarantined_fingerprints[&item.snapshot_fingerprint].retry_after_unix_seconds
            <= current_unix_seconds()
    );
    let mut selecting = progress.clone();
    selecting.prepare_quarantine_retries(&BTreeMap::new());
    assert_eq!(
        selecting.active_quarantine_retries,
        BTreeSet::from([item.snapshot_fingerprint.clone()])
    );

    // The owed challenge survives a restart through the persisted ledger.
    let root = crate::test_scratch::ScratchDir::canonical("head-conflict-restart");
    let path = snapshot_upload_progress_path(&root.join("index.json"));
    // This is a copy into a new ledger, not a CAS update of cycle's rows.
    progress.generation = 0;
    progress.rows = None;
    progress.save_fixture(&path).unwrap();
    let mut progress = SnapshotUploadProgress::load_fixture(
        &path,
        &"a".repeat(64),
        snapshot_quarantine_witness(SnapshotSource::Codex),
    )
    .unwrap();
    assert_eq!(
        progress.head_conflict_challenges[&key].challenge,
        challenge(0xc)
    );

    // Next offer answers through the existing rescan handshake.
    let (result, answer_wire) = cycle(&mut progress, &item, 1_001, |item| {
        accepted(item, &"2".repeat(64))
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    let answer = envelope(&answer_wire);
    assert!(
        answer.get("base_head_etag").is_none(),
        "never combined with a base"
    );
    assert_eq!(answer["conflict_head_challenge"], challenge(0xc));
    assert_eq!(answer["rescan_from_revision_hash"], revision_v2(&item));
    assert_eq!(answer["forced_full_rescan"], true);

    // Same session key and the same full-state body as a clean upload: the
    // server replaces its head, never adds a copy.
    let mut clean = item.clone();
    clean.cache_base_head_etag = Some("2".repeat(64));
    let clean_wire = serde_json::to_value(request(vec![clean]).wire_with_head_cas()).unwrap();
    let body = |wire: &Value| {
        let mut body = wire["snapshots"][0].clone();
        body.as_object_mut().unwrap().remove("semantic_envelope");
        body
    };
    assert_eq!(body(&answer_wire), body(&clean_wire));
    let mut answer = answer.clone();
    let mut clean_envelope = envelope(&clean_wire).clone();
    for field in [
        "base_head_etag",
        "conflict_head_challenge",
        "rescan_from_revision_hash",
        "forced_full_rescan",
    ] {
        answer.as_object_mut().unwrap().remove(field);
        clean_envelope.as_object_mut().unwrap().remove(field);
    }
    assert_eq!(answer, clean_envelope, "same identity, revision and totals");
    let mut normalized_answer = answer_wire.clone();
    let mut normalized_clean = clean_wire.clone();
    normalized_answer["snapshots"][0]["semantic_envelope"] = answer;
    normalized_clean["snapshots"][0]["semantic_envelope"] = clean_envelope;
    assert_eq!(
        serde_json::to_vec(&normalized_answer).unwrap(),
        serde_json::to_vec(&normalized_clean).unwrap(),
        "exact wire bytes outside handshake"
    );

    assert_eq!(progress.accepted_cache_heads[&key], "2".repeat(64));
    assert!(progress.head_conflict_challenges.is_empty());
    assert_eq!(
        progress.accepted_body_witnesses[&item.snapshot_fingerprint],
        snapshot_upload_body_witness(&item)
    );
    assert!(progress.quarantined_fingerprints.is_empty());

    // Recovered: the following upload uses the new base and no answer.
    let mut next = vec![item.clone()];
    next[0].cache_base_head_etag = progress.accepted_cache_heads.get(&key).cloned();
    assert_eq!(
        attach_head_conflict_answers(&mut next, &progress, 1_002, |_| false),
        0
    );
    let next_wire = serde_json::to_value(request(next).wire_with_head_cas()).unwrap();
    assert_eq!(envelope(&next_wire)["base_head_etag"], "2".repeat(64));
    assert!(envelope(&next_wire)
        .get("conflict_head_challenge")
        .is_none());

    let mut not_stored = progress_with_stale_head(&item);
    let _ = cycle(&mut not_stored, &item, 1_004, |item| {
        conflict(item, &challenge(0xc))
    });
    let (result, _) = cycle(&mut not_stored, &item, 1_005, |item| {
        let mut response = accepted(item, &"3".repeat(64));
        // Accepted count covers stored AND unchanged occurrence refs.
        let mut entity = response.accepted_entities.pop().unwrap();
        entity.unchanged_basis = Some("usage_identical".into());
        response.unchanged_entities.push(entity);
        response
    });
    assert!(result.is_ok());
    assert!(not_stored.head_conflict_challenges.is_empty());
    assert!(not_stored.accepted_body_witnesses.is_empty());
    assert!(not_stored.fresh_context_body_acks.is_empty());
    assert!(not_stored
        .quarantined_fingerprints
        .contains_key(&item.snapshot_fingerprint));

    let root = crate::test_scratch::ScratchDir::canonical("head-conflict-destination");
    let path = snapshot_upload_progress_path(&root.join("index.json"));
    let mut other = progress_with_stale_head(&item);
    let _ = cycle(&mut other, &item, 1_006, |item| {
        conflict(item, &challenge(0xc))
    });
    other.generation = 0;
    other.rows = None;
    other.save_fixture(&path).unwrap();
    let foreign = SnapshotUploadProgress::load_fixture(
        &path,
        &"b".repeat(64),
        snapshot_quarantine_witness(SnapshotSource::Codex),
    )
    .unwrap();
    assert!(foreign.head_conflict_challenges.is_empty());
    assert!(foreign.accepted_body_witnesses.is_empty());
}

/// Two versions of `item`'s session with the same last activity, 5 and 9 more
/// output tokens, in the order `smaller_first` of their fingerprints.
pub(super) fn smaller_and_fuller(item: &SnapshotItem, smaller_first: bool) -> [SnapshotItem; 2] {
    let version = |tokens: u64, step: u64| {
        let mut version = item.clone();
        version.output_tokens += tokens;
        version.avg_duration_ms = Some(step);
        version.snapshot_fingerprint =
            crate::snapshots::snapshot_fingerprint(SnapshotSource::Codex, &version);
        version
    };
    (0..)
        .map(|step| [version(5, step), version(9, step)])
        .find(|[smaller, fuller]| {
            (smaller.snapshot_fingerprint < fuller.snapshot_fingerprint) == smaller_first
        })
        .expect("a step with this fingerprint order")
}

/// [regress] [money] Two versions of one session with cache patches both build on
/// the saved head. The first moves it, so the second is refused with a
/// challenge and is due again at once, without the wait of a conflict probe. The
/// next page that selects it sends it with its answer. The fuller one stays.
#[test]
fn a_second_version_built_on_the_moved_head_settles_on_the_next_page() {
    for smaller_first in [true, false] {
        let mut versions = smaller_and_fuller(&item(), smaller_first);
        let fuller = versions[1].clone();
        versions.reverse();
        sort_fuller_last(&mut versions);
        let mut progress = progress_with_stale_head(&fuller);
        let head = std::cell::RefCell::new(stale_head());
        let server = |request: &SnapshotBatchRequest<&SnapshotItem>, wire: &Value| {
            assert_eq!(request.snapshots.len(), 1, "one version in each request");
            let body = request.snapshots[0];
            let sent = envelope(wire);
            if sent["base_head_etag"] != *head.borrow()
                && sent["conflict_head_challenge"] != challenge(0xc)
            {
                return Ok(conflict(body, &challenge(0xc)));
            }
            let next = body.snapshot_fingerprint.clone();
            head.replace(next.clone());
            Ok(accepted(body, &next))
        };

        let (result, wires) =
            cycle_with_transport(&mut progress, &versions, 1_000, |_| 1, |_| true, server);
        assert_eq!(result.unwrap(), ResumableUploadResult::deferred(1, 1));
        assert_eq!(wires.len(), 2);
        assert_eq!(progress.accepted_body_witnesses.len(), 1);

        // Due at once: the ordinary selection of a later pass takes it.
        progress.prepare_quarantine_retries(&BTreeMap::new());
        assert_eq!(
            progress.active_quarantine_retries,
            BTreeSet::from([fuller.snapshot_fingerprint.clone()])
        );
        let (result, wires) = selected_page(
            &mut progress,
            &versions,
            1_001,
            |_| 1,
            |_| true,
            server,
            false,
        );
        assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
        assert_eq!(wires.len(), 1, "the first version is settled");
        let answer = envelope(&wires[0]);
        assert_eq!(answer["conflict_head_challenge"], challenge(0xc));
        assert_eq!(answer["forced_full_rescan"], true);
        assert!(answer["rescan_from_revision_hash"].is_string());
        assert_eq!(*head.borrow(), fuller.snapshot_fingerprint);
        assert_eq!(progress.accepted_body_witnesses.len(), 2);
        assert!(progress.quarantined_fingerprints.is_empty());
        assert!(progress.head_conflict_challenges.is_empty());
    }
}

#[test]
fn witness_only_ack_rejection_recovers_through_the_next_conflict() {
    let item = item();
    let key = cache_session_key(&item.source_session_id);
    let mut progress = progress_with_stale_head(&item);

    // The server stored the body but echoed a different witness digest. The
    // whole response is rejected, so the daemon keeps the predecessor head.
    let (result, _) = cycle(&mut progress, &item, 1_000, |item| {
        let mut ack = accepted(item, &"2".repeat(64));
        ack.accepted_entities[0].body_witness_digest = Some("0".repeat(64));
        ack
    });
    assert_eq!(
        result.unwrap(),
        ResumableUploadResult::deferred(1, 0),
        "mismatched witness echo is not a settlement"
    );
    // The named body is set aside under its bounded retry, never accepted.
    assert!(progress.contains_body(
        &item.snapshot_fingerprint,
        &snapshot_upload_body_witness(&item)
    ));
    assert!(
        progress.quarantined_fingerprints[&item.snapshot_fingerprint].retry_after_unix_seconds
            > current_unix_seconds()
    );
    assert!(progress.accepted_body_witnesses.is_empty());
    assert_eq!(progress.accepted_cache_heads[&key], stale_head());
    assert!(progress.head_conflict_challenges.is_empty());
    let refusals = || {
        crate::snapshot_client::BODY_WITNESS_REFUSALS
            .with(|lines| std::mem::take(&mut *lines.borrow_mut()))
    };
    let unanswered = refusals();
    assert_eq!(unanswered.len(), 1);
    assert!(unanswered[0].contains("reason=digest_mismatch class=accepted "));
    let parts = [
        serde_json::json!(&item.session_account_evidence),
        serde_json::json!((&item.tool_usage, item.tool_usage_truncated)),
        serde_json::json!((&item.cache_observations, &item.cache_observations_state)),
    ]
    .map(|part| {
        use sha2::Digest;
        format!(
            "{:x}",
            sha2::Sha256::digest(crate::canonical_json::canonicalize(&part).unwrap())
        )[..8]
            .to_owned()
    });
    assert!(unanswered[0].ends_with(&format!(
        " bad_refs=1 answered=false expected_digest={} account_part={} tool_part={} cache_part={}",
        &snapshot_upload_body_witness(&item)[..8],
        parts[0],
        parts[1],
        parts[2],
    )));
    assert!(!unanswered[0].contains(&item.source_session_id));
    assert!(!unanswered[0].contains(&"0".repeat(64)));

    // That predecessor is now stale on the server: conflict with challenge.
    let (result, _) = cycle(&mut progress, &item, 1_001, |item| {
        conflict(item, &challenge(0xd))
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::deferred(1, 1));
    assert_eq!(
        progress.head_conflict_challenges[&key].challenge,
        challenge(0xd)
    );

    // Residual risk: the answered upload's ACK echoes another witness. The
    // cycle does not settle, and one content-free line names the failed
    // check, session hash, fingerprint prefix and versions.
    let version = crate::snapshot_client::snapshot_ack_body_witness_version(&item)
        .unwrap()
        .unwrap();
    let (result, _) = cycle(&mut progress, &item, 1_002, |item| {
        let mut ack = accepted(item, &"2".repeat(64));
        ack.accepted_entities[0].body_witness_digest = Some("0".repeat(64));
        ack
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::deferred(1, 0));
    assert!(progress.accepted_body_witnesses.is_empty());
    assert_eq!(
        refusals(),
        [format!(
            "warning: local snapshot ACK body witness refused: reason=digest_mismatch \
             class=accepted session_hash={} fingerprint={} witness_version={version} \
             echoed_digest=00000000 echoed_witness_version={version} bad_refs=1 answered=true expected_digest={} account_part={} tool_part={} cache_part={}",
            &key[..8],
            &item.snapshot_fingerprint[..8],
                &crate::snapshots::snapshot_upload_body_witness(&item)[..8],
                parts[0], parts[1], parts[2],
            )]
    );
    assert_eq!(progress.accepted_cache_heads[&key], stale_head());
    assert_eq!(
        progress.head_conflict_challenges[&key].challenge,
        challenge(0xd)
    );

    assert_eq!(progress.head_conflict_challenges[&key].answer_attempts, 0);
    assert_eq!(progress.head_conflict_challenges[&key].last_answer_unix, 0);
    let before = progress.clone();
    let (lost, wires) = cycle_with_transport(
        &mut progress,
        std::slice::from_ref(&item),
        1_003,
        |_| 0,
        |_| true,
        |_, _| Err(anyhow!("synthetic lost reply")),
    );
    assert!(lost.is_err());
    assert_eq!(
        envelope(&wires[0])["conflict_head_challenge"],
        challenge(0xd)
    );
    assert_eq!(
        progress.head_conflict_challenges,
        before.head_conflict_challenges
    );
    assert_eq!(
        progress.accepted_body_witnesses,
        before.accepted_body_witnesses
    );

    // The challenge answer settles and the saved head is current again.
    let (result, wire) = cycle(&mut progress, &item, 1_003, |item| {
        accepted(item, &"3".repeat(64))
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    assert_eq!(envelope(&wire)["conflict_head_challenge"], challenge(0xd));
    assert_eq!(progress.accepted_cache_heads[&key], "3".repeat(64));
    assert!(progress.head_conflict_challenges.is_empty());
}

/// [regress] One request carries a due owed answer beside a body whose ACK
/// ref echoes another witness. The invalid ACK used to pace every active
/// retry in it 6-12 h and end the pass, so the owed body stayed held. Now
/// only the named body is set aside; the owed body is re-sent in the same
/// pass with its answer and settles only from its own exact ACK. An invalid
/// ACK that names no ref keeps the whole-request path.
#[test]
fn a_named_witness_refusal_sets_aside_only_its_body_and_resends_the_owed_answer() {
    let owed = item();
    let mut named = item();
    named.source_session_id = "synthetic-named-sibling".into();
    named.snapshot_fingerprint =
        crate::snapshots::snapshot_fingerprint(SnapshotSource::Codex, &named);
    let owed_key = cache_session_key(&owed.source_session_id);
    let mut seeded = progress_with_stale_head(&owed);
    seeded
        .accepted_cache_heads
        .insert(cache_session_key(&named.source_session_id), stale_head());
    let (result, _) = cycle(&mut seeded, &owed, 1_000, |item| {
        conflict(item, &challenge(0xc))
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::deferred(1, 1));
    let held = |progress: &SnapshotUploadProgress, item: &SnapshotItem| {
        progress.contains_body(
            &item.snapshot_fingerprint,
            &snapshot_upload_body_witness(item),
        ) && progress.quarantined_fingerprints[&item.snapshot_fingerprint].retry_after_unix_seconds
            > current_unix_seconds()
    };
    for case in ["unnamed", "inexact", "exact"] {
        let mut progress = seeded.clone();
        // The real selection leases only the due owed body; the named
        // sibling is fresh work with no retry record.
        progress.prepare_quarantine_retries(&BTreeMap::new());
        assert_eq!(
            progress.active_quarantine_retries,
            BTreeSet::from([owed.snapshot_fingerprint.clone()])
        );
        let mut sends = 0;
        let (result, wires) = selected_page(
            &mut progress,
            &[named.clone(), owed.clone()],
            1_001,
            |_| 0,
            |_| true,
            |request, _| {
                sends += 1;
                let mut ack = empty_ack();
                for item in &request.snapshots {
                    let mut one = accepted(item, &"2".repeat(64));
                    let entity = &mut one.accepted_entities[0];
                    if item.source_session_id == named.source_session_id
                        || (case == "inexact" && sends > 1)
                    {
                        entity.body_witness_digest = Some("0".repeat(64));
                    }
                    if case == "unnamed" {
                        entity.head_etag = None;
                    }
                    ack.accepted += 1;
                    ack.accepted_entities.append(&mut one.accepted_entities);
                }
                Ok(ack)
            },
            false,
        );
        progress.active_quarantine_retries.clear();
        let carried = |wire: &Value| {
            wire["snapshots"]
                .as_array()
                .unwrap()
                .iter()
                .map(|body| {
                    (
                        body["source_session_id"].as_str().unwrap().to_owned(),
                        body["semantic_envelope"]["conflict_head_challenge"].clone(),
                    )
                })
                .collect::<BTreeMap<_, _>>()
        };
        let answered = (owed.source_session_id.clone(), Value::from(challenge(0xc)));
        assert_eq!(wires.len(), if case == "unnamed" { 1 } else { 2 }, "{case}");
        assert_eq!(
            carried(&wires[0]).len(),
            2,
            "{case}: one request, both bodies"
        );
        assert!(carried(&wires[0]).contains_key(&named.source_session_id));
        assert_eq!(
            carried(&wires[0]).get_key_value(&answered.0),
            Some((&answered.0, &answered.1))
        );
        // Nothing settles from an invalid ACK, named or not.
        assert!(!progress
            .accepted_body_witnesses
            .contains_key(&named.snapshot_fingerprint));
        let deferred = match result {
            Ok(ResumableUploadResult::Deferred { count, .. }) => Some(count),
            Ok(other) => panic!("{case}: {other:?}"),
            Err(error) => {
                assert!(error.downcast_ref::<SnapshotAckRejected>().is_some());
                assert!(error.downcast_ref::<RefusedSnapshotIndexes>().is_none());
                None
            }
        };
        let expected = match case {
            "unnamed" => None,
            "inexact" => Some(2),
            _ => Some(1),
        };
        assert_eq!(deferred, expected, "{case}");
        if case == "unnamed" {
            // Today's whole-request path: the active retry is paced, and the
            // fresh body gains no custody.
            assert!(held(&progress, &owed));
            assert!(!progress
                .quarantined_fingerprints
                .contains_key(&named.snapshot_fingerprint));
        } else {
            assert_eq!(
                carried(&wires[1]),
                BTreeMap::from([answered.clone()]),
                "{case}: the owed body alone, re-sent in this pass with its answer"
            );
            assert!(
                held(&progress, &named),
                "{case}: the named body is set aside"
            );
            let record = &progress.quarantined_fingerprints[&named.snapshot_fingerprint];
            assert_eq!(
                record.disposition,
                SnapshotQuarantineDisposition::RetryPending
            );
        }
        if case == "exact" {
            assert_eq!(progress.accepted_cache_heads[&owed_key], "2".repeat(64));
            assert!(progress.head_conflict_challenges.is_empty());
            assert_eq!(
                progress.accepted_body_witnesses[&owed.snapshot_fingerprint],
                snapshot_upload_body_witness(&owed)
            );
            assert!(!progress
                .quarantined_fingerprints
                .contains_key(&owed.snapshot_fingerprint));
            // The next selection does not lease the set-aside body early.
            progress.prepare_quarantine_retries(&BTreeMap::new());
            assert!(!progress
                .active_quarantine_retries
                .contains(&named.snapshot_fingerprint));
        } else {
            // The owed body settles only from an exact ACK of its own.
            assert_eq!(progress.accepted_cache_heads[&owed_key], stale_head());
            let record = &progress.head_conflict_challenges[&owed_key];
            assert_eq!(record.challenge, challenge(0xc));
            assert_eq!(record.last_answer_unix, 0);
            assert!(!progress
                .accepted_body_witnesses
                .contains_key(&owed.snapshot_fingerprint));
            assert!(held(&progress, &owed), "{case}");
        }
    }
}

/// [regress] A refused answer holds only its identical re-send, and for at
/// most one hour. A new challenge, or a new revision of the session, gets the
/// next answer attempt instead of inheriting the old refusal's hold.
#[test]
#[serial_test::serial(client_report)]
fn refused_answers_hold_only_the_identical_answer_for_at_most_an_hour() {
    let item = item();
    let key = cache_session_key(&item.source_session_id);
    let fingerprint = item.snapshot_fingerprint.clone();
    let hour = 3_600;
    let mut progress = progress_with_stale_head(&item);

    let _ = cycle(&mut progress, &item, 1_000, |item| {
        conflict(item, &challenge(0xa))
    });
    // The answer is refused because the head moved again: a NEW challenge.
    let (result, wire) = cycle(&mut progress, &item, 1_001, |item| {
        conflict(item, &challenge(0xb))
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::deferred(1, 1));
    assert_eq!(envelope(&wire)["conflict_head_challenge"], challenge(0xa));
    let record = progress.head_conflict_challenges[&key].clone();
    assert_eq!(record.challenge, challenge(0xb));
    assert_eq!(record.answer_attempts, 1);
    assert_eq!(
        record.last_answer_unix, 0,
        "a new challenge inherits no hold"
    );
    assert!(
        progress.quarantined_fingerprints[&fingerprint].retry_after_unix_seconds
            <= current_unix_seconds()
    );

    // So the next page answers it, and the server refuses the IDENTICAL answer.
    let answered_at = current_unix_seconds();
    let (result, wire) = cycle(&mut progress, &item, 1_002, |item| {
        conflict(item, &challenge(0xb))
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::deferred(1, 1));
    assert_eq!(envelope(&wire)["conflict_head_challenge"], challenge(0xb));
    let record = progress.head_conflict_challenges[&key].clone();
    assert_eq!(record.answer_attempts, 2);
    assert!(record.last_answer_unix >= answered_at);
    let due = conflict_probe_after(&fingerprint, record.last_answer_unix);
    assert!((record.last_answer_unix + hour / 2..record.last_answer_unix + hour).contains(&due));
    assert_eq!(
        progress.quarantined_fingerprints[&fingerprint].retry_after_unix_seconds, due,
        "the held body is retried exactly when its answer is due"
    );

    // A new revision of the session carries the owed answer at once.
    let mut changed = item.clone();
    changed.avg_duration_ms = Some(changed.avg_duration_ms.unwrap_or_default() + 1);
    changed.snapshot_fingerprint =
        crate::snapshots::snapshot_fingerprint(SnapshotSource::Codex, &changed);
    assert_ne!(changed.snapshot_fingerprint, fingerprint);
    let mut revised = progress.clone();
    let (result, wire) = cycle(&mut revised, &changed, record.last_answer_unix, |item| {
        accepted(item, &"3".repeat(64))
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    assert_eq!(envelope(&wire)["conflict_head_challenge"], challenge(0xb));
    assert!(revised.head_conflict_challenges.is_empty());

    // Inside the hold the identical body keeps today's stale-base behaviour,
    // and an unanswered repeat neither counts an attempt nor moves the hold.
    for at in [record.last_answer_unix, due - 1] {
        let (result, wire) = cycle(&mut progress, &item, at, |item| {
            conflict(item, &challenge(0xb))
        });
        assert_eq!(result.unwrap(), ResumableUploadResult::deferred(1, 1));
        assert_eq!(envelope(&wire)["base_head_etag"], stale_head());
        assert!(envelope(&wire).get("conflict_head_challenge").is_none());
        let current = &progress.head_conflict_challenges[&key];
        assert_eq!(current.answer_attempts, 2);
        assert_eq!(current.last_answer_unix, record.last_answer_unix);
    }
    assert_eq!(progress.accepted_cache_heads[&key], stale_head());

    // The identical answer repeats within the hour, never terminal.
    let (result, wire) = cycle(&mut progress, &item, due, |item| {
        conflict(item, &challenge(0xb))
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::deferred(1, 1));
    assert_eq!(envelope(&wire)["conflict_head_challenge"], challenge(0xb));
    assert_eq!(progress.head_conflict_challenges[&key].answer_attempts, 3);
    assert!(progress.permanent_rejections.is_empty());
    assert_eq!(
        progress.quarantined_fingerprints[&fingerprint].disposition,
        SnapshotQuarantineDisposition::RetryPending
    );

    let cap = ack_retention::default_ack_capacity();
    let held = progress.quarantined_fingerprints.clone();
    let template = progress.head_conflict_challenges[&key].clone();
    for n in 0..cap - 1 {
        progress
            .head_conflict_challenges
            .insert(format!("{n:064x}"), template.clone());
    }
    assert_eq!(progress.head_conflict_challenges.len(), cap);
    let mut overflow = item.clone();
    overflow.source_session_id = "synthetic-new-over-cap".into();
    overflow.snapshot_fingerprint = "9".repeat(64);
    progress
        .accepted_cache_heads
        .insert(cache_session_key(&overflow.source_session_id), stale_head());
    let (result, _) = cycle(&mut progress, &overflow, 2_000, |item| {
        conflict(item, &challenge(0xa))
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::deferred(1, 1));
    assert_eq!(progress.head_conflict_challenges.len(), cap + 1);
    assert_eq!(
        progress.head_conflict_challenges[&cache_session_key(&overflow.source_session_id)]
            .challenge,
        challenge(0xa)
    );
    assert!(progress
        .quarantined_fingerprints
        .contains_key(&overflow.snapshot_fingerprint));
    assert_eq!(
        progress.quarantined_fingerprints[&item.snapshot_fingerprint],
        held[&item.snapshot_fingerprint]
    );
    // The challenge beyond the old limit is answered and retired on its ACK.
    let (result, wire) = cycle(&mut progress, &overflow, 2_001, |item| {
        accepted(item, &"4".repeat(64))
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    assert_eq!(envelope(&wire)["conflict_head_challenge"], challenge(0xa));
    assert!(!progress
        .head_conflict_challenges
        .contains_key(&cache_session_key(&overflow.source_session_id)));
    assert_eq!(progress.head_conflict_challenges.len(), cap);
    // Existing keys still update, including their pacing count.
    let (result, _) = cycle(
        &mut progress,
        &item,
        current_unix_seconds() + hour,
        |item| conflict(item, &challenge(0xb)),
    );
    assert!(result.is_ok());
    assert_eq!(
        progress.head_conflict_challenges[&key].challenge,
        challenge(0xb)
    );
    assert_eq!(progress.head_conflict_challenges[&key].answer_attempts, 4);

    for permanent in [false, true] {
        let mut rejected_item = item.clone();
        rejected_item.usage_accounting_contract =
            Some(crate::snapshots::REQUEST_OWNED_USAGE_CONTRACT.into());
        rejected_item.snapshot_fingerprint =
            crate::snapshots::snapshot_fingerprint(SnapshotSource::ClaudeCode, &rejected_item);
        let mut rejected = progress_with_stale_head(&rejected_item);
        let _ = cycle(&mut rejected, &rejected_item, 1_000, |item| {
            conflict(item, &challenge(0xc))
        });
        let (result, _) = cycle(&mut rejected, &rejected_item, 1_001, |item| {
            let mut response = empty_ack();
            response
                .rejected_entities
                .push(crate::snapshot_client::SnapshotEntityRejection {
                    source_session_id: item.source_session_id.clone(),
                    snapshot_fingerprint: item.snapshot_fingerprint.clone(),
                    occurrence_count: 1,
                    permanent,
                    reason: if permanent {
                        "body_exceeds_max_bytes"
                    } else {
                        "usage_decrease_held_for_review"
                    }
                    .into(),
                    detail: String::new(),
                });
            response
        });
        assert!(result.is_ok());
        assert_eq!(rejected.head_conflict_challenges.is_empty(), permanent);
        assert!(rejected.accepted_body_witnesses.is_empty());
        assert!(rejected
            .quarantined_fingerprints
            .contains_key(&rejected_item.snapshot_fingerprint));
        if !permanent {
            assert_eq!(rejected.head_conflict_challenges[&key].answer_attempts, 0);
        }
    }
}

/// [regress] Observed: identical refused bodies were re-sent byte-identical
/// and refused again for days, each waiting the 6-12 h quarantine retry. A
/// plain conflict (no challenge) is never input-change-only either, because
/// backend state can change without a local change: it is probed within one
/// hour. Held-body suppression and changed-body admission are main's own
/// quarantine tests.
#[test]
fn plain_conflict_is_probed_within_an_hour() {
    // A body without a cache patch sends no head-CAS contract, so its
    // conflict carries no challenge and the ordinary ACK validator applies.
    let mut item = item();
    item.cache_observations = None;
    item.cache_observations_state = None;
    item.snapshot_fingerprint =
        crate::snapshots::snapshot_fingerprint(SnapshotSource::Codex, &item);
    let mut progress = SnapshotUploadProgress::new(
        "a".repeat(64),
        snapshot_quarantine_witness(SnapshotSource::Codex),
    );
    let before = current_unix_seconds();
    let result = upload_resumable_batches_with_body_witness(
        std::slice::from_ref(&item),
        SCOPE,
        &mut progress,
        &mut 0,
        |item| item.snapshot_fingerprint.as_str(),
        snapshot_upload_body_witness,
        |batch| {
            let request = request(batch.to_vec());
            let mut response = empty_ack();
            response
                .conflict_entities
                .push(reference(request.snapshots[0]));
            response.validate_entity_ack(&request)?;
            Ok(response)
        },
        |_| Ok(()),
    );
    assert_eq!(result.unwrap(), ResumableUploadResult::deferred(1, 1));
    assert!(progress.head_conflict_challenges.is_empty());
    let probe =
        progress.quarantined_fingerprints[&item.snapshot_fingerprint].retry_after_unix_seconds;
    assert!(probe >= before + 30 * 60, "not re-sent every page");
    assert!(
        probe < current_unix_seconds() + 60 * 60,
        "mandatory probe within one hour, not 6-12 h"
    );
}

#[test]
fn healthy_sessions_send_the_unchanged_wire_and_keep_no_challenge() {
    let item = item();
    let key = cache_session_key(&item.source_session_id);
    let mut progress = progress_with_stale_head(&item);
    let mut baseline = item.clone();
    baseline.cache_base_head_etag = Some(stale_head());
    let baseline_wire = serde_json::to_value(request(vec![baseline]).wire_with_head_cas()).unwrap();

    let (result, wire) = cycle(&mut progress, &item, 1_000, |item| {
        accepted(item, &"2".repeat(64))
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    assert_eq!(wire, baseline_wire, "no answer fields on a healthy upload");
    for field in [
        "conflict_head_challenge",
        "rescan_from_revision_hash",
        "forced_full_rescan",
    ] {
        assert!(envelope(&wire).get(field).is_none(), "{field}");
    }
    assert_eq!(progress.accepted_cache_heads[&key], "2".repeat(64));
    assert!(progress.head_conflict_challenges.is_empty());

    // A body whose cache patch was withheld still declares head CAS through
    // its saved base, so it answers an owed challenge too.
    progress.head_conflict_challenges.insert(
        key.clone(),
        HeadConflictChallenge {
            challenge: challenge(0xc),
            stale_revision_v2_hash: revision_v2(&item),
            answer_attempts: 0,
            last_answer_unix: 0,
        },
    );
    let reserved = identity_cache_wire_reserve(&item, &progress, false);
    let mut projected = item.clone();
    prepare_snapshot_cache_for_upload(&mut projected, &progress, true);
    attach_head_conflict_answers(
        std::slice::from_mut(&mut projected),
        &progress,
        u64::MAX,
        |_| false,
    );
    assert!(projected.cache_conflict_answer.is_some());
    assert_eq!(
        crate::snapshots::claude_request_identity::item_bytes(&item) + reserved,
        crate::snapshots::claude_request_identity::item_bytes(&projected),
        "preflight reserves the complete challenge framing"
    );
    // The budget covers the largest policy framing plus the admission headroom.
    let largest = SnapshotUploadPolicy {
        session_titles_enabled: false,
        workspace_labels_enabled: false,
        ..SnapshotUploadPolicy::default()
    };
    assert_eq!(
        crate::snapshots::claude_request_identity::item_bytes(&projected),
        crate::snapshots::snapshot_item_wire_size(SnapshotSource::ClaudeCode, &projected, largest)
            + 134
    );
    let mut no_answer = projected.clone();
    no_answer.cache_conflict_answer = None;
    assert!(
        crate::snapshots::claude_request_identity::item_bytes(&projected)
            > crate::snapshots::claude_request_identity::item_bytes(&no_answer)
    );
    let record = progress.head_conflict_challenges.get_mut(&key).unwrap();
    record.answer_attempts = 1;
    record.last_answer_unix = current_unix_seconds();
    assert_eq!(
        identity_cache_wire_reserve(&item, &progress, false),
        reserved,
        "pacing-boundary crossing cannot evade admission reserve"
    );
    let mut withheld = vec![item.clone()];
    withheld[0].cache_base_head_etag = Some("2".repeat(64));
    withheld[0].cache_observations = None;
    withheld[0].cache_observations_state = None;
    assert_eq!(
        attach_head_conflict_answers(&mut withheld, &progress, 1_000, |_| true),
        1
    );
    assert!(withheld[0].cache_conflict_answer.is_some());
    assert!(crate::snapshot_client::declares_head_cas(&withheld[0]));
    let mut no_base = vec![item.clone()];
    no_base[0].cache_base_head_etag = None;
    assert_eq!(
        attach_head_conflict_answers(&mut no_base, &progress, 1_000, |_| true),
        0
    );
    assert!(no_base[0].cache_conflict_answer.is_none());
    progress
        .head_conflict_challenges
        .get_mut(&key)
        .unwrap()
        .answer_attempts = 0;
    let saved = progress.head_conflict_challenges.clone();
    let (foreign, _) = cycle(&mut progress, &item, 1_000, |item| {
        let mut response = conflict(item, &challenge(0xe));
        response.conflict_entities[0].source_session_id = "synthetic-foreign".into();
        response
    });
    assert!(foreign.is_err());
    assert_eq!(progress.head_conflict_challenges, saved);
    progress.head_conflict_challenges.clear();

    // A conflict without a challenge or a bound request body records nothing.
    let mut unbound = item.clone();
    unbound.cache_base_head_etag = Some("2".repeat(64));
    let mut response = conflict(&unbound, &challenge(0xc));
    response.conflict_rescans.clear();
    let mut accepted_count = 0;
    progress
        .active_quarantine_retries
        .insert(item.snapshot_fingerprint.clone());
    upload_resumable_batches_with_body_witness(
        &[unbound],
        SCOPE,
        &mut progress,
        &mut accepted_count,
        |item| item.snapshot_fingerprint.as_str(),
        snapshot_upload_body_witness,
        |_| Ok(response.clone()),
        |_| Ok(()),
    )
    .unwrap();
    assert!(progress.head_conflict_challenges.is_empty());
}

#[test]
fn released_0205_rewrite_preserves_money_ledgers_and_drops_only_recovery_metadata() {
    let item = item();
    let key = cache_session_key(&item.source_session_id);
    let mut progress = progress_with_stale_head(&item);
    let _ = cycle(&mut progress, &item, 1_000, |item| {
        conflict(item, &challenge(0xc))
    });
    progress.record_body(&"b".repeat(64), &"c".repeat(64));
    progress.quarantine_permanent_body(&"d".repeat(64), &"e".repeat(64), "body_exceeds_max_bytes");
    progress
        .accepted_identity_buckets
        .bind_test_key(Some([0x42; 32]));
    let identity = serde_json::json!({"source_session_id":"synthetic-compat",
        "provenance":{"collector":crate::snapshots::claude_request_identity::COLLECTOR},
        "request_evidence":[{"identity_basis":"telemetry_login"}],
        "usage_buckets":[{"bucket_start":"2026-09-01T10:00:00Z","model_usage":[{
            "model":"claude-synthetic","evidence_ref":0,"account_identifier_hash":"a".repeat(64),
            "input_tokens":10,"cost_usd":"1.00"}]}]});
    progress.accepted_identity_buckets.record(&identity);
    assert!(!progress.accepted_identity_buckets.is_empty());
    let bytes = serde_json::to_vec(&progress).unwrap();
    let old: head_conflict_released_progress_fixture::SnapshotUploadProgress =
        serde_json::from_slice(&bytes).unwrap();
    let rewritten = serde_json::to_vec(&old).unwrap();
    let rewritten_value: Value = serde_json::from_slice(&rewritten).unwrap();
    assert!(rewritten_value.get("head_conflict_challenges").is_none());
    let mut known: Value = serde_json::from_slice(&bytes).unwrap();
    known
        .as_object_mut()
        .unwrap()
        .remove("head_conflict_challenges");
    assert_eq!(
        rewritten_value, known,
        "released codec preserves every known durable field"
    );
    // The released writer's ledger becomes the route's rows. Enter the real
    // load boundary before executing another cycle: runtime quarantine
    // witnesses are intentionally absent from every serde codec.
    let root = crate::test_scratch::ScratchDir::canonical("head-conflict-downgrade");
    let path = snapshot_upload_progress_path(&root.join("index.json"));
    let mut released: SnapshotUploadProgress = serde_json::from_slice(&rewritten).unwrap();
    released.active_quarantine_witness = Some(snapshot_quarantine_witness(SnapshotSource::Codex));
    released
        .accepted_identity_buckets
        .bind_test_key(Some([0x42; 32]));
    released.save_fixture(&path).unwrap();
    let mut upgraded = SnapshotUploadProgress::load_fixture(
        &path,
        &progress.destination_namespace_hash,
        snapshot_quarantine_witness(SnapshotSource::Codex),
    )
    .unwrap();
    upgraded
        .accepted_identity_buckets
        .bind_test_key(Some([0x42; 32]));
    upgraded.load_identity(["synthetic-compat"]).unwrap();
    // A hint read back from its row carries that row's digest; the compared
    // value is the hint itself.
    upgraded.accepted_identity_buckets.forget_stored_for_test();
    assert!(
        upgraded.head_conflict_challenges.is_empty(),
        "pacing continuity is deliberately lost"
    );
    assert_eq!(
        upgraded.accepted_identity_buckets,
        progress.accepted_identity_buckets
    );
    assert_eq!(
        upgraded.accepted_body_witnesses,
        progress.accepted_body_witnesses
    );
    assert_eq!(upgraded.permanent_rejections, progress.permanent_rejections);
    assert_eq!(
        upgraded.quarantined_fingerprints,
        progress.quarantined_fingerprints
    );
    assert_eq!(upgraded.accepted_cache_heads, progress.accepted_cache_heads);
    let _ = cycle(&mut upgraded, &item, 1_001, |item| {
        conflict(item, &challenge(0xd))
    });
    assert_eq!(upgraded.head_conflict_challenges[&key].answer_attempts, 0);
    assert_eq!(
        upgraded.head_conflict_challenges[&key].challenge,
        challenge(0xd)
    );

    // A record persisted with the retired refused-entity field still decodes.
    let mut retired: Value = serde_json::from_slice(&bytes).unwrap();
    retired["head_conflict_challenges"][&key]["snapshot_fingerprint"] = Value::from("8".repeat(64));
    let decoded: SnapshotUploadProgress = serde_json::from_value(retired).unwrap();
    assert_eq!(
        decoded.head_conflict_challenges,
        progress.head_conflict_challenges
    );
}

/// The cycle's upload-context activation, on a copy of the ledger: whether
/// the scan index then holds the session as owing an answer (its files read
/// a native Full, never a Tail re-fold).
pub(super) fn mirrored(progress: &SnapshotUploadProgress, key: &str) -> bool {
    let mut index = ScanIndex::default();
    activate_source_upload_context(
        SnapshotSource::Codex,
        "a".repeat(64),
        &mut index,
        &mut progress.clone(),
    );
    index.head_conflict_owed(key)
}

/// The server's conditions on a POSTed envelope: `forced_full_rescan` is set
/// exactly when `conflict_head_challenge` is, and then with the refused and
/// current revision hashes, under the head-CAS contract and with no base.
fn assert_rescan_claim(wire: &Value, answered: bool) {
    let envelope = envelope(wire);
    assert_eq!(envelope.get("forced_full_rescan").is_some(), answered);
    assert_eq!(envelope.get("conflict_head_challenge").is_some(), answered);
    if answered {
        assert_eq!(envelope["forced_full_rescan"], true);
        assert!(envelope["rescan_from_revision_hash"].is_string());
        assert!(envelope["revision_v2_hash"].is_string());
        assert!(wire["head_cas_contract"].is_string(), "enforced head CAS");
        assert!(envelope.get("base_head_etag").is_none(), "no expected head");
    }
}

/// [money] On the POSTed envelope: only the upload of a session that
/// owes an answer carries the rescan claim, and that session is mirrored
/// into the scan index, so the body was read by a native Full. Before the
/// conflict and after the answer the session is not mirrored, so its files
/// may re-fold, and none of those uploads carries `forced_full_rescan`.
#[test]
fn only_a_conflict_owed_native_full_carries_the_rescan_claim() {
    let item = item();
    let key = cache_session_key(&item.source_session_id);
    let mut progress = progress_with_stale_head(&item);
    assert!(!mirrored(&progress, &key), "healthy: may re-fold");

    let (_, refused) = cycle(&mut progress, &item, 1_000, |item| {
        conflict(item, &challenge(0xc))
    });
    assert_rescan_claim(&refused, false);
    assert!(mirrored(&progress, &key), "owed: native Full");

    let (result, answer) = cycle(&mut progress, &item, 1_001, |item| {
        accepted(item, &"2".repeat(64))
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    assert_rescan_claim(&answer, true);
    assert_eq!(envelope(&answer)["conflict_head_challenge"], challenge(0xc));
    assert_eq!(
        envelope(&answer)["rescan_from_revision_hash"],
        revision_v2(&item)
    );

    assert!(!mirrored(&progress, &key), "answered: may re-fold again");
    let (result, later) = cycle(&mut progress, &item, 1_002, |item| {
        accepted(item, &"3".repeat(64))
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    assert_rescan_claim(&later, false);
}

/// A stale answer refused with a FRESH challenge: the daemon records the
/// fresh challenge from that refusal, the session stays mirrored (its next
/// read is a native Full), and exactly one later upload carries the fresh
/// answer: not two, and never a re-fold's.
#[test]
#[serial_test::serial(client_report)]
fn a_stale_refusal_is_answered_by_exactly_one_native_full() {
    let item = item();
    let key = cache_session_key(&item.source_session_id);
    let mut progress = progress_with_stale_head(&item);
    let _ = cycle(&mut progress, &item, 1_000, |item| {
        conflict(item, &challenge(0xa))
    });
    let (result, stale) = cycle(&mut progress, &item, 1_001, |item| {
        conflict(item, &challenge(0xb))
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::deferred(1, 1));
    assert_eq!(envelope(&stale)["conflict_head_challenge"], challenge(0xa));
    assert_eq!(
        progress.head_conflict_challenges[&key].challenge,
        challenge(0xb)
    );
    assert!(mirrored(&progress, &key));
    assert!(
        progress.quarantined_fingerprints[&item.snapshot_fingerprint].retry_after_unix_seconds
            <= current_unix_seconds(),
        "the fresh answer is due at once"
    );

    let mut fresh_answers = 0;
    for (at, head) in [(1_002, "2"), (1_003, "3"), (1_004, "4")] {
        let owed = mirrored(&progress, &key);
        let (result, wire) = cycle(&mut progress, &item, at, |item| {
            accepted(item, &head.repeat(64))
        });
        assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
        let answered = envelope(&wire)["conflict_head_challenge"] == challenge(0xb);
        assert_rescan_claim(&wire, answered);
        assert!(!answered || owed, "an answer rides only a mirrored Full");
        fresh_answers += usize::from(answered);
    }
    assert_eq!(fresh_answers, 1);
    assert!(!mirrored(&progress, &key));
}

/// The mirror is runtime-only: a restart reloads the open challenge from
/// the persisted ledger, and the first activation after it mirrors the
/// session again; the scan index itself never stores it. A challenge whose
/// session holds no saved base can never carry an answer: it is not
/// mirrored before or after the restart, so its files may re-fold. A
/// same-account re-login (A→B→C) before the restart changes nothing: the
/// conflict is still owed, its answer rides the one counted native Full and
/// settles it.
#[test]
fn a_restart_mirrors_the_persisted_challenge_again() {
    let item = item();
    let key = cache_session_key(&item.source_session_id);
    let mut progress = progress_with_stale_head(&item);
    let _ = cycle(&mut progress, &item, 1_000, |item| {
        conflict(item, &challenge(0xc))
    });
    let baseless = cache_session_key("synthetic-baseless-session");
    progress.head_conflict_challenges.insert(
        baseless.clone(),
        HeadConflictChallenge {
            challenge: challenge(0xd),
            stale_revision_v2_hash: "d".repeat(64),
            answer_attempts: 0,
            last_answer_unix: 0,
        },
    );
    assert!(!progress.accepted_cache_heads.contains_key(&baseless));
    let root = crate::test_scratch::ScratchDir::canonical("head-conflict-mirror-restart");
    let index_path = root.join("scan-index.json");
    let progress_path = snapshot_upload_progress_path(&index_path);
    progress.generation = 0;
    progress.rows = None;
    progress.save_fixture(&progress_path).unwrap();
    let mut index = ScanIndex::default();
    activate_source_upload_context(
        SnapshotSource::Codex,
        "a".repeat(64),
        &mut index,
        &mut progress,
    );
    assert!(index.head_conflict_owed(&key));
    assert!(!index.head_conflict_owed(&baseless), "no base: re-folds");
    index.save_fixture(&index_path).unwrap();

    let namespace = crate::snapshot_sync::relogin_namespace(&"a".repeat(64), 2);
    let mut restarted = SnapshotUploadProgress::load_fixture(
        &progress_path,
        &namespace,
        snapshot_quarantine_witness(SnapshotSource::Codex),
    )
    .unwrap();
    let mut index = ScanIndex::load(&index_path).unwrap();
    assert!(!index.head_conflict_owed(&key), "never persisted");
    activate_source_upload_context(
        SnapshotSource::Codex,
        "a".repeat(64),
        &mut index,
        &mut restarted,
    );
    assert!(index.head_conflict_owed(&key));
    assert!(restarted.head_conflict_challenges.contains_key(&baseless));
    assert!(!index.head_conflict_owed(&baseless), "no base: re-folds");
    let mut answers = 0;
    for (at, head) in [(1_001, "2"), (1_002, "3"), (1_003, "4")] {
        let owed = mirrored(&restarted, &key);
        let server = |item: &SnapshotItem| accepted(item, &head.repeat(64));
        let (result, wire) = cycle(&mut restarted, &item, at, server);
        assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
        let answered = envelope(&wire)["conflict_head_challenge"] == challenge(0xc);
        assert_rescan_claim(&wire, answered);
        assert!(!answered || owed, "an answer rides only a mirrored Full");
        answers += usize::from(answered);
    }
    assert_eq!(answers, 1);
    assert!(!mirrored(&restarted, &key), "settled");
    assert_eq!(restarted.accepted_cache_heads[&key], "4".repeat(64));
}

/// `cycle` with the cache full replacement negotiated and the session's
/// native Full owed, as the main pass passes them to the answer owner.
fn replacing_cycle(
    progress: &mut SnapshotUploadProgress,
    item: &SnapshotItem,
    now: u64,
    server: impl Fn(&SnapshotItem) -> Result<SnapshotBatchResponse>,
) -> (Result<ResumableUploadResult>, Value) {
    progress
        .active_quarantine_retries
        .insert(item.snapshot_fingerprint.clone());
    let (result, mut wires) = selected_page(
        progress,
        std::slice::from_ref(item),
        now,
        |_| 0,
        |_| true,
        |request, _| server(request.snapshots[0]),
        true,
    );
    progress.active_quarantine_retries.clear();
    (result, wires.pop().unwrap_or(Value::Null))
}

fn marker(wire: &Value) -> Option<&Value> {
    wire["snapshots"][0]["cache_observations"].get("full_replacement")
}

fn owed(item: &SnapshotItem) -> SnapshotUploadProgress {
    let mut progress = progress_with_stale_head(item);
    let _ = cycle(&mut progress, item, 1_000, |item| {
        conflict(item, &challenge(0xc))
    });
    assert!(progress.accepted_cache_states.is_empty(), "A is empty");
    progress
}

fn hint(extra: Value) -> crate::snapshot_client::ActivityHintResponse {
    let mut hint = serde_json::json!({"source":"codex","server_time":"2026-11-06T00:00:00Z",
        "last_data_at":null,"record_count_15m":0,"record_count_24h":0,
        "local_usage_reconciliation_enabled":true,"backfill_window_days":30,
        "recommended_scan_after":"2026-11-06T00:05:00Z"});
    hint.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    crate::snapshot_client::decode_activity_hint(hint).unwrap()
}

/// [behaviour] Both exact contracts negotiate; either alone, an unknown
/// token or Pi (no base cache contract) does not.
#[test]
fn full_replacement_needs_both_contracts_and_never_pi() {
    let cache =
        serde_json::json!({"session_cache_observations_contract":"session_cache_observations:v1"});
    let both = serde_json::json!({"session_cache_observations_contract":"session_cache_observations:v1",
        "cache_full_replacement_contract":"cache_full_replacement:v1"});
    let only = serde_json::json!({"cache_full_replacement_contract":"cache_full_replacement:v1"});
    let unknown = serde_json::json!({"session_cache_observations_contract":"session_cache_observations:v1",
        "cache_full_replacement_contract":"cache_full_replacement:v2"});
    for source in [SnapshotSource::ClaudeCode, SnapshotSource::Codex] {
        assert!(cache_full_replacement_negotiated(
            source,
            &hint(both.clone())
        ));
        for off in [&cache, &only, &unknown] {
            assert!(!cache_full_replacement_negotiated(
                source,
                &hint(off.clone())
            ));
        }
    }
    assert!(!cache_full_replacement_negotiated(
        SnapshotSource::Pi,
        &hint(both)
    ));
}

/// [regress][money] The observed class: an owed answer with no local cache
/// state. The marked answer is the unmarked one plus the marker; the witness,
/// fingerprint and envelope are unchanged; the exact ACK records the cache
/// state from empty; a restored checkpoint settles nothing twice.
#[test]
fn negotiated_answer_without_cache_state_marks_a_full_replacement() {
    let item = item();
    let key = cache_session_key(&item.source_session_id);
    let head = "2".repeat(64);

    let mut control = owed(&item);
    let (result, unmarked) = cycle(&mut control, &item, 1_001, |item| accepted(item, &head));
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    assert!(marker(&unmarked).is_none(), "unnegotiated: no marker");
    // Unnegotiated bytes are today's: the answer alone, attached by hand.
    let mut today = item.clone();
    today.cache_base_head_etag = Some(stale_head());
    today.cache_conflict_answer = Some((challenge(0xc), revision_v2(&item)));
    let today = serde_json::to_value(request(vec![today]).wire_with_head_cas()).unwrap();
    let bytes = serde_json::to_vec(&unmarked).unwrap();
    assert_eq!(bytes, serde_json::to_vec(&today).unwrap());
    assert!(!String::from_utf8(bytes)
        .unwrap()
        .contains("full_replacement"));

    let mut progress = owed(&item);
    let (result, marked) = replacing_cycle(&mut progress, &item, 1_001, |sent| {
        assert!(sent.cache_observations.as_ref().unwrap().full_replacement);
        assert_eq!(
            snapshot_upload_body_witness(sent),
            snapshot_upload_body_witness(&item),
            "transport-only marker"
        );
        Ok(accepted(sent, &head))
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    assert_eq!(marker(&marked), Some(&Value::Bool(true)));
    assert_eq!(envelope(&marked)["forced_full_rescan"], true);
    assert_eq!(envelope(&marked)["conflict_head_challenge"], challenge(0xc));
    let mut stripped = marked.clone();
    stripped["snapshots"][0]["cache_observations"]
        .as_object_mut()
        .unwrap()
        .remove("full_replacement");
    assert_eq!(
        stripped, unmarked,
        "cache bytes unchanged apart from the marker"
    );

    let from_empty =
        crate::snapshots::cache_state_from_patch(None, item.cache_observations.as_ref().unwrap())
            .unwrap();
    assert_eq!(progress.accepted_cache_states[&key], from_empty);
    assert_eq!(
        progress.accepted_cache_states,
        control.accepted_cache_states
    );
    assert_eq!(
        progress.accepted_body_witnesses,
        control.accepted_body_witnesses
    );
    assert_eq!(progress.accepted_cache_heads[&key], head);
    assert!(progress.head_conflict_challenges.is_empty());

    // Checkpoint restore: the settled session owes nothing and a later
    // ordinary upload is never marked and records the same state once.
    let root = crate::test_scratch::ScratchDir::canonical("cache-replacement-restore");
    let path = snapshot_upload_progress_path(&root.join("index.json"));
    progress.generation = 0;
    progress.rows = None;
    progress.save_fixture(&path).unwrap();
    let mut restored = SnapshotUploadProgress::load_fixture(
        &path,
        &"a".repeat(64),
        snapshot_quarantine_witness(SnapshotSource::Codex),
    )
    .unwrap();
    assert_eq!(
        restored.accepted_cache_states,
        progress.accepted_cache_states
    );
    let mut revised = item.clone();
    revised.avg_duration_ms = Some(revised.avg_duration_ms.unwrap_or_default() + 1);
    revised.snapshot_fingerprint =
        crate::snapshots::snapshot_fingerprint(SnapshotSource::Codex, &revised);
    let (result, ordinary) = replacing_cycle(&mut restored, &revised, 1_002, |sent| {
        Ok(accepted(sent, &"3".repeat(64)))
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    assert!(marker(&ordinary).is_none(), "ordinary upload never marked");
    assert!(envelope(&ordinary).get("conflict_head_challenge").is_none());
    assert_eq!(restored.accepted_cache_states[&key], from_empty);
    assert_eq!(restored.accepted_cache_states.len(), 1);
}

/// [behaviour] Only an owed answer with no local cache state that fits the
/// patch bound is marked; every other body keeps today's unmarked wire.
#[test]
fn full_replacement_marks_only_the_owed_empty_state_answer() {
    let item = item();
    let key = cache_session_key(&item.source_session_id);
    let progress = owed(&item);
    let attach = |progress: &SnapshotUploadProgress, item: &SnapshotItem, owed: bool| {
        let mut sent = vec![item.clone()];
        sent[0].cache_base_head_etag = Some(stale_head());
        attach_head_conflict_answers(&mut sent, progress, 1_001, |_| owed);
        sent.remove(0)
    };
    let marked = |item: &SnapshotItem| item.cache_observations.as_ref().unwrap().full_replacement;
    assert!(marked(&attach(&progress, &item, true)));
    // Not owed (no real native Full this pass, or not negotiated): unmarked.
    let unowed = attach(&progress, &item, false);
    assert!(unowed.cache_conflict_answer.is_some() && !marked(&unowed));
    // A present: the answer stays unmarked, as today.
    let mut present = progress.clone();
    present.accepted_cache_states.insert(
        key.clone(),
        serde_json::json!({"schema_version":1,"observations":[],"coverage":"complete","omitted_observation_count":null}),
    );
    let kept = attach(&present, &item, true);
    assert!(kept.cache_conflict_answer.is_some() && !marked(&kept));
    // No challenge: an ordinary upload is never marked.
    let mut healthy = progress.clone();
    healthy.head_conflict_challenges.clear();
    let plain = attach(&healthy, &item, true);
    assert!(plain.cache_conflict_answer.is_none() && !marked(&plain));
    // A re-attach resets a marker together with its answer.
    let mut again = vec![attach(&progress, &item, true)];
    attach_head_conflict_answers(&mut again, &healthy, 1_001, |_| true);
    assert!(again[0].cache_conflict_answer.is_none() && !marked(&again[0]));

    // Byte-limit edge: a patch one byte under the bound cannot carry the
    // marker, so the answer stays unmarked rather than 422 the batch.
    let mut edge = item.clone();
    let patch = edge.cache_observations.as_mut().unwrap();
    let size = |patch: &crate::snapshots::cache_observations::CacheObservations| {
        crate::canonical_json::canonicalize(&serde_json::to_value(patch).unwrap())
            .unwrap()
            .len()
    };
    let pad = crate::snapshots::cache_observations::MAX_PATCH_BYTES - size(&*patch) - 1;
    let crate::snapshots::cache_observations::Operation::Upsert { observation } =
        &mut patch.operations[0]
    else {
        panic!("fixture carries an upsert");
    };
    observation.detector_version.push_str(&"x".repeat(pad));
    assert!(patch.validate());
    let at_edge = attach(&progress, &edge, true);
    assert!(at_edge.cache_conflict_answer.is_some() && !marked(&at_edge));
    assert!(at_edge.cache_observations.as_ref().unwrap().validate());

    // The admission reserve counts the marker framing (Claude preflight).
    let mut reserving = progress.clone();
    reserving
        .accepted_cache_heads
        .insert(key.clone(), stale_head());
    let reserved = identity_cache_wire_reserve(&item, &reserving, true);
    let mut projected = item.clone();
    prepare_snapshot_cache_for_upload(&mut projected, &reserving, true);
    attach_head_conflict_answers(
        std::slice::from_mut(&mut projected),
        &reserving,
        u64::MAX,
        |_| true,
    );
    assert!(marked(&projected));
    assert_eq!(
        crate::snapshots::claude_request_identity::item_bytes(&item) + reserved,
        crate::snapshots::claude_request_identity::item_bytes(&projected)
    );
    assert!(reserved > identity_cache_wire_reserve(&item, &reserving, false));
}

/// [money] A refused, stale or mismatched ACK of a marked answer earns no
/// replacement credit. A committed write whose response was lost keeps its
/// debt; the replay records only on the exact stored unchanged proof.
#[test]
fn marked_answer_records_only_on_an_exact_stored_ack() {
    let item = item();
    let key = cache_session_key(&item.source_session_id);
    let head = "2".repeat(64);

    let mut stale = owed(&item);
    let (_, wire) = replacing_cycle(&mut stale, &item, 1_001, |sent| {
        Ok(conflict(sent, &challenge(0xd)))
    });
    assert_eq!(marker(&wire), Some(&Value::Bool(true)));
    assert!(stale.accepted_cache_states.is_empty());
    assert_eq!(stale.accepted_cache_heads[&key], stale_head());
    assert_eq!(
        stale.head_conflict_challenges[&key].challenge,
        challenge(0xd)
    );

    let mut mismatched = owed(&item);
    let _ = replacing_cycle(&mut mismatched, &item, 1_001, |sent| {
        let mut ack = accepted(sent, &head);
        ack.accepted_entities[0].body_witness_digest = Some("0".repeat(64));
        Ok(ack)
    });
    assert!(mismatched.accepted_cache_states.is_empty());
    assert!(mismatched.accepted_body_witnesses.is_empty());

    let mut basis = owed(&item);
    let _ = replacing_cycle(&mut basis, &item, 1_001, |sent| {
        let mut ack = accepted(sent, &head);
        let mut entity = ack.accepted_entities.pop().unwrap();
        entity.unchanged_basis = Some("usage_identical".into());
        ack.unchanged_entities.push(entity);
        Ok(ack)
    });
    assert!(basis.accepted_cache_states.is_empty());
    assert!(basis.accepted_body_witnesses.is_empty());

    // The server committed the replacement but the response was lost.
    let mut lost = owed(&item);
    let (result, wire) = replacing_cycle(&mut lost, &item, 1_001, |_| {
        Err(anyhow!("synthetic lost response"))
    });
    assert!(result.is_err());
    assert_eq!(marker(&wire), Some(&Value::Bool(true)));
    assert!(lost.accepted_cache_states.is_empty(), "debt remains");
    assert!(lost.accepted_body_witnesses.is_empty());
    assert_eq!(
        lost.head_conflict_challenges[&key].challenge,
        challenge(0xc)
    );
    // The replay meets the stored head: exact unchanged proof, then record.
    let (result, replay) = replacing_cycle(&mut lost, &item, 1_002, |sent| {
        let mut ack = accepted(sent, &head);
        let entity = ack.accepted_entities.pop().unwrap();
        ack.unchanged_entities.push(entity);
        Ok(ack)
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    assert_eq!(marker(&replay), Some(&Value::Bool(true)));
    assert_eq!(
        lost.accepted_cache_states[&key],
        crate::snapshots::cache_state_from_patch(None, item.cache_observations.as_ref().unwrap())
            .unwrap()
    );
    assert_eq!(
        lost.accepted_body_witnesses[&item.snapshot_fingerprint],
        snapshot_upload_body_witness(&item)
    );
}

fn stray_cache_event() -> String {
    format!("cache:{}", "d".repeat(64))
}

/// `state` with one more accepted row, a copy of the fixture's first row
/// under a new event id and on a request this daemon never read: a row a
/// server can hold that this daemon never learned.
pub(crate) fn with_stray_cache_row(state: &Value) -> Value {
    let fixture = item().cache_observations_state.unwrap();
    let mut stray = fixture["observations"][0].clone();
    assert!(stray.is_object(), "fixture state holds a cache row");
    stray["event_id"] = Value::from(stray_cache_event());
    stray["affected_request_ref"] = Value::from("synthetic-server-only-request");
    let mut state = state.clone();
    let rows = state["observations"].as_array_mut().unwrap();
    rows.push(stray);
    rows.sort_by(|a, b| a["event_id"].as_str().cmp(&b["event_id"].as_str()));
    state
}

/// A server that completes each cache patch onto its stored state, as the
/// receiver does, stores that state even when the daemon later refuses the
/// ACK, and hashes the ACK witness over it. When `echo` is set and the request
/// asks for `cache_state_ack:v1`, a completed state that differs from the
/// patch applied to an empty state rides the ref.
fn storing_server(
    stored: &std::cell::RefCell<Value>,
    echo: bool,
    request: &SnapshotBatchRequest<impl std::borrow::Borrow<SnapshotItem>>,
    wire: &Value,
) -> Result<SnapshotBatchResponse> {
    let item = request.items().next().unwrap();
    let patch = item.cache_observations.as_ref().unwrap();
    let prior = stored.borrow().clone();
    let completed = crate::snapshots::cache_state_from_patch(Some(&prior), patch).unwrap();
    let from_empty = crate::snapshots::cache_state_from_patch(None, patch).unwrap();
    let mut hashed = item.clone();
    hashed.cache_observations_state = Some(completed.clone());
    let version = crate::snapshot_client::snapshot_ack_body_witness_version(item).unwrap();
    let mut entity = serde_json::json!({
        "source_session_id": item.source_session_id,
        "snapshot_fingerprint": item.snapshot_fingerprint,
        "occurrence_count": 1,
        "body_witness_version": version,
        "body_witness_digest": snapshot_upload_body_witness(&hashed),
        "head_etag": "2".repeat(64),
    });
    if echo && wire["cache_state_ack_contract"] == "cache_state_ack:v1" && completed != from_empty {
        entity["cache_observations_state"] = completed.clone();
    }
    *stored.borrow_mut() = completed;
    Ok(serde_json::from_value(serde_json::json!({
        "accepted": 1, "sessions_reconciled": 1, "session_ids": [],
        "disabled": false, "disabled_reason": null,
        "entity_ack_contract": crate::snapshots::SNAPSHOT_ENTITY_ACK_CONTRACT,
        "accepted_entities": [entity],
    }))?)
}

/// [money] `cache_state_ack:v1` on the stored-state divergence: the server's
/// stored cache state holds a row this daemon never learned (it stored earlier
/// bodies whose ACKs the daemon refused), so the daemon's completed state, and
/// with it the body witness, differs from the server's. An old server sends
/// no echo and the body is refused as before. An echoing server settles it:
/// the ledger adopts the echoed state, an unchanged body then posts nothing,
/// including after a restart. The next changed body keeps the server-only
/// row (a complete patch retracts only rows on requests it read; a partial
/// one retracts nothing), so the stored rows never shrink. The stored bodies
/// carry the same usage and account fields on every arm.
#[test]
fn echoed_cache_state_settles_a_stored_state_divergence_and_converges() {
    let raw = item();
    assert_eq!(
        raw.cache_observations.as_ref().unwrap().coverage,
        "complete"
    );
    let key = cache_session_key(&raw.source_session_id);
    let mut progress = progress_with_stale_head(&raw);
    let local =
        crate::snapshots::cache_state_from_patch(None, raw.cache_observations.as_ref().unwrap())
            .unwrap();
    progress
        .accepted_cache_states
        .insert(key.clone(), local.clone());
    let server_state = with_stray_cache_row(&local);
    let stored = std::cell::RefCell::new(server_state.clone());
    let project = |progress: &SnapshotUploadProgress, item: &SnapshotItem| {
        let mut sent = item.clone();
        prepare_snapshot_cache_for_upload(&mut sent, progress, true);
        sent
    };
    let refusals = || {
        crate::snapshot_client::BODY_WITNESS_REFUSALS
            .with(|lines| std::mem::take(&mut *lines.borrow_mut()))
    };
    let usage = |wire: &Value| {
        let mut body = wire["snapshots"][0].clone();
        let body = body.as_object_mut().unwrap();
        for field in [
            "semantic_envelope",
            "cache_observations",
            "snapshot_fingerprint",
        ] {
            body.remove(field);
        }
        Value::Object(body.clone())
    };

    // An old server: the request asks for the echo, none comes, and the ACK
    // is refused exactly as before. The server stored the body anyway.
    let sent = project(&progress, &raw);
    assert_eq!(sent.cache_observations_state.as_ref(), Some(&local));
    let (result, wires) = cycle_with_transport(
        &mut progress,
        std::slice::from_ref(&sent),
        1_000,
        |_| 0,
        |_| true,
        |request, wire| storing_server(&stored, false, request, wire),
    );
    assert_eq!(result.unwrap(), ResumableUploadResult::deferred(1, 0));
    assert_eq!(wires[0]["cache_state_ack_contract"], "cache_state_ack:v1");
    let old_server_usage = usage(&wires[0]);
    let refused = refusals();
    assert_eq!(refused.len(), 1);
    assert!(refused[0].contains("reason=digest_mismatch class=accepted "));
    assert!(progress.accepted_body_witnesses.is_empty());
    assert_eq!(progress.accepted_cache_states[&key], local);
    assert_eq!(progress.accepted_cache_heads[&key], stale_head());
    assert_eq!(*stored.borrow(), server_state);

    // An echoing server: the echo reproduces its digest, so the body settles
    // and the ledger holds the server's stored state, stray row included.
    let (result, wires) = cycle_with_transport(
        &mut progress,
        std::slice::from_ref(&sent),
        1_001,
        |_| 0,
        |_| true,
        |request, wire| storing_server(&stored, true, request, wire),
    );
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    assert!(refusals().is_empty());
    assert_eq!(usage(&wires[0]), old_server_usage, "usage and accounts");
    assert_eq!(progress.accepted_cache_states[&key], server_state);
    assert_eq!(progress.accepted_cache_heads[&key], "2".repeat(64));
    let mut settled = sent.clone();
    settled.cache_observations_state = Some(server_state.clone());
    let settled = snapshot_upload_body_witness(&settled);
    assert_eq!(
        progress.accepted_body_witnesses[&sent.snapshot_fingerprint],
        settled
    );

    // Quiet, and quiet after a restart: the re-projected body has the
    // settled witness, so nothing is posted.
    let root = crate::test_scratch::ScratchDir::canonical("cache-state-echo-restart");
    let path = snapshot_upload_progress_path(&root.join("index.json"));
    progress.generation = 0;
    progress.rows = None;
    progress.save_fixture(&path).unwrap();
    let mut restored = SnapshotUploadProgress::load_fixture(
        &path,
        &"a".repeat(64),
        snapshot_quarantine_witness(SnapshotSource::Codex),
    )
    .unwrap();
    assert_eq!(restored.accepted_cache_states[&key], server_state);
    let quiet = project(&restored, &raw);
    assert_eq!(snapshot_upload_body_witness(&quiet), settled);
    // No retry lease: the selection a normal pass makes.
    let (result, wires) = selected_page(
        &mut restored,
        std::slice::from_ref(&quiet),
        1_002,
        |_| 0,
        |_| true,
        |_, _| panic!("a settled body is not posted again"),
        false,
    );
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    assert!(wires.is_empty(), "zero bytes");

    // The next changed body keeps the server-only row: no retraction, the
    // prediction matches the server's union, and the stored rows stay.
    let mut grown = raw.clone();
    grown.snapshot_fingerprint = "c".repeat(64);
    let grown = project(&restored, &grown);
    assert_eq!(grown.cache_observations_state.as_ref(), Some(&server_state));
    // A partial local read keeps it too, with an unknown omitted count.
    let mut partial = raw.clone();
    let patch = partial.cache_observations.as_mut().unwrap();
    (patch.coverage, patch.omitted_observation_count) = ("partial".into(), Some(3));
    let partial = project(&restored, &partial)
        .cache_observations_state
        .unwrap();
    assert_eq!(partial["observations"], server_state["observations"]);
    assert!(partial["omitted_observation_count"].is_null());
    let (result, wires) = cycle_with_transport(
        &mut restored,
        std::slice::from_ref(&grown),
        1_003,
        |_| 0,
        |_| true,
        |request, wire| storing_server(&stored, true, request, wire),
    );
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    assert!(refusals().is_empty());
    assert_eq!(usage(&wires[0]), old_server_usage, "usage and accounts");
    assert_eq!(*stored.borrow(), server_state);
    assert_eq!(restored.accepted_cache_states[&key], server_state);
}

/// A validated exact repeat, with or without a head.
fn unchanged(item: &SnapshotItem, head: Option<&str>) -> SnapshotBatchResponse {
    let mut ack = accepted(item, "");
    let mut entity = ack.accepted_entities.pop().unwrap();
    entity.head_etag = head.map(str::to_owned);
    ack.unchanged_entities.push(entity);
    ack
}

/// Owe W1's challenge: its headless patched write conflicted.
fn owe_w1(progress: &mut SnapshotUploadProgress, w1: &SnapshotItem) {
    let (result, _) = cycle(progress, w1, 1_000, |item| conflict(item, &challenge(0xc)));
    assert!(matches!(
        result.unwrap(),
        ResumableUploadResult::Deferred { .. }
    ));
}

/// The stripped W0 probe on one page, CAS on or off, settled by `ack`.
fn w0_page(
    progress: &mut SnapshotUploadProgress,
    w1: &SnapshotItem,
    cas: bool,
    ack: impl Fn(&SnapshotItem) -> SnapshotBatchResponse,
) {
    let (result, wires) = cycle_with_transport(
        progress,
        &[cache_head_probe(w1)],
        2_000,
        |_| 0,
        |_| cas,
        |request, _| Ok(ack(request.snapshots[0])),
    );
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    assert!(wires[0]["snapshots"][0]["cache_observations"].is_null());
}

/// [money] W0_unchanged_cannot_clear_W1: a CAS-off unchanged W0 ACK carries
/// no head, so W1's owed challenge survives it and a restart.
#[test]
fn unchanged_cannot_clear() {
    let w1 = item();
    let key = cache_session_key(&w1.source_session_id);
    let mut progress = super::tests::class_split_tests::fresh_progress();
    owe_w1(&mut progress, &w1);
    let owed = progress.head_conflict_challenges[&key].clone();
    w0_page(&mut progress, &w1, false, |item| unchanged(item, None));
    // `cycle_with_transport` checked the restored ledger equals this one.
    assert_eq!(progress.head_conflict_challenges[&key], owed);
    assert!(!progress.accepted_cache_heads.contains_key(&key));
}

/// [money] headed_W0_is_not_patch_ACK and exact_W1_head_postsave_retires.
/// A CAS-on W0 ACK with a head clears the challenge and seeds the base, but
/// never settles W1's debt. Post-save retirement drains only the exact W1
/// witness with a head; a W0 witness or a missing head keeps it owed.
#[test]
fn headed_is_not_patch_ack_and_only_exact_with_head_retires() {
    let (index, w1) = super::tests::pending_head_index_item();
    let key = cache_session_key(&w1.source_session_id);
    let head = "e".repeat(64);
    let mut progress = super::tests::class_split_tests::fresh_progress();
    owe_w1(&mut progress, &w1);
    progress.record_pending_cache_head(&w1, &cache_head_file_groups(&index), true);
    w0_page(&mut progress, &w1, true, |item| {
        unchanged(item, Some(&head))
    });
    assert!(progress.head_conflict_challenges.is_empty(), "head proof");
    assert_eq!(progress.accepted_cache_heads[&key], head, "the base");
    let mut sent = w1.clone();
    sent.cache_base_head_etag = Some(head.clone());
    let w0 = snapshot_upload_body_witness(&cache_head_probe(&w1));
    let exact = snapshot_upload_body_witness(&sent);
    for (row, witness, headed, retires) in [
        ("headed_W0_is_not_patch_ACK", &w0, true, false),
        ("no_head", &exact, false, false),
        ("exact_W1_head_postsave_retires", &exact, true, true),
    ] {
        let mut ledger = progress.clone();
        ledger.record_body(&w1.snapshot_fingerprint, witness);
        if !headed {
            ledger.accepted_cache_heads.remove(&key);
        }
        ledger.retire_pending_cache_heads(
            &index,
            std::slice::from_ref(&sent),
            &BTreeSet::new(),
            true,
            &ledger.pending_cache_head_file_witnesses(&index),
        );
        assert_eq!(ledger.pending_cache_heads.is_empty(), retires, "{row}");
    }
}

/// [money] source_and_money_equivalence (Codex; Claude is the mixed tagged
/// page in `claude_tail_money_tests`). An adopted Codex W0 takes the head
/// first: probe, CAS repeat, then W1 on its head, zero conflicts, every POST
/// with the full counters, and the same settled body as a cold session. Pi is
/// the negative control: no cache contract, so no patch, probe or CAS.
#[test]
fn source_and_money_equivalence() {
    use super::tests::class_split_tests::{
        assert_no_smaller_body, fresh_progress, probe_stages, HeadStore,
    };
    let w1 = item();
    let session = w1.source_session_id.clone();
    let run = |adopted: bool| {
        let mut store = HeadStore::default();
        if adopted {
            let base = request(vec![cache_head_probe(&w1)]);
            store.post(&base, &serde_json::to_value(&base).unwrap());
        }
        let mut progress = fresh_progress();
        let mut wires = probe_stages(&mut progress, &mut store, std::slice::from_ref(&w1));
        let head = progress.accepted_cache_heads[&cache_session_key(&session)].clone();
        let mut items = vec![w1.clone()];
        assert!(
            apply_bootstrapped_cache_heads("codex", &mut items, &progress)
                .unwrap()
                .is_empty()
        );
        let (result, main) = cycle_with_transport(
            &mut progress,
            &items,
            1_000,
            |_| 1,
            |_| false,
            |request, wire| Ok(store.post(request, wire)),
        );
        assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
        assert_eq!(
            envelope(&main[0])["base_head_etag"],
            head,
            "W1 rides the head"
        );
        assert_no_smaller_body(&main, &w1);
        wires.extend(main);
        (progress.accepted_body_witnesses, store.bodies, wires.len())
    };
    let cold = run(false);
    assert_eq!(
        run(true),
        cold,
        "same settlement and POSTs as a cold session"
    );
    assert_eq!(cold.2, 3, "probe, CAS repeat, W1");

    let mut pi = w1.clone();
    let progress = fresh_progress();
    prepare_snapshot_cache_for_upload(&mut pi, &progress, false);
    assert!(pi.cache_observations.is_none() && pi.cache_base_head_etag.is_none());
    assert_eq!(snapshot_upload_batch_class(&pi), 0, "no CAS");
}
