// `e2` upload path: request-owned families, literal batch errors, retry bytes.
// Included into `snapshot_sync::tests`; uses its helpers.

#[derive(Clone, Serialize)]
pub(super) struct FamilyItem {
    pub(super) fingerprint: String,
    pub(super) session: String,
    payload: String,
    #[serde(skip)]
    pub(super) root: Option<String>,
    /// Main-upload batch class: 0 ordinary, 1 cache-patched, 2 legacy.
    #[serde(skip)]
    pub(super) class: u8,
}

fn family_member(root: &str, agent: Option<usize>, payload: usize) -> FamilyItem {
    let session = match agent {
        Some(agent) => format!("{root}_agent-{agent:03}"),
        None => root.to_owned(),
    };
    FamilyItem {
        fingerprint: format!("{:064x}", fingerprint_seed(&session)),
        session,
        payload: "x".repeat(payload),
        root: Some(root.to_owned()),
        class: 0,
    }
}

pub(super) fn plain_item(ordinal: u64) -> FamilyItem {
    FamilyItem {
        fingerprint: format!("{ordinal:064x}"),
        session: format!("plain-{ordinal}"),
        payload: String::new(),
        root: None,
        class: 0,
    }
}

fn fingerprint_seed(session: &str) -> u128 {
    // Deterministic, order-independent of the session's position: a family's
    // pending order (by fingerprint) must not decide its batch order.
    use sha2::Digest;
    let digest = sha2::Sha256::digest(session.as_bytes());
    u128::from_be_bytes(digest[..16].try_into().unwrap())
}

pub(super) fn family(root: &str, members: usize, payload: usize) -> Vec<FamilyItem> {
    (0..members)
        .map(|n| family_member(root, n.checked_sub(1), payload))
        .collect()
}

pub(super) fn upload_families(
    items: &[FamilyItem],
    progress: &mut SnapshotUploadProgress,
    mut respond: impl FnMut(&[&FamilyItem]) -> Result<crate::snapshot_client::SnapshotBatchResponse>,
) -> (Result<ResumableUploadResult>, Vec<Vec<String>>) {
    let mut batches = Vec::new();
    let mut accepted = 0;
    let result = upload_resumable_batches_with_literal_families(
        items,
        &unique_poison_scope(),
        progress,
        &mut accepted,
        |item| item.fingerprint.as_str(),
        |item| item.fingerprint.clone(),
        |item| Some(item.session.as_str()),
        |item| item.class,
        |item| item.root.as_deref(),
        &mut InplaceRetryBudget::default(),
        |batch| {
            batches.push(batch.iter().map(|item| item.session.clone()).collect());
            respond(batch)
        },
        |_| Ok(()),
    );
    (result, batches)
}

pub(super) fn accept_all(
    batch: &[&FamilyItem],
) -> Result<crate::snapshot_client::SnapshotBatchResponse> {
    Ok(accept_batch_with(batch, |item| item.fingerprint.as_str()))
}

#[test]
fn e2_family_of_49_50_51_bodies_uploads_root_first_and_never_refuses() {
    for members in [49, 50, 51, 120] {
        let items = family("root-a", members, 0);
        let (result, batches) = upload_families(&items, &mut test_upload_progress(), accept_all);
        assert_eq!(
            result.unwrap(),
            ResumableUploadResult::Completed,
            "{members}"
        );
        let sizes = batches.iter().map(Vec::len).collect::<Vec<_>>();
        let expected = match members {
            49 => vec![49],
            50 => vec![50],
            51 => vec![50, 1],
            _ => vec![50, 50, 20],
        };
        assert_eq!(sizes, expected, "{members} bodies");
        assert_eq!(batches[0][0], "root-a", "root first");
        let flat = batches.concat();
        let mut agents = flat[1..].to_vec();
        agents.sort();
        assert_eq!(flat[1..], agents[..], "agents follow in session order");
    }
}

#[test]
fn e2_family_that_fits_stays_whole_beside_plain_bodies() {
    // 30 plain bodies first (fingerprint order), then the 30-body family must
    // not straddle a batch: it moves whole to the next one.
    let mut items = (0..30).map(plain_item).collect::<Vec<_>>();
    items.extend(family("root-b", 30, 0));
    let (result, batches) = upload_families(&items, &mut test_upload_progress(), accept_all);
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    assert_eq!(
        batches.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![30, 30]
    );
    assert!(batches[1]
        .iter()
        .all(|session| session.starts_with("root-b")));
}

#[test]
fn e2_family_byte_boundary_is_one_batch_at_two_mib_and_split_above() {
    let probe = family("root-c", 2, 0);
    let base = probe
        .iter()
        .map(|item| serde_json::to_vec(item).unwrap().len() + 1)
        .sum::<usize>();
    let fill = SNAPSHOT_BATCH_MAX_BYTES - 2 - base;
    let mut exact = probe.clone();
    exact[0].payload = "x".repeat(fill / 2);
    exact[1].payload = "x".repeat(fill - fill / 2);
    let bytes = 2 + exact
        .iter()
        .map(|item| serde_json::to_vec(item).unwrap().len() + 1)
        .sum::<usize>();
    assert_eq!(bytes, SNAPSHOT_BATCH_MAX_BYTES);
    let (result, batches) = upload_families(&exact, &mut test_upload_progress(), accept_all);
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    assert_eq!(batches.len(), 1, "exactly 2 MiB fits one batch");
    let mut over = exact;
    over[1].payload.push('x');
    let (result, batches) = upload_families(&over, &mut test_upload_progress(), accept_all);
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    assert_eq!(
        batches,
        vec![
            vec!["root-c".to_owned()],
            vec!["root-c_agent-000".to_owned()]
        ]
    );
}

/// [behaviour] Items with no literal family pack like the plain packer:
/// fifty per batch, and the upload completes.
#[test]
fn items_without_a_family_pack_fifty_per_batch() {
    let items = (0..120).rev().map(plain_item).collect::<Vec<_>>();
    let (result, batches) = upload_families(&items, &mut test_upload_progress(), accept_all);
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    assert_eq!(
        batches.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![50, 50, 20]
    );
}

#[test]
fn e2_malformed_literal_is_isolated_and_siblings_settle() {
    let items = family("root-d", 3, 0);
    let poison = items[1].fingerprint.clone();
    let mut progress = test_upload_progress();
    let (result, batches) = upload_families(&items, &mut progress, |batch| {
        if let Some(position) = batch.iter().position(|item| item.fingerprint == poison) {
            return Err(anyhow::Error::new(SnapshotBatchPreflightRejected {
                reason: format!("snapshot[{position}] violates the wire contract"),
            }));
        }
        Ok(accept_batch_with(batch, |item| item.fingerprint.as_str()))
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    assert_eq!(batches.len(), 2, "one failed attempt, one sibling retry");
    assert_eq!(batches[1].len(), 2);
    for item in &items {
        assert_eq!(
            progress.accepted_fingerprints.contains(&item.fingerprint),
            item.fingerprint != poison,
        );
    }
    assert!(progress.quarantined_fingerprints.contains_key(&poison));
}

#[test]
fn e2_literal_batch_validation_error_holds_entity_and_settles_siblings() {
    // Validated entity-local locations hold the bad body durably;
    // healthy family members and plain bodies still settle on their own ACKs.
    let mut items = family("root-e", 4, 0);
    items.push(plain_item(7));
    let poison = items[2].fingerprint.clone();
    let mut progress = test_upload_progress();
    let (result, _) = upload_families(&items, &mut progress, |batch| {
        if let Some(index) = batch.iter().position(|item| item.fingerprint == poison) {
            return Err(anyhow::Error::new(BatchRejected::from_response(
                422,
                serde_json::json!({"errors":[{"loc":["body","snapshots",index]}]})
                    .to_string()
                    .as_bytes(),
                batch.len(),
            )));
        }
        Ok(accept_batch_with(batch, |item| item.fingerprint.as_str()))
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::deferred(1, 0));
    assert!(progress.quarantined_fingerprints.contains_key(&poison));
    for item in &items {
        assert_eq!(
            progress.accepted_fingerprints.contains(&item.fingerprint),
            item.fingerprint != poison,
            "{}",
            item.session
        );
    }
}

#[test]
fn e2_partial_entity_ack_settles_only_acknowledged_members() {
    let items = family("root-f", 2, 0);
    let (root, agent) = (items[0].fingerprint.clone(), items[1].fingerprint.clone());
    let mut progress = test_upload_progress();
    let (result, batches) = upload_families(&items, &mut progress, |_| {
        Ok(entity_ack_batch(
            std::slice::from_ref(&root),
            &[],
            std::slice::from_ref(&agent),
        ))
    });
    assert_eq!(batches.len(), 1, "the family travels together");
    assert_eq!(result.unwrap(), ResumableUploadResult::deferred(1, 1));
    assert!(progress.accepted_fingerprints.contains(&root));
    assert!(!progress.accepted_fingerprints.contains(&agent));
    assert!(
        progress.quarantined_fingerprints.contains_key(&agent),
        "the conflicted member waits for its bounded retry, never dropped"
    );
}

/// `item`'s session again as another version.
fn version(item: &FamilyItem, ordinal: u64) -> FamilyItem {
    FamilyItem {
        fingerprint: format!("{ordinal:064x}"),
        ..item.clone()
    }
}

/// How the backend ends one version. Which usage it keeps is its own decision
/// and no part of these tests.
#[derive(Clone, Copy, Debug, PartialEq)]
enum End {
    Stored,
    /// Not stored: the stored version has the same usage.
    Unchanged,
    /// Refused for good: the stored version is newer and covers it.
    Older,
}

/// Answers each version with its `ends` entry (`Stored` without one). As the
/// backend does, refuses every version of a session that comes twice.
fn answer_versions(
    batch: &[&FamilyItem],
    ends: &BTreeMap<String, End>,
) -> Result<crate::snapshot_client::SnapshotBatchResponse> {
    let (mut stored, mut unchanged, mut twice) = (Vec::new(), Vec::new(), Vec::new());
    let mut older = Vec::new();
    for item in batch {
        let fingerprint = item.fingerprint.clone();
        let versions = batch.iter().filter(|other| other.session == item.session);
        if versions.count() > 1 {
            twice.push(fingerprint);
            continue;
        }
        match ends.get(&fingerprint).unwrap_or(&End::Stored) {
            End::Stored => stored.push(fingerprint),
            End::Unchanged => unchanged.push(fingerprint),
            End::Older => older.push(crate::snapshot_client::SnapshotEntityRejection {
                source_session_id: item.session.clone(),
                snapshot_fingerprint: fingerprint,
                reason: "accepted_log_stale_older_upload".into(),
                detail: "synthetic".into(),
                permanent: true,
                occurrence_count: 1,
            }),
        }
    }
    let mut response = entity_ack_batch(&stored, &unchanged, &twice);
    for entity in &mut response.unchanged_entities {
        entity.unchanged_basis = Some("usage_identical".into());
    }
    response.rejected_entities = older;
    Ok(response)
}

/// Only a stored version is recorded as stored. The others are closed for their
/// exact body, a refused one also with its refusal, and no version is owed.
fn assert_ended(items: &[FamilyItem], progress: &SnapshotUploadProgress, ends: &[End]) {
    for (item, end) in items.iter().zip(ends) {
        let fingerprint = &item.fingerprint;
        assert_eq!(
            progress.accepted_body_witnesses.contains_key(fingerprint),
            *end == End::Stored,
            "{end:?}"
        );
        let held = progress.quarantined_fingerprints.get(fingerprint);
        assert_eq!(
            held.map(|held| held.disposition),
            (*end != End::Stored).then_some(SnapshotQuarantineDisposition::UnprovenTerminal),
            "{end:?}"
        );
        assert_eq!(
            progress.permanent_rejections.contains_key(fingerprint),
            *end == End::Older,
            "{end:?}"
        );
    }
}

/// [regress] Versions of one session that fit one request travel in requests of
/// their own, in the same pass and in page order, and each ends by its own
/// answer. In one request the backend refuses them all. A sibling session stays
/// in the first request.
#[test]
fn versions_of_one_session_never_share_a_request() {
    let session = plain_item(1);
    for ends in [
        &[End::Stored, End::Stored][..],
        &[End::Stored, End::Unchanged],
        &[End::Stored, End::Older],
        &[End::Stored, End::Unchanged, End::Older],
    ] {
        // Fingerprint order is the reverse of page order.
        let versions = (1..=ends.len() as u64)
            .rev()
            .map(|ordinal| version(&session, ordinal))
            .collect::<Vec<_>>();
        let by_fingerprint = versions
            .iter()
            .map(|item| item.fingerprint.clone())
            .zip(ends.iter().copied())
            .collect::<BTreeMap<_, _>>();
        let sibling = plain_item(50);
        let mut items = versions.clone();
        items.push(sibling.clone());
        let mut progress = test_upload_progress();
        let mut sent = Vec::new();
        let (result, _) = upload_families(&items, &mut progress, |batch| {
            sent.push(
                batch
                    .iter()
                    .map(|item| item.fingerprint.clone())
                    .collect::<Vec<_>>(),
            );
            answer_versions(batch, &by_fingerprint)
        });
        let older = ends.iter().filter(|end| **end == End::Older).count();
        assert_eq!(
            result.unwrap(),
            if older == 0 {
                ResumableUploadResult::Completed
            } else {
                ResumableUploadResult::Rejected { count: older }
            },
            "{ends:?}"
        );
        let mut expected = versions
            .iter()
            .map(|item| vec![item.fingerprint.clone()])
            .collect::<Vec<_>>();
        expected[0].push(sibling.fingerprint.clone());
        assert_eq!(sent, expected, "{ends:?}");
        assert_ended(&versions, &progress, ends);
        assert_ended(&[sibling], &progress, &[End::Stored]);

        let (_, requests) = upload_families(&items, &mut progress, |_| {
            panic!("nothing is left to send")
        });
        assert!(requests.is_empty(), "{ends:?}");
    }
}

/// [regress] A family is packed whole, so two versions of a member can meet
/// inside one unit. The second leaves the family's request and follows it.
#[test]
fn a_second_version_leaves_its_family_request() {
    let mut items = family("root-v", 3, 4);
    items.push(version(&items[1], 1));
    let mut progress = test_upload_progress();
    let (result, requests) = upload_families(&items, &mut progress, |batch| {
        answer_versions(batch, &BTreeMap::new())
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    assert_eq!(
        requests,
        vec![
            vec![
                "root-v".to_owned(),
                "root-v_agent-000".into(),
                "root-v_agent-001".into(),
            ],
            vec!["root-v_agent-000".into()],
        ]
    );
    assert_ended(&items, &progress, &[End::Stored; 4]);
}

/// [regress] Two versions held by an earlier release have retry times of their
/// own. When both have passed, they part in that pass, and neither is held again.
#[test]
fn held_versions_that_come_due_together_part_and_settle() {
    let session = plain_item(1);
    let items = [version(&session, 1), version(&session, 2)];
    let mut progress = test_upload_progress();
    for item in &items {
        progress.quarantine_retryable_body(&item.fingerprint, &item.fingerprint, 1);
    }
    let (_, requests) = upload_families(&items, &mut progress, accept_all);
    assert!(requests.is_empty(), "held until the retry selection");

    progress.prepare_quarantine_retries(&BTreeMap::new());
    assert_eq!(progress.active_quarantine_retries.len(), 2);
    let (result, requests) = upload_families(&items, &mut progress, |batch| {
        answer_versions(batch, &BTreeMap::new())
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    assert_eq!(requests, vec![vec!["plain-1".to_owned()]; 2]);
    assert_ended(&items, &progress, &[End::Stored; 2]);
}

/// A backend that sheds the first request ends the pass: the second version is
/// not tried. Both stay owed, and go apart when the source is due again.
#[test]
fn a_shed_first_request_leaves_both_versions_owed() {
    let session = plain_item(1);
    let items = [version(&session, 1), version(&session, 2)];
    let mut progress = test_upload_progress();
    let mut tried = Vec::new();
    let (result, _) = upload_families(&items, &mut progress, |batch| {
        tried.extend(batch.iter().map(|item| item.fingerprint.clone()));
        Err(anyhow::Error::new(UploadShed {
            status: 503,
            retry_after: None,
            code: None,
        }))
    });
    assert_eq!(
        result.unwrap(),
        ResumableUploadResult::Shed { retry_after: None }
    );
    assert_eq!(tried, [items[0].fingerprint.clone()]);
    assert!(progress.accepted_body_witnesses.is_empty());
    assert!(progress.quarantined_fingerprints.is_empty());

    let (result, requests) = upload_families(&items, &mut progress, |batch| {
        answer_versions(batch, &BTreeMap::new())
    });
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    assert_eq!(requests, vec![vec!["plain-1".to_owned()]; 2]);
    assert_ended(&items, &progress, &[End::Stored; 2]);
}

#[test]
fn e2_transient_failure_resends_the_exact_literal_bytes() {
    let mut item = crate::snapshots::cache_adapter_tests::cache_fixture_item();
    item.cache_observations = None;
    item.cache_base_head_etag = None;
    item.usage_accounting_contract = Some(crate::snapshots::REQUEST_OWNED_USAGE_CONTRACT.into());
    item.removed_request_count = Some(3);
    item.removed_usage = Some(crate::snapshots::ClaudeRemovedUsage {
        input_tokens: 11,
        output_tokens: 7,
        cache_read_tokens: 5,
        cache_creation_5m_tokens: 3,
        cache_creation_1h_tokens: 2,
        unattributed_total_tokens: 1,
        reasoning_output_tokens: 4,
    });
    item.telemetry_owned_complete = Some(false);
    item.snapshot_fingerprint =
        crate::snapshots::snapshot_fingerprint(SnapshotSource::ClaudeCode, &item);
    let items = vec![item];
    let mut sent = Vec::new();
    let mut progress = test_upload_progress();
    for attempt in 0..2 {
        let mut accepted = 0;
        let result = upload_resumable_batches_with_literal_families(
            &items,
            &unique_poison_scope(),
            &mut progress,
            &mut accepted,
            |item| item.snapshot_fingerprint.as_str(),
            snapshot_upload_body_witness,
            |item| Some(item.source_session_id.as_str()),
            |_| 0,
            crate::snapshots::claude_request_money::request_owned_family_root,
            &mut InplaceRetryBudget::default(),
            |batch| {
                sent.push(serde_json::to_vec(batch).unwrap());
                if attempt == 0 {
                    Err(anyhow!("transient transport failure"))
                } else {
                    claude_money_e2_pipeline_tests::ack(batch)
                }
            },
            |_| Ok(()),
        );
        assert_eq!(result.is_ok(), attempt == 1);
    }
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1], "identical bytes on the resend");
}

/// [format] A server that still advertises the retired recorded-login
/// capability is ignored: its hint decodes as before, and request evidence
/// keeps its existing wire bytes.
#[test]
fn sole_login_hint_token_is_ignored() {
    let mut raw = serde_json::json!({
        "source": SnapshotSource::ClaudeCode.api_slug(),
        "server_time": "2026-10-24T00:00:00Z",
        "last_data_at": null,
        "record_count_15m": 0,
        "record_count_24h": 0,
        "local_usage_reconciliation_enabled": true,
        "backfill_window_days": 30,
        "recommended_scan_after": "2026-10-24T00:05:00Z",
    });
    assert!(crate::snapshot_client::decode_activity_hint(raw.clone()).is_ok());
    raw["session_request_sole_login_witness_contract"] =
        "session_request_sole_login_witness:v1".into();
    assert!(crate::snapshot_client::decode_activity_hint(raw).is_ok());
    let entry = crate::snapshots::SnapshotRequestEvidence {
        identity_basis: "transcript_org".to_string(),
        provider_workspace_hash: Some("d".repeat(64)),
        account_source: None,
    };
    assert_eq!(
        serde_json::to_value(&entry).unwrap(),
        serde_json::json!({
            "identity_basis": "transcript_org",
            "provider_workspace_hash": "d".repeat(64),
        })
    );
}
