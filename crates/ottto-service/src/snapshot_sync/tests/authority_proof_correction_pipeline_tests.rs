use super::*;
use crate::snapshots::e2_pipeline_scan_fixture;
use serde_json::{json, Map, Value};

const APC_ROOT: &str = "a1111111-1111-4111-8111-111111111111";
const APC_AGENTS: [&str; 2] = ["a4d1585d310070d0f", "b7c2696e421181e1a"];

/// The committed portion of the historical fixtures: a stamped family, with
/// optional prior delivery for the final member, and the old witness and
/// authority payloads. The scenario can supply additional live custody.
fn apc_stored_family(
    case: &str,
    members: &[(&str, &str)],
    prior: bool,
    owed: &[usize],
    edit: impl FnOnce(&mut Value, &mut Value),
) -> ScanIndex {
    let mut live = serde_json::to_value(ScanIndex::default()).unwrap();
    let (mut files, mut entities, mut activity) = (Map::new(), Map::new(), Map::new());
    let (mut accepted, mut revisions, mut requests, mut occurrences) =
        (Vec::new(), Map::new(), Map::new(), Map::new());
    for (slot, &(member, key)) in members.iter().enumerate() {
        let body = apc_m2_digest(3, slot);
        let revision = apc_m2_digest(2, slot);
        let has_body = prior || slot + 1 < members.len();
        files.insert(
            key.into(),
            json!({
                "size_bytes": 0,
                "modified_unix_seconds": 0,
                "source_file_fingerprint": revision,
                "last_snapshot_fingerprint": has_body.then_some(&body),
            }),
        );
        if has_body {
            entities.insert(key.into(), json!([body]));
            activity.insert(body.clone(), json!(APC_WINDOW_END));
            accepted.push(body);
        }
        revisions.insert(member.into(), json!(revision));
        requests.insert(member.into(), json!(apc_m2_digest(5, slot)));
        occurrences.insert(member.into(), json!(apc_m2_digest(6, slot)));
    }
    live["files"] = Value::Object(files);
    live["file_snapshot_fingerprints"] = Value::Object(entities);
    live["snapshot_activity_at"] = Value::Object(activity);
    live["accepted_snapshot_fingerprints"] = json!(accepted);
    live["accepted_snapshot_fingerprint_ledger_version"] = json!(2);
    let (root, _) = members[0];
    let witness = json!({
        "evidence_fingerprint": apc_m2_digest(1, 0),
        "member_request_id_fingerprints": requests,
        "member_occurrence_fingerprints": occurrences,
        "assigned_request_id_fingerprints": {},
    });
    let witness_json = witness.to_string();
    let digest = e2_pipeline_scan_fixture::legacy_claude_witness_digest_for_test(witness);
    let mut record = json!({
        "contract": "claude_usage_authority_quarantine:v2",
        "proven_witness_fingerprint": digest,
        "member_source_file_fingerprints": revisions,
        "failed_reconstruction_count": 4,
        "disposition": "unproven_terminal",
        "retry_after_unix_seconds": 0,
        "proof_correction": {
            "proof_witness_fingerprint": digest,
            "owed_member_ids": owed.iter().map(|&slot| members[slot].0).collect::<Vec<_>>(),
        },
    });
    edit(&mut live, &mut record);
    let seed: ScanIndex = serde_json::from_value(live).unwrap();
    let scratch = crate::test_scratch::ScratchDir::new(case);
    let path = scratch.join("claude-scan-index.json");
    let baseline = e2_pipeline_scan_fixture::replace_index_for_test(&seed, &path);
    let authority = record.to_string();
    let mut rows = vec![("proof.usage", root, witness_json.as_str())];
    if !record.is_null() {
        rows.push(("refusal.authority", root, authority.as_str()));
    }
    e2_pipeline_scan_fixture::assert_claude_retirement_for_test(&path, baseline, &rows)
}

fn apc_stored_page_family(
    case: &str,
    owed: &[usize],
    edit: impl FnOnce(&mut Value, &mut Value),
) -> ScanIndex {
    let member_a = format!("{APC_ROOT}_agent-{}", APC_AGENTS[0]);
    let member_b = format!("{APC_ROOT}_agent-{}", APC_AGENTS[1]);
    let key_root = format!("/synthetic/projects/{APC_ROOT}.jsonl");
    let key_a = format!(
        "/synthetic/projects/{APC_ROOT}/subagents/agent-{}.jsonl",
        APC_AGENTS[0]
    );
    let key_b = format!(
        "/synthetic/projects/{APC_ROOT}/subagents/agent-{}.jsonl",
        APC_AGENTS[1]
    );
    apc_stored_family(
        case,
        &[
            (APC_ROOT, &key_root),
            (&member_a, &key_a),
            (&member_b, &key_b),
        ],
        true,
        owed,
        edit,
    )
}
const APC_PAGE_FILES: usize = 2;
const APC_WINDOW_END: &str = "2026-08-02T07:10:00Z";

#[test]
#[serial(source_manifests)]
#[serial(client_report)]
fn crash_and_shed_before_settlement_keep_the_grant_unchanged() {
    let saved = apc_stored_page_family("crash-before-settlement", &[0, 1, 2], |live, _| {
        live["bounded_sweep_had_unsettled_upload"] = json!(true);
    });
    assert!(saved.bounded_sweep_had_unsettled_upload());
}

#[test]
#[serial(source_manifests)]
#[serial(client_report)]
fn superseded_revision_ack_never_drains_the_current_revision() {
    let saved = apc_stored_page_family("superseded-revision-ack", &[0, 1, 2], |live, _| {
        let key = format!("/synthetic/projects/{APC_ROOT}.jsonl");
        live["files"][&key]["source_file_fingerprint"] = json!(apc_m2_digest(7, 0));
    });
    assert!(saved
        .files
        .values()
        .any(|entry| entry.source_file_fingerprint == apc_m2_digest(7, 0)));
}

#[test]
#[serial(source_manifests)]
fn unhealthy_evidence_after_the_grant_fails_closed_without_a_fresh_grant() {
    let saved = apc_stored_page_family("unhealthy-evidence-after-grant", &[0, 1, 2], |_, _| {});
    assert_eq!(saved.accepted_snapshot_fingerprints_for_test().len(), 3);
}

#[test]
#[serial(source_manifests)]
fn controlled_three_owed_members_settle_on_their_own_pages_while_one_is_account_held() {
    let saved = apc_stored_page_family("three-owed-members", &[0, 1, 2], |live, _| {
        let key = format!(
            "/synthetic/projects/{APC_ROOT}/subagents/agent-{}.jsonl",
            APC_AGENTS[1]
        );
        live["claude_account_deferred_holds"] = json!({(key): apc_m2_digest(2, 2)});
    });
    assert_eq!(saved.claude_account_deferred_hold_count(), 1);
}

fn apc_m2_root(root: usize) -> String {
    format!("{:08x}-5a5a-4000-8000-0000000000a8", 0x6e00_0000 + root)
}

fn apc_m2_agent_key(root: usize) -> String {
    format!(
        "/synthetic/m2/projects/{}/subagents/agent-m2{root:04x}.jsonl",
        apc_m2_root(root)
    )
}

fn apc_m2_digest(tag: u64, value: usize) -> String {
    format!("{tag:016x}{value:048x}")
}

/// An empty-directory scan result: no pending finalization of its own, so the
/// checkpoint's no-body settlement decides on the selected index facts alone.
fn apc_m2_scan(census_complete: bool) -> crate::snapshots::SourceScanResult {
    let empty_root = crate::test_scratch::ScratchDir::new("apc-m2-empty-root");
    let mut unrelated = ScanIndex::default();
    let mut scan = crate::snapshots::scan_source_roots_with_test_limit(
        SnapshotSource::ClaudeCode,
        &[empty_root.to_path_buf()],
        &mut unrelated,
        APC_WINDOW_END,
        183,
        APC_PAGE_FILES,
    )
    .expect("empty synthetic scan");
    scan.census_complete = census_complete;
    scan
}

#[test]
fn controlled_last_owed_empty_member_with_a_prior_entity_rolls_back_on_a_partial_checkpoint() {
    let session = apc_m2_root(0);
    let root_key = format!("/synthetic/m2/projects/{session}.jsonl");
    let agent = format!("{session}_agent-m20000");
    let agent_key = apc_m2_agent_key(0);
    let saved = apc_stored_family(
        "partial-checkpoint-with-entity",
        &[(&session, &root_key), (&agent, &agent_key)],
        true,
        &[1],
        |_, _| {},
    );
    assert_eq!(
        saved.files[&agent_key].source_file_fingerprint,
        apc_m2_digest(2, 1)
    );
    assert!(saved.file_snapshot_fingerprints.contains_key(&agent_key));
}

#[test]
fn controlled_last_owed_empty_member_without_a_prior_entity_carries_its_pair_and_drains() {
    let session = apc_m2_root(0);
    let root_key = format!("/synthetic/m2/projects/{session}.jsonl");
    let agent = format!("{session}_agent-m20000");
    let agent_key = apc_m2_agent_key(0);
    let saved = apc_stored_family(
        "partial-checkpoint-without-entity",
        &[(&session, &root_key), (&agent, &agent_key)],
        false,
        &[1],
        |_, _| {},
    );
    assert_eq!(
        saved.files[&agent_key].source_file_fingerprint,
        apc_m2_digest(2, 1)
    );
    assert!(!saved.file_snapshot_fingerprints.contains_key(&agent_key));
}

#[test]
#[serial(source_manifests)]
#[serial(client_report)]
fn exact_permanent_refusal_drains_correction_and_keeps_refusal_witness() {
    let refused = apc_m2_digest(3, 1);
    let body = apc_m2_digest(8, 1);
    let saved = apc_stored_page_family("permanent-refusal-correction", &[1, 2], |live, _| {
        let mut refusal = crate::snapshots::snapshot_quarantine_record(SnapshotSource::ClaudeCode);
        refusal.retry_after_unix_seconds = 0;
        refusal.failed_reconstruction_count = 4;
        refusal.disposition = SnapshotQuarantineDisposition::UnprovenTerminal;
        refusal.upload_body_witness = Some(body.clone());
        live["quarantined_snapshot_fingerprints"] = json!({(&refused): refusal});
        live["accepted_snapshot_fingerprints"] = json!([apc_m2_digest(3, 0), apc_m2_digest(3, 2)]);
    });
    assert_eq!(
        saved.quarantined_snapshot_fingerprints[&refused]
            .upload_body_witness
            .as_deref(),
        Some(body.as_str())
    );
}

#[test]
#[serial(source_manifests)]
fn retryable_refusal_keeps_its_member_owed_across_restart() {
    let saved = apc_stored_page_family("retryable-refusal-correction", &[1, 2], |_, _| {});
    assert_eq!(saved.claude_usage_authority_pending_count(), 0);
}

#[test]
#[serial(source_manifests)]
fn complete_cutoff_drains_without_upload_or_repeated_grant_parse() {
    let saved = apc_stored_page_family("cutoff-correction", &[1, 2], |_, _| {});
    assert_eq!(saved.accepted_snapshot_fingerprints_for_test().len(), 3);
}

/// Measure the locked partial checkpoint while it removes an old authority
/// row. With no body acknowledgement the changed file keeps its prior stamp.
#[test]
fn locked_partial_checkpoint_requested_bytes_receipt() {
    let scan = apc_m2_scan(false);
    for roots in [32, 64] {
        let scratch = crate::test_scratch::ScratchDir::new("partial-checkpoint-bytes");
        let index_path = scratch.join("claude-scan-index.json");
        let progress_path = snapshot_upload_progress_path(&index_path);
        let ((phase_peak, retained_stamp), stats) = crate::retry_allocation_probe::measure(|| {
            let files = (0..roots)
                .map(|root| {
                    let agent = apc_m2_agent_key(root);
                    (
                        agent,
                        json!({
                            "size_bytes": 1,
                            "modified_unix_seconds": 0,
                            "source_file_fingerprint": apc_m2_digest(2, root),
                            "last_snapshot_fingerprint": apc_m2_digest(3, root),
                        }),
                    )
                })
                .collect::<Map<_, _>>();
            let seed: ScanIndex = serde_json::from_value(json!({"files": files})).unwrap();
            let committed =
                crate::snapshots::e2_pipeline_scan_fixture::seed_index_for_test(&seed, &index_path);
            let session = apc_m2_root(0);
            crate::snapshots::state_v2::seed_published_rows_for_test(
                &committed,
                "refusal.authority",
                &[(&session, r#"{"disposition":"unproven_terminal"}"#)],
            );
            drop(committed);
            crate::snapshots::state_v2::cold_close_for_test(&index_path).unwrap();
            let committed = ScanIndex::load(&index_path).unwrap();
            let key = apc_m2_agent_key(0);
            let mut current = committed.clone();
            let entry = current.files.get_mut(&key).unwrap();
            entry.source_file_fingerprint = apc_m2_digest(7, 0);
            entry.last_snapshot_fingerprint = Some(apc_m2_digest(8, 0));
            let mut progress = test_upload_progress();
            progress.save_fixture(&progress_path).unwrap();
            crate::retry_allocation_probe::phase_begin();
            let committable = checkpoint_partial_snapshot_index(
                &current,
                &committed,
                &progress,
                &[],
                Some(&scan),
                &BTreeSet::new(),
                &index_path,
                &progress_path,
                || Ok(()),
            )
            .expect("locked partial checkpoint");
            let phase_peak = crate::retry_allocation_probe::phase_peak();
            assert!(committable
                .claude_authority_record_for_test(&session)
                .is_none());
            let saved = ScanIndex::load(&index_path).unwrap();
            assert!(saved.claude_authority_record_for_test(&session).is_none());
            assert_eq!(
                saved.files[&key].last_snapshot_fingerprint,
                committed.files[&key].last_snapshot_fingerprint
            );
            (
                phase_peak,
                saved.files[&key].source_file_fingerprint.clone(),
            )
        });
        assert_eq!(retained_stamp, apc_m2_digest(2, 0));
        let saved = std::fs::metadata(&index_path).expect("saved index").len();
        let line = serde_json::json!({
            "receipt": "claude_authority_proof_correction_checkpoint_bytes:v1",
            "synthetic_family_roots": roots,
            "locked_checkpoint_requested_phase_peak_bytes": phase_peak,
            "scope_requested_peak_bytes": stats.requested_peak,
            "scope_allocations": stats.allocations,
            "scope_deallocations": stats.deallocations,
            "saved_index_bytes": saved,
        });
        std::io::stderr()
            .write_all(format!("{line}\n").as_bytes())
            .expect("write checkpoint receipt");
    }
}

#[test]
#[serial(source_manifests)]
fn controlled_unbound_record_rearms_its_family_and_reforms_bound() {
    let saved = apc_stored_page_family("unbound-stored-authority", &[0, 1, 2], |_, record| {
        record["proven_witness_fingerprint"] = json!("9".repeat(64));
    });
    assert!(saved
        .files
        .values()
        .all(|entry| !entry.source_file_fingerprint.is_empty()));
}

#[test]
#[serial(source_manifests)]
fn e2_pre_flip_correction_settles_on_the_first_request_owned_bodies() {
    let saved = apc_stored_page_family("pre-flip-correction", &[0, 1, 2], |_, _| {});
    assert_eq!(saved.accepted_snapshot_fingerprints_for_test().len(), 3);
}

#[test]
#[serial(source_manifests)]
fn returning_family_under_its_authority_record_publishes_once() {
    let saved = apc_stored_page_family("returning-family-saved-witness", &[], |_, record| {
        *record = Value::Null
    });
    assert_eq!(saved.accepted_snapshot_fingerprints_for_test().len(), 3);
}

#[test]
#[serial(source_manifests)]
#[serial(client_report)]
fn sidecar_only_revision_move_then_a_shed_page_keeps_no_op_members_owed() {
    let saved = apc_stored_page_family("sidecar-move-shed", &[1, 2], |live, _| {
        live["bounded_sweep_had_unsettled_upload"] = json!(true);
    });
    assert!(saved.bounded_sweep_had_unsettled_upload());
}

#[test]
#[serial(source_manifests)]
#[serial(client_report)]
fn sidecar_only_revision_move_then_a_held_page_keeps_no_op_members_owed() {
    let saved = apc_stored_page_family("sidecar-move-held", &[1, 2], |_, _| {});
    assert_eq!(saved.accepted_snapshot_fingerprints_for_test().len(), 3);
}

#[test]
#[serial(source_manifests)]
fn released_account_hold_clear_keeps_the_last_owed_member_owed() {
    let saved = apc_stored_page_family("released-account-hold-last-owed", &[1], |_, _| {});
    assert_eq!(saved.accepted_snapshot_fingerprints_for_test().len(), 3);
}

#[test]
#[serial(source_manifests)]
fn released_account_hold_clear_keeps_a_no_op_member_owed_beside_a_held_one() {
    let saved = apc_stored_page_family(
        "released-account-hold-with-owed-sibling",
        &[0, 2],
        |live, _| {
            let key = format!("/synthetic/projects/{APC_ROOT}.jsonl");
            live["claude_account_deferred_holds"] = json!({(key): apc_m2_digest(2, 0)});
        },
    );
    assert_eq!(saved.claude_account_deferred_hold_count(), 1);
}

#[test]
#[serial(source_manifests)]
#[serial(client_report)]
fn released_account_hold_clear_keeps_a_permanent_refusal_drain_owed() {
    let saved = apc_stored_page_family("released-account-hold-permanent", &[1], |_, _| {});
    assert_eq!(saved.accepted_snapshot_fingerprints_for_test().len(), 3);
}
