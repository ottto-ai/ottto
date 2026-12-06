// Positive-proof correction of a terminal Claude family authority record:
// the persisted all-member grant, the candidate gate, strict load validation, record-contract compatibility with
// the source-pinned pre-change decoder, partial-checkpoint carriage,
// no-body completion, the empty map
// advance with its restoration seams, the accepted-body no-op, and
// correction custody. All fixtures are synthetic and
// content-free. The state-machine section is CONTROLLED: it seeds a granted
// index, then runs the production seams in production order. The lifecycle
// through real pages, uploads and reloads lives in
// `snapshot_sync/tests/authority_proof_correction_pipeline_tests.rs`.
use super::*;

const APC_ROOT: &str = "e1111111-1111-4111-8111-111111111111";
const APC_WINDOW: &str = "2026-08-02T07:10:00Z";

fn apc_hex(seed: char) -> String {
    seed.to_string().repeat(64)
}

fn apc_members() -> [String; 2] {
    [APC_ROOT.to_string(), format!("{APC_ROOT}_agent-proof")]
}

fn apc_keys() -> [String; 2] {
    [
        format!("/synthetic/proof-correction/{APC_ROOT}.jsonl"),
        format!("/synthetic/proof-correction/{APC_ROOT}/subagents/agent-proof.jsonl"),
    ]
}

/// A retained family witness; `evidence` distinguishes proofs.
fn apc_witness(evidence: char) -> ClaudeUsageFamilyWitness {
    let members = apc_members();
    ClaudeUsageFamilyWitness {
        evidence_fingerprint: apc_hex(evidence),
        member_request_id_fingerprints: members.iter().map(|m| (m.clone(), apc_hex('1'))).collect(),
        member_occurrence_fingerprints: members.iter().map(|m| (m.clone(), apc_hex('2'))).collect(),
        assigned_request_id_fingerprints: members
            .iter()
            .map(|m| (m.clone(), apc_hex('3')))
            .collect(),
        legacy_excluded_request_id_hashes: BTreeMap::new(),
        legacy_exclusion_evidence_fingerprint: None,
        legacy_owner_roots: BTreeSet::new(),
    }
}

fn apc_entry(source: &str, fingerprint: &str) -> ScanIndexEntry {
    let mut entry = manifest_index_entry(Some(fingerprint));
    entry.scan_identity_version = Some(LOCAL_SCAN_INDEX_IDENTITY_VERSION.to_string());
    entry.source_file_fingerprint = source.to_string();
    entry
}

fn apc_revisions() -> [String; 2] {
    [apc_hex('a'), apc_hex('b')]
}

/// Two committed, accepted family members and a bounded terminal record bound
/// to the retained witness W0, as exhausted reconstruction leaves them.
fn apc_terminal_fixture() -> ScanIndex {
    let mut index = ScanIndex {
        accepted_snapshot_fingerprint_ledger_version: SNAPSHOT_ACCEPTED_LEDGER_VERSION,
        ..ScanIndex::default()
    };
    let revisions = apc_revisions();
    for (slot, key) in apc_keys().iter().enumerate() {
        let body = if slot == 0 {
            apc_hex('c')
        } else {
            apc_hex('d')
        };
        index
            .files
            .insert(key.clone(), apc_entry(&revisions[slot], &body));
        index
            .file_snapshot_fingerprints
            .insert(key.clone(), BTreeSet::from([body.clone()]));
        index
            .snapshot_activity_at
            .insert(body.clone(), Some(APC_WINDOW.to_string()));
        index.accepted_snapshot_fingerprints.insert(body);
    }
    let witness = apc_witness('e');
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default();
    index.claude_usage_authority_quarantine.insert(
        APC_ROOT.to_string(),
        ClaudeUsageAuthorityQuarantineRecord {
            contract: CLAUDE_USAGE_AUTHORITY_QUARANTINE_CONTRACT_VERSION.to_string(),
            proven_witness_fingerprint: claude_usage_family_witness_fingerprint(&witness),
            member_source_file_fingerprints: apc_members().into_iter().zip(revisions).collect(),
            failed_reconstruction_count: MAX_CLAUDE_USAGE_AUTHORITY_FAILURES,
            disposition: ClaudeUsageAuthorityQuarantineDisposition::UnprovenTerminal,
            retry_after_unix_seconds: now + CLAUDE_USAGE_AUTHORITY_RETRY_SECONDS,
            proof_correction: None,
        },
    );
    index
        .claude_usage_family_witnesses
        .insert(APC_ROOT.to_string(), witness);
    index
}

/// The owed correction an older build persisted for a new proof of the
/// family: the terminal record declares contract v2, binds to that proof and
/// owes every recorded member; the retained witness becomes the new proof.
fn apc_prove(index: &mut ScanIndex, witness: &ClaudeUsageFamilyWitness) {
    let proof = claude_usage_family_witness_fingerprint(witness);
    let record = index
        .claude_usage_authority_quarantine
        .get_mut(APC_ROOT)
        .unwrap();
    record.contract = CLAUDE_USAGE_AUTHORITY_CORRECTION_CONTRACT_VERSION.to_string();
    record.proven_witness_fingerprint = proof.clone();
    record.proof_correction = Some(ClaudeAuthorityProofCorrection {
        proof_witness_fingerprint: proof,
        owed_member_ids: record
            .member_source_file_fingerprints
            .keys()
            .cloned()
            .collect(),
    });
    index
        .claude_usage_family_witnesses
        .insert(APC_ROOT.to_string(), witness.clone());
}

fn apc_candidate(index: &ScanIndex, slot: usize) -> CandidateFile {
    let key = &apc_keys()[slot];
    let entry = &index.files[key];
    let mut candidate = test_candidate(PathBuf::from(key));
    candidate.size_bytes = entry.size_bytes;
    candidate.modified_unix_seconds = entry.modified_unix_seconds;
    candidate.modified_unix_nanos = entry.modified_unix_nanos.unwrap_or_default();
    candidate.source_file_fingerprint = entry.source_file_fingerprint.clone();
    candidate
}

fn apc_decision(
    index: &ScanIndex,
    candidate: &CandidateFile,
) -> (CandidateDecision, Option<CandidateParseReason>) {
    let decided = index.candidate_decision_with_reason(candidate);
    assert_eq!(decided.0, index.candidate_decision(candidate));
    decided
}

fn apc_record(index: &ScanIndex) -> &ClaudeUsageAuthorityQuarantineRecord {
    &index.claude_usage_authority_quarantine[APC_ROOT]
}

fn apc_owed(index: &ScanIndex) -> Option<BTreeSet<String>> {
    index
        .claude_usage_authority_quarantine
        .get(APC_ROOT)
        .and_then(|record| record.proof_correction.as_ref())
        .map(|correction| correction.owed_member_ids.clone())
}

const PARSE_FOR_AUTHORITY: (CandidateDecision, Option<CandidateParseReason>) = (
    CandidateDecision::Parse,
    Some(CandidateParseReason::AuthorityQuarantine),
);

/// [regress] An unindexed member of a family with an authority record (a
/// held body the committed index does not keep) waits like an indexed member
/// instead of a new-file read every pass; a changed or owed member, or one
/// whose family has no record, is still read as a new file.
#[test]
fn an_unchanged_unindexed_member_waits_for_its_family_authority() {
    const NEW_FILE: (CandidateDecision, Option<CandidateParseReason>) = (
        CandidateDecision::Parse,
        Some(CandidateParseReason::NewFile),
    );
    let mut index = apc_terminal_fixture();
    let candidates = [0, 1].map(|slot| apc_candidate(&index, slot));
    for key in apc_keys() {
        index.files.remove(&key);
    }
    for candidate in &candidates {
        assert_eq!(
            apc_decision(&index, candidate),
            (CandidateDecision::Skip, None),
            "an unchanged held member waits for its record"
        );
    }
    let mut changed = candidates[0].clone();
    changed.source_file_fingerprint = apc_hex('9');
    assert_eq!(apc_decision(&index, &changed), NEW_FILE);
    apc_prove(&mut index, &apc_witness('f'));
    assert_eq!(apc_decision(&index, &candidates[1]), NEW_FILE, "owed");
    index.claude_usage_authority_quarantine.remove(APC_ROOT);
    assert_eq!(apc_decision(&index, &candidates[0]), NEW_FILE, "no record");
}

/// An older grant owed both unchanged family members.
#[test]
fn a_persisted_grant_owes_every_member_past_the_terminal_gate() {
    let mut index = apc_terminal_fixture();
    apc_prove(&mut index, &apc_witness('f'));
    let scratch = crate::test_scratch::ScratchDir::new("proof-correction-grant");
    e2_pipeline_scan_fixture::roundtrip_retired_claude_family_for_test(
        &scratch.join("index.json"),
        &index,
        APC_ROOT,
    );
}

/// A changed member revision still parses through the existing path, and a
/// record whose correction failed (v1, terminal, no correction, rebound to
/// the proof) skips unchanged members again until the next changed proof.
#[test]
fn only_owed_or_changed_members_bypass_the_terminal_gate() {
    let mut index = apc_terminal_fixture();
    apc_prove(&mut index, &apc_witness('f'));
    let mut changed = apc_candidate(&index, 0);
    changed.source_file_fingerprint = apc_hex('5');
    assert_eq!(apc_decision(&index, &changed), PARSE_FOR_AUTHORITY);
    // The failure shape the demotion path writes.
    let record = index
        .claude_usage_authority_quarantine
        .get_mut(APC_ROOT)
        .unwrap();
    record.proof_correction = None;
    record.contract = CLAUDE_USAGE_AUTHORITY_QUARANTINE_CONTRACT_VERSION.to_string();
    assert!(!index.claude_authority_proof_correction_pending());
    for slot in 0..2 {
        assert_eq!(
            apc_decision(&index, &apc_candidate(&index, slot)),
            (CandidateDecision::Skip, None)
        );
    }
    assert_eq!(apc_decision(&index, &changed), PARSE_FOR_AUTHORITY);
}

// ---------------------------------------------------------------------------
// No-body completion, the empty map advance with its
// restoration seams, and the accepted-body no-op as CONTROLLED
// state-machine tests: the granted record and each page's file facts are
// seeded, so none of these is a natural pipeline run. Every transition under
// test is made by production code, in `finish_sync_source` order: a page's
// parse goes through `ScanIndex::record` and the real finalizer, then the map
// advance; a completed page, or a later page of a complete census, through
// the current-page no-body drain; a shed through partial-checkpoint selection, which is
// `committable_subset` followed by the no-body drain exactly as the locked
// checkpoint orders them, or through borrowed and consuming held
// restoration; a restart through a save and a strict reload. The real locked
// checkpoint and natural pages run in the pipeline tests.

/// Publish the live projection with the exact legacy raw correction slot.
fn apc_load_value(scratch: &Path, name: &str, index: &ScanIndex, record: &Value) -> ScanIndex {
    let path = scratch.join(format!("{name}.json"));
    let baseline = e2_pipeline_scan_fixture::replace_index_for_test(index, &path);
    let witness = serde_json::to_string(&index.claude_usage_family_witnesses[APC_ROOT]).unwrap();
    let record = record.to_string();
    e2_pipeline_scan_fixture::assert_claude_retirement_for_test(
        &path,
        baseline,
        &[
            ("proof.usage", APC_ROOT, &witness),
            (
                "raw_hold.claude_usage_authority_quarantine",
                APC_ROOT,
                &record,
            ),
        ],
    )
}

/// Retired correction variants must leave the live index intact.
#[test]
fn invalid_correction_states_drop_only_the_affected_authority_record() {
    let scratch = crate::test_scratch::ScratchDir::new("proof-correction-load");
    let mut index = apc_terminal_fixture();
    apc_prove(&mut index, &apc_witness('f'));
    let valid = serde_json::to_value(apc_record(&index)).unwrap();
    apc_load_value(&scratch, "valid", &index, &valid);

    let old_digest = claude_usage_family_witness_fingerprint(&apc_witness('e'));
    type RecordMutation = Box<dyn Fn(&mut Value)>;
    let cases: Vec<(&str, RecordMutation)> = vec![
        (
            "proof-not-record",
            Box::new(|record: &mut Value| {
                record["proof_correction"]["proof_witness_fingerprint"] = json!(apc_hex('9'));
            }),
        ),
        (
            "record-not-witness",
            Box::new(move |record: &mut Value| {
                record["proven_witness_fingerprint"] = json!(old_digest);
                record["proof_correction"]["proof_witness_fingerprint"] = json!(old_digest);
            }),
        ),
        (
            "owed-empty",
            Box::new(|record: &mut Value| {
                record["proof_correction"]["owed_member_ids"] = json!([]);
            }),
        ),
        (
            "owed-not-member",
            Box::new(|record: &mut Value| {
                record["proof_correction"]["owed_member_ids"] =
                    json!([APC_ROOT, format!("{APC_ROOT}_agent-unrecorded")]);
            }),
        ),
        (
            "v1-with-correction",
            Box::new(|record: &mut Value| {
                record["contract"] = json!(CLAUDE_USAGE_AUTHORITY_QUARANTINE_CONTRACT_VERSION);
            }),
        ),
        (
            "v2-without-correction",
            Box::new(|record: &mut Value| {
                record.as_object_mut().unwrap().remove("proof_correction");
            }),
        ),
        (
            "v2-null-correction",
            Box::new(|record: &mut Value| {
                record["proof_correction"] = Value::Null;
            }),
        ),
        (
            "v2-retry-pending",
            Box::new(|record: &mut Value| {
                record["disposition"] = json!("retry_pending");
                record["failed_reconstruction_count"] = json!(1);
            }),
        ),
        (
            "unknown-contract",
            Box::new(|record: &mut Value| {
                record["contract"] = json!("claude_usage_authority_quarantine:v3");
            }),
        ),
        (
            // Only the whole-family vanish rule may empty a member map.
            "member-map-emptied",
            Box::new(|record: &mut Value| {
                record["member_source_file_fingerprints"] = json!({});
            }),
        ),
    ];
    for (name, mutate) in cases {
        let mut record = valid.clone();
        mutate(&mut record);
        apc_load_value(&scratch, name, &index, &record);
    }
}

#[test]
fn new_reader_keeps_old_contract_records_byte_identical() {
    let index = apc_terminal_fixture();
    let record = apc_record(&index).clone();
    let [root, agent] = apc_members();
    let [root_revision, agent_revision] = apc_revisions();
    let expected = format!(
        "{{\"contract\":\"claude_usage_authority_quarantine:v1\",\"proven_witness_fingerprint\":\"{}\",\"member_source_file_fingerprints\":{{\"{root}\":\"{root_revision}\",\"{agent}\":\"{agent_revision}\"}},\"failed_reconstruction_count\":4,\"disposition\":\"unproven_terminal\",\"retry_after_unix_seconds\":{}}}",
        record.proven_witness_fingerprint, record.retry_after_unix_seconds
    );
    assert_eq!(serde_json::to_string(&record).unwrap(), expected);
    assert_eq!(
        previous_release_0_1_173::reencode(&expected),
        expected,
        "the pre-change decoder reads and writes the same record"
    );
    let scratch = crate::test_scratch::ScratchDir::new("proof-correction-old-record");
    e2_pipeline_scan_fixture::roundtrip_retired_claude_family_for_test(
        &scratch.join("index.json"),
        &index,
        APC_ROOT,
    );
}

#[test]
fn pre_change_decoder_rejects_v2_but_native_import_keeps_its_correction() {
    let mut index = apc_terminal_fixture();
    apc_prove(&mut index, &apc_witness('f'));
    let records = json!({(APC_ROOT): apc_record(&index)});
    assert!(records[APC_ROOT].get("proof_correction").is_some());
    let accepted = previous_release_0_1_173::loader_accepts_authority_records(
        &records,
        &index.claude_usage_family_witnesses,
    )
    .expect("no deny_unknown_fields: the old serde decode itself succeeds");
    assert!(!accepted, "the old predicate rejects contract v2");

    let mut stranded = records.clone();
    stranded[APC_ROOT]["contract"] = json!(CLAUDE_USAGE_AUTHORITY_QUARANTINE_CONTRACT_VERSION);
    assert!(
        previous_release_0_1_173::loader_accepts_authority_records(
            &stranded,
            &index.claude_usage_family_witnesses,
        )
        .unwrap(),
        "an undeclared field would be silently dropped by the old reader"
    );
    let dropped: Value = serde_json::from_str(&previous_release_0_1_173::reencode(
        &stranded[APC_ROOT].to_string(),
    ))
    .unwrap();
    assert!(dropped.get("proof_correction").is_none());

    let mut named = serde_json::to_value(&index).unwrap();
    named["claude_usage_authority_quarantine"] = records;
    named["claude_usage_family_witnesses"] =
        serde_json::to_value(&index.claude_usage_family_witnesses).unwrap();
    let imported: ScanIndex = serde_json::from_value(named).unwrap();
    assert!(imported.claude_usage_authority_quarantine.is_empty());
    assert!(imported.claude_usage_family_witnesses.is_empty());
    assert_eq!(
        serde_json::to_value(imported).unwrap(),
        serde_json::to_value(&index).unwrap()
    );

    let scratch = crate::test_scratch::ScratchDir::new("proof-correction-old-reader");
    e2_pipeline_scan_fixture::roundtrip_retired_claude_family_for_test(
        &scratch.join("index.json"),
        &index,
        APC_ROOT,
    );
}

/// Rebound state: every recorded member owes a correction under proof F.
fn apc_granted() -> ScanIndex {
    let mut index = apc_terminal_fixture();
    apc_prove(&mut index, &apc_witness('f'));
    index
}

/// An earlier exact settlement of `member`, leaving another member owed.
fn apc_settled(index: &mut ScanIndex, member: &str) {
    let correction = index
        .claude_usage_authority_quarantine
        .get_mut(APC_ROOT)
        .unwrap()
        .proof_correction
        .as_mut()
        .unwrap();
    assert!(correction.owed_member_ids.remove(member));
    assert!(!correction.owed_member_ids.is_empty());
}

fn apc_map(index: &ScanIndex) -> BTreeMap<String, String> {
    apc_record(index).member_source_file_fingerprints.clone()
}

/// A real Claude scan result (of an empty directory) carrying exactly this
/// page's census flag and per-file finalization facts.
fn apc_scan(census_complete: bool, pending: Vec<PendingIndexFinalization>) -> SourceScanResult {
    let scratch = crate::test_scratch::ScratchDir::new("proof-correction-page");
    let mut unrelated = ScanIndex::default();
    let mut scan = scan_source_roots_with_test_limit(
        SnapshotSource::ClaudeCode,
        &[scratch.to_path_buf()],
        &mut unrelated,
        APC_WINDOW,
        365,
        10,
    )
    .expect("empty synthetic scan");
    scan.snapshots.clear();
    scan.census_complete = census_complete;
    scan.pending_finalization = pending;
    scan
}

fn apc_pending(
    slot: usize,
    revision: &str,
    parse_complete: bool,
    parsed_snapshot_count: usize,
) -> PendingIndexFinalization {
    PendingIndexFinalization {
        withheld_content: None,
        codex_pending_recovery: false,
        index_key: apc_keys()[slot].clone(),
        source_file_fingerprint: revision.to_string(),
        previous_snapshot_fingerprint: None,
        previous_upload_body_witness: None,
        parse_complete,
        diagnostic_reason: if parse_complete {
            FileReason::Complete
        } else {
            FileReason::ReadOrLineLoss
        },
        parsed_snapshot_count,
        effective_upload_body_witness_revision: 0,
    }
}

#[test]
fn older_legacy_failed_partial_and_unpaired_empty_facts_stay_owed() {
    let [root, _] = apc_members();
    let [root_key, _] = apc_keys();
    let current = apc_revisions()[0].clone();
    let older = apc_hex('0');
    let advanced = apc_hex('4');
    let scratch = crate::test_scratch::ScratchDir::new("proof-correction-m2-refusals");
    for (case, file_stamp, empty_stamp, record_stamp) in [
        (
            "older-revision",
            Some(older.as_str()),
            true,
            current.as_str(),
        ),
        (
            "legacy-none",
            Some(current.as_str()),
            false,
            current.as_str(),
        ),
        (
            "failed-read",
            Some(current.as_str()),
            true,
            current.as_str(),
        ),
        (
            "partial-census",
            Some(current.as_str()),
            true,
            current.as_str(),
        ),
        (
            "map-advanced-entry-restored",
            None,
            false,
            advanced.as_str(),
        ),
        (
            "entry-and-mark-without-map",
            Some(advanced.as_str()),
            true,
            current.as_str(),
        ),
    ] {
        let mut index = apc_granted();
        if let Some(stamp) = file_stamp {
            let entry = index.files.get_mut(&root_key).unwrap();
            let previous = entry.last_snapshot_fingerprint.take().unwrap();
            entry.source_file_fingerprint = stamp.into();
            entry.last_upload_body_witness = None;
            index.file_snapshot_fingerprints.remove(&root_key);
            index.accepted_snapshot_fingerprints.remove(&previous);
            index.snapshot_activity_at.remove(&previous);
        }
        if empty_stamp {
            index.confirmed_empty_files.insert(root_key.clone());
        }
        index
            .claude_usage_authority_quarantine
            .get_mut(APC_ROOT)
            .unwrap()
            .member_source_file_fingerprints
            .insert(root.clone(), record_stamp.into());
        let saved = e2_pipeline_scan_fixture::roundtrip_retired_claude_family_for_test(
            &scratch.join(format!("{case}.json")),
            &index,
            APC_ROOT,
        );
        assert_eq!(saved.confirmed_empty_files.contains(&root_key), empty_stamp);
        assert_eq!(
            saved.files[&root_key].source_file_fingerprint,
            index.files[&root_key].source_file_fingerprint,
        );
    }
}

#[test]
fn current_page_reads_defer_a_previously_durable_empty_pair_until_settlement() {
    let [root_key, _] = apc_keys();
    let current = apc_revisions()[0].clone();
    let scratch = crate::test_scratch::ScratchDir::new("proof-correction-current-empty");
    let mut index = apc_granted();
    let entry = index.files.get_mut(&root_key).unwrap();
    let previous = entry.last_snapshot_fingerprint.take().unwrap();
    entry.last_upload_body_witness = None;
    index.file_snapshot_fingerprints.remove(&root_key);
    index.accepted_snapshot_fingerprints.remove(&previous);
    index.snapshot_activity_at.remove(&previous);
    index.confirmed_empty_files.insert(root_key.clone());
    let saved = e2_pipeline_scan_fixture::roundtrip_retired_claude_family_for_test(
        &scratch.join("index.json"),
        &index,
        APC_ROOT,
    );
    assert!(saved.confirmed_empty_files.contains(&root_key));
    assert_eq!(saved.files[&root_key].source_file_fingerprint, current);
}

/// The accepted-body no-op, distinct from an ACK, at the real settlement seam: a member whose
/// captured current-proof body is already accepted with the same file body set
/// drains with no upload and no acknowledgement. Without that prior
/// acceptance it drains only on its exact ACK; an ACK of another body, or a
/// changed body set, drains nothing.
#[test]
fn an_accepted_unchanged_body_drains_as_a_no_op_without_an_upload() {
    let [root, agent] = apc_members();
    let [root_key, _] = apc_keys();
    let fingerprint = apc_hex('c');
    let body = apc_hex('7');
    let body_set = |witness: &str| {
        let mut digest = Sha256::new();
        update_length_prefixed(&mut digest, b"snapshot_file_upload_body_set:v1");
        update_length_prefixed(&mut digest, witness.as_bytes());
        format!("{:x}", digest.finalize())
    };
    let mut accepted = apc_granted();
    accepted
        .files
        .get_mut(&root_key)
        .unwrap()
        .last_upload_body_witness = Some(body_set(&body));
    let candidate = ClaudeProofCorrectionCandidate {
        index_key: root_key.clone(),
        root: APC_ROOT.to_string(),
        member: root.clone(),
        proof: apc_record(&accepted).proven_witness_fingerprint.clone(),
        revision: apc_revisions()[0].clone(),
        fingerprint: fingerprint.clone(),
        body_witness: body.clone(),
    };
    let settle = |previous: &ScanIndex, acks: &[(&str, &str)]| {
        let mut index = previous.clone();
        index.settle_claude_proof_corrections(
            previous,
            std::slice::from_ref(&candidate),
            &acks
                .iter()
                .map(|(fp, _)| fp.to_string())
                .collect::<BTreeSet<_>>(),
            &acks
                .iter()
                .map(|(fp, witness)| (fp.to_string(), witness.to_string()))
                .collect::<BTreeMap<_, _>>(),
        );
        apc_owed(&index)
    };
    let remaining = Some(BTreeSet::from([agent.clone()]));
    let both = Some(BTreeSet::from([root, agent]));
    assert_eq!(settle(&accepted, &[]), remaining, "no POST, no ACK: no-op");
    let mut unaccepted = accepted.clone();
    unaccepted
        .accepted_snapshot_fingerprints
        .remove(&fingerprint);
    assert_eq!(settle(&unaccepted, &[]), both, "an unaccepted body owes");
    assert_eq!(
        settle(&unaccepted, &[(fingerprint.as_str(), body.as_str())]),
        remaining,
        "the exact ACK drains it"
    );
    assert_eq!(
        settle(
            &unaccepted,
            &[(fingerprint.as_str(), apc_hex('2').as_str())]
        ),
        both,
        "an ACK of another body drains nothing"
    );
    let mut changed = accepted.clone();
    changed
        .files
        .get_mut(&root_key)
        .unwrap()
        .last_upload_body_witness = Some(body_set(&apc_hex('3')));
    assert_eq!(
        settle(&changed, &[]),
        both,
        "a changed body set is not a no-op"
    );
}

#[test]
fn terminal_refusal_requires_current_proof_revision_body_and_nonpartial_outcome() {
    let key = apc_keys()[0].clone();
    let fp = apc_hex('c');
    let body = apc_hex('7');
    let mut base = apc_granted();
    base.accepted_snapshot_fingerprints.remove(&fp);
    let mut digest = Sha256::new();
    update_length_prefixed(&mut digest, b"snapshot_file_upload_body_set:v1");
    update_length_prefixed(&mut digest, body.as_bytes());
    base.files.get_mut(&key).unwrap().last_upload_body_witness =
        Some(format!("{:x}", digest.finalize()));
    base.quarantined_snapshot_fingerprints.insert(
        fp.clone(),
        SnapshotQuarantineRecord {
            witness: snapshot_quarantine_witness(SnapshotSource::ClaudeCode),
            retry_after_unix_seconds: 0,
            upload_body_witness: Some(body.clone()),
            failed_reconstruction_count: MAX_SNAPSHOT_RECONSTRUCTION_FAILURES,
            disposition: SnapshotQuarantineDisposition::UnprovenTerminal,
        },
    );
    let scratch = crate::test_scratch::ScratchDir::new("apc-terminal-refusal");
    for (case, retryable) in [("permanent", false), ("retryable", true)] {
        let mut seed = base.clone();
        if retryable {
            let refusal = seed.quarantined_snapshot_fingerprints.get_mut(&fp).unwrap();
            refusal.disposition = SnapshotQuarantineDisposition::RetryPending;
            refusal.failed_reconstruction_count = 1;
        }
        let saved = e2_pipeline_scan_fixture::roundtrip_retired_claude_family_for_test(
            &scratch.join(format!("{case}.json")),
            &seed,
            APC_ROOT,
        );
        assert_eq!(
            saved.quarantined_snapshot_fingerprints,
            seed.quarantined_snapshot_fingerprints
        );
        assert_eq!(
            saved.files[&key].last_upload_body_witness,
            seed.files[&key].last_upload_body_witness
        );
    }
}

fn apc_cutoff_item(revision: &str, activity: &str) -> SnapshotItem {
    let mut item = crate::snapshots::cache_adapter_tests::cache_fixture_item();
    item.source_session_id = APC_ROOT.to_string();
    item.source_file_fingerprint = Some(revision.to_string());
    item.attribution_facts.clear();
    item.usage_accounting_contract = Some("session_exclusive_reported_usage:v1".to_string());
    item.source_started_at = Some(activity.to_string());
    item.source_ended_at = Some(activity.to_string());
    item.source_last_activity_at = Some(activity.to_string());
    item
}

#[test]
fn cutoff_only_completion_carries_its_selected_empty_facts_or_stays_owed() {
    let key = apc_keys()[0].clone();
    let scratch = crate::test_scratch::ScratchDir::new("apc-cutoff-restart");
    let seed = apc_granted();
    let saved = e2_pipeline_scan_fixture::roundtrip_retired_claude_family_for_test(
        &scratch.join("index.json"),
        &seed,
        APC_ROOT,
    );
    assert_eq!(
        saved.files[&key].source_file_fingerprint,
        seed.files[&key].source_file_fingerprint
    );
    assert_eq!(saved.confirmed_empty_files, seed.confirmed_empty_files);
}

#[test]
fn partial_cutoff_keeps_the_remaining_body_on_the_exact_ack_path() {
    let revision = apc_revisions()[0].clone();
    let before = apc_granted();
    for (complete, held, parsed_count) in [
        (true, false, 2),
        (false, false, 2),
        (true, true, 2),
        (true, false, 3),
    ] {
        let mut index = before.clone();
        let mut scan = apc_scan(
            true,
            vec![apc_pending(0, &revision, complete, parsed_count)],
        );
        scan.snapshots = vec![
            apc_cutoff_item(&revision, "2026-09-30T07:00:00Z"),
            apc_cutoff_item(&revision, "2026-09-30T09:00:00Z"),
        ];
        let mut disposition = ClaudeUsageAuthorityDisposition::default();
        if held {
            disposition
                .quarantined_source_session_ids
                .insert(APC_ROOT.to_string());
        }
        let mut cutoff_candidates = index.capture_claude_cutoff_corrections(&scan, &disposition);
        assert_eq!(
            cutoff_candidates.len(),
            usize::from(complete && !held && parsed_count == 2)
        );
        let cutoff = crate::backfill::BackfillState {
            backfill_cutoff_at: Some("2026-09-30T08:00:00Z".to_string()),
            ..Default::default()
        };
        assert_eq!(
            crate::backfill::apply_backfill_cutoff(&mut scan.snapshots, &cutoff),
            1
        );
        ScanIndex::retain_fully_cutoff_corrections(&mut cutoff_candidates, &scan.snapshots);
        assert!(
            cutoff_candidates.is_empty(),
            "one capturable item forbids a policy drain"
        );
        if !complete || held || parsed_count != 2 {
            continue;
        }
        let candidates = index.capture_claude_proof_corrections(
            &mut scan,
            &disposition,
            snapshot_upload_body_witness,
        );
        assert_eq!(candidates.len(), 1);
        finalize_scan_after_policy_with_body_witness(
            SnapshotSource::ClaudeCode,
            &mut scan,
            &mut index,
            snapshot_upload_body_witness,
        );
        index.settle_cutoff_claude_proof_corrections(&cutoff_candidates);
        index.settle_claude_proof_corrections(
            &before,
            &candidates,
            &BTreeSet::new(),
            &BTreeMap::new(),
        );
        assert_eq!(apc_owed(&index), apc_owed(&before));
        let candidate = &candidates[0];
        index.settle_claude_proof_corrections(
            &before,
            &candidates,
            &BTreeSet::from([candidate.fingerprint.clone()]),
            &BTreeMap::from([(
                candidate.fingerprint.clone(),
                candidate.body_witness.clone(),
            )]),
        );
        assert_eq!(
            apc_owed(&index),
            Some(BTreeSet::from([apc_members()[1].clone()]))
        );
    }
}

/// Source characterization of the old authority decoder.
mod previous_release_0_1_173 {
    use super::*;

    // BEGIN SOURCE-PINNED 0.1.173 snapshots.rs 2350-2370
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct ClaudeUsageAuthorityQuarantineRecord {
        contract: String,
        /// Exact content-free digest of the last proven family witness. The
        /// witness itself remains in `claude_usage_family_witnesses`; this binding
        /// prevents a stale quarantine from being paired with a different proof.
        proven_witness_fingerprint: String,
        /// Exact scan fingerprints for every currently known family member. These
        /// contain no transcript content and let a changed revision bypass the
        /// timer while unchanged failures observe bounded retry cadence.
        member_source_file_fingerprints: BTreeMap<String, String>,
        /// Consecutive complete-family reconstruction failures for this retained
        /// witness. Older v1 records predate the field but already represent the
        /// initial failure, so deserialize them as one rather than granting an
        /// unbounded fresh budget after upgrade.
        #[serde(default = "initial_claude_usage_authority_failure_count")]
        failed_reconstruction_count: u8,
        #[serde(default)]
        disposition: ClaudeUsageAuthorityQuarantineDisposition,
        retry_after_unix_seconds: u64,
    }
    // END SOURCE-PINNED

    // BEGIN SOURCE-PINNED 0.1.173 snapshots.rs 2570-2595
    fn claude_usage_authority_deadline_is_bounded(
        record: &ClaudeUsageAuthorityQuarantineRecord,
    ) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or_default();
        record.contract == CLAUDE_USAGE_AUTHORITY_QUARANTINE_CONTRACT_VERSION
            && sha256_hex_is_well_formed(&record.proven_witness_fingerprint)
            && !record.member_source_file_fingerprints.is_empty()
            && (1..=MAX_CLAUDE_USAGE_AUTHORITY_FAILURES)
                .contains(&record.failed_reconstruction_count)
            && match record.disposition {
                ClaudeUsageAuthorityQuarantineDisposition::RetryPending => {
                    record.failed_reconstruction_count < MAX_CLAUDE_USAGE_AUTHORITY_FAILURES
                }
                ClaudeUsageAuthorityQuarantineDisposition::UnprovenTerminal => {
                    record.failed_reconstruction_count == MAX_CLAUDE_USAGE_AUTHORITY_FAILURES
                }
            }
            && record
                .member_source_file_fingerprints
                .values()
                .all(|fingerprint| sha256_hex_is_well_formed(fingerprint))
            && record.retry_after_unix_seconds
                <= now.saturating_add(CLAUDE_USAGE_AUTHORITY_RETRY_SECONDS.saturating_mul(2))
    }
    // END SOURCE-PINNED

    /// The base loader's authority conjuncts over the saved
    /// `claude_usage_authority_quarantine` map, decoded with the base record
    /// type exactly as the base `ScanIndex` field decodes it.
    pub(super) fn loader_accepts_authority_records(
        records: &Value,
        witnesses: &SharedMap<String, ClaudeUsageFamilyWitness>,
    ) -> serde_json::Result<bool> {
        let records: BTreeMap<String, ClaudeUsageAuthorityQuarantineRecord> =
            serde_json::from_value(records.clone())?;
        Ok(records
            .values()
            .all(claude_usage_authority_deadline_is_bounded)
            && records.iter().all(|(root_session_id, quarantine)| {
                witnesses.get(root_session_id).is_some_and(|witness| {
                    claude_usage_family_witness_fingerprint(witness)
                        == quarantine.proven_witness_fingerprint
                })
            }))
    }

    /// Decode one record with the base type and encode it again.
    pub(super) fn reencode(record: &str) -> String {
        let decoded: ClaudeUsageAuthorityQuarantineRecord =
            serde_json::from_str(record).expect("the base record decodes");
        serde_json::to_string(&decoded).unwrap()
    }
}

/// Older stores may contain a record whose proof does not match its witness.
fn apc_unbound_fixture() -> ScanIndex {
    let mut index = apc_terminal_fixture();
    index.generation = 29;
    let record = index
        .claude_usage_authority_quarantine
        .get_mut(APC_ROOT)
        .unwrap();
    record.disposition = ClaudeUsageAuthorityQuarantineDisposition::RetryPending;
    record.failed_reconstruction_count = 1;
    record.proven_witness_fingerprint = apc_hex('9');
    let mut refusal = snapshot_quarantine_record(SnapshotSource::ClaudeCode);
    refusal.failed_reconstruction_count = MAX_SNAPSHOT_RECONSTRUCTION_FAILURES;
    refusal.retry_after_unix_seconds = 0;
    refusal.disposition = SnapshotQuarantineDisposition::UnprovenTerminal;
    index
        .quarantined_snapshot_fingerprints
        .insert(apc_hex('7'), refusal.clone());
    refusal.disposition = SnapshotQuarantineDisposition::SupersededTerminal;
    index
        .quarantined_snapshot_fingerprints
        .insert(apc_hex('8'), refusal);
    // An unrelated indexed file that must keep its revision.
    index.files.insert(
        "/synthetic/proof-correction/f2222222-2222-4222-8222-222222222222.jsonl".to_string(),
        apc_entry(&apc_hex('6'), &apc_hex('5')),
    );
    index
}

#[test]
#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux")),
    ignore = "needs macOS heap layout"
)]
fn load_drops_unbound_authority_record_and_keeps_index() {
    let scratch = crate::test_scratch::ScratchDir::new("authority-load-containment");
    let index = apc_unbound_fixture();
    let record = serde_json::to_value(apc_record(&index)).unwrap();
    let saved = apc_load_value(&scratch, "unbound", &index, &record);
    assert_eq!(saved.snapshot_unproven_terminal_count(), 1);
    assert_eq!(saved.snapshot_superseded_terminal_count(), 1);
}

#[test]
#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux")),
    ignore = "needs macOS heap layout"
)]
fn contained_unbound_authority_record_does_not_latch_claude_reemission_stop() {
    let scratch = crate::test_scratch::ScratchDir::new("authority-load-no-rebuild-stop");
    let index = apc_unbound_fixture();
    let path = scratch.join("index.json");
    let marker = ReemissionExclusions::seen_marker_path(&scratch);
    fs::create_dir_all(marker.parent().unwrap()).unwrap();
    fs::write(marker, "").unwrap();
    e2_pipeline_scan_fixture::roundtrip_retired_claude_family_for_test(&path, &index, APC_ROOT);
    assert!(path.exists(), "the older graph kept its published fence");
    assert!(!claude_reemission_stop_latched());
    assert_eq!(claude_reemission_stop_reason(), "none");
}

#[test]
fn save_drops_existing_orphan_authority_record_and_succeeds() {
    let scratch = crate::test_scratch::ScratchDir::new("authority-save-containment");
    let path = scratch.join("index.json");
    let mut index = apc_unbound_fixture();
    index.claude_usage_family_witnesses.remove(APC_ROOT);
    e2_pipeline_scan_fixture::roundtrip_retired_claude_family_for_test(&path, &index, APC_ROOT);
}

/// R2 page, CONTROLLED: the committed grant owes the root (with the agent too,
/// unless `last_owed`), and the root's body is accepted. This page sees the
/// root at `revision` with the same entity and body set, as a family sidecar
/// touch leaves it, and its captured current-proof body no-op-drains on the
/// working index before save selection, as `finish_sync_source` orders it.
fn apc_r2_page(last_owed: bool, revision: &str) -> (ScanIndex, ScanIndex, ClaudeProofBodyDrains) {
    let [root, agent] = apc_members();
    let [root_key, _] = apc_keys();
    let fingerprint = apc_hex('c');
    let body = apc_hex('7');
    let mut committed = apc_granted();
    committed
        .files
        .get_mut(&root_key)
        .unwrap()
        .last_upload_body_witness = Some(snapshot_file_upload_body_set_hex([body.as_str()]));
    if last_owed {
        apc_settled(&mut committed, &agent);
    }
    let mut working = committed.clone();
    working
        .files
        .get_mut(&root_key)
        .unwrap()
        .source_file_fingerprint = revision.to_string();
    let candidate = ClaudeProofCorrectionCandidate {
        index_key: root_key.clone(),
        root: APC_ROOT.to_string(),
        member: root.clone(),
        proof: apc_record(&committed).proven_witness_fingerprint.clone(),
        revision: revision.to_string(),
        fingerprint,
        body_witness: body,
    };
    let drains = working.settle_claude_proof_corrections(
        &committed,
        std::slice::from_ref(&candidate),
        &BTreeSet::new(),
        &BTreeMap::new(),
    );
    assert!(
        !apc_owed(&working).is_some_and(|owed| owed.contains(&root)),
        "the no-op drains in memory, with no upload"
    );
    if last_owed {
        assert!(
            !working
                .claude_usage_authority_quarantine
                .contains_key(APC_ROOT),
            "the last owed member's drain clears the record"
        );
    } else {
        assert_eq!(apc_map(&working)[&root], revision);
    }
    (committed, working, drains)
}

/// R2 controls. A drain whose revision the save does select is kept exactly
/// as before: with an unmoved revision the committed entry is that revision,
/// and with a moved one a save that carries the working entry (a page with
/// no holds) carries it. The restore changes nothing in either case.
#[test]
fn a_drain_at_the_selected_revision_settles_exactly_as_before() {
    let [root, _] = apc_members();
    let [root_key, _] = apc_keys();
    let unmoved = apc_revisions()[0].clone();
    for last_owed in [false, true] {
        let label = format!("last owed {last_owed}");
        let (committed, working, drains) = apc_r2_page(last_owed, &unmoved);
        let mut subset = working.committable_subset(&committed, &BTreeSet::new(), &BTreeMap::new());
        let selected = serde_json::to_vec(&subset).unwrap();
        assert!(
            !subset.restore_unselected_claude_proof_body_drains(drains),
            "{label}: an unmoved revision is selected"
        );
        assert_eq!(serde_json::to_vec(&subset).unwrap(), selected, "{label}");

        let (_, mut working, drains) = apc_r2_page(last_owed, &apc_hex('5'));
        let carried = serde_json::to_vec(&working).unwrap();
        assert!(
            !working.restore_unselected_claude_proof_body_drains(drains),
            "{label}: the carried working entry is the drained revision"
        );
        assert_eq!(serde_json::to_vec(&working).unwrap(), carried, "{label}");
        if !last_owed {
            assert_eq!(
                apc_map(&working)[&root],
                working.files[&root_key].source_file_fingerprint
            );
        }
    }
}
