// The request census through the executed page pipeline of `finish_sync_source` (the
// `PipelineFixture` stages): request-census records survive held reverts and
// partial commits as the working index's, and records change no decision.
// Fixtures are synthetic.

fn census_pipeline_window(census_window_end: &str) -> u64 {
    OffsetDateTime::parse(census_window_end, &Rfc3339)
        .expect("census window")
        .unix_timestamp()
        .try_into()
        .expect("unix seconds")
}

/// An account-deferred key's entry reverts to its accepted
/// revision, but its record stays the revision this window parsed (records
/// follow `self`, never `previous`). At the complete terminal of the same
/// census window that record covers the key by `window`, so the hold is not a
/// missing record.
#[test]
#[serial(source_manifests)]
fn census_records_keep_the_held_revision_and_cover_it_in_window() {
    let _source_manifests = SourceManifestTestGuard::new();
    let fixture = PipelineFixture::new("claude-census-records-held");
    let baseline = fixture.native_baseline();
    let held_key = PipelineFixture::key(&baseline, PIPELINE_HELD_SESSION);
    let baseline_record = baseline
        .claude_request_census_for_test()
        .get(&held_key)
        .expect("baseline record")
        .clone();
    fixture.append(PIPELINE_HELD_SESSION, "req_0_2");
    fixture.native_account_hold_input();

    let pages = fixture.traversal(9, &PIPELINE_HOLD_CYCLE);
    let (first, last) = (&pages[0], pages.last().expect("terminal page"));
    assert_eq!(
        first.held.len(),
        1,
        "the changed owner-unproven body is held"
    );
    assert_eq!(first.index.claude_account_deferred_hold_count(), 1);
    // The reverted entry, the NEW record.
    let record = first
        .index
        .claude_request_census_for_test()
        .get(&held_key)
        .expect("held key keeps a record");
    assert_ne!(record, &baseline_record);
    assert!(record
        .request_hashes_for_test()
        .contains(&crate::snapshots::claude_request_census::claude_request_hash("req_0_2")));
    assert_ne!(
        record.fingerprint_hex_for_test(),
        first.index.files[&held_key].source_file_fingerprint,
        "the entry reverted; the record did not"
    );
    assert_eq!(
        record.window_for_test(),
        census_pipeline_window(&first.scan.census_window_end)
    );

    // Covered in-window at the terminal of the same census window.
    assert!(last.scan.census_complete);
    assert_eq!(last.scan.census_window_end, first.scan.census_window_end);
    assert!(
        crate::snapshots::claude_request_census::claude_census_disjointness_complete(
            &last.index,
            &last.scan.census_window_end,
            true,
        ),
        "every family key is covered in this window"
    );
    assert!(last.index.claude_account_deferred_hold_count() <= 1);
    assert_eq!(
        last.index.claude_request_census_for_test().get(&held_key),
        Some(record)
    );
    assert!(pages[..pages.len() - 1]
        .iter()
        .all(|page| !page.scan.census_complete));
}

#[test]
#[serial(source_manifests)]
fn census_every_offered_and_held_body_matches_control() {
    let _source_manifests = SourceManifestTestGuard::new();
    let fixture = PipelineFixture::new("census-all-bodies-records");
    let baseline = fixture.baseline();
    let root = PIPELINE_SESSIONS[2];
    let key = PipelineFixture::key(&baseline, root);
    let record = baseline
        .claude_request_census_for_test()
        .get(&key)
        .unwrap()
        .clone();
    let revision = baseline.files[&key].source_file_fingerprint.clone();
    let mut index = ScanIndex::load(&fixture.index_path).unwrap();
    index.insert_unproven_terminal_claude_authority_for_test(root, &revision);
    let (witness, authority) =
        crate::snapshots::e2_pipeline_scan_fixture::claude_retired_family_json_for_test(
            &index, root,
        );
    let mut authority: serde_json::Value = serde_json::from_str(&authority.unwrap()).unwrap();
    authority["contract"] = serde_json::json!("claude_usage_authority_quarantine:v2");
    authority["proof_correction"] = serde_json::json!({
        "proof_witness_fingerprint": authority["proven_witness_fingerprint"],
        "owed_member_ids": [root],
    });
    drop(baseline);
    let saved = crate::snapshots::e2_pipeline_scan_fixture::assert_claude_retirement_for_test(
        &fixture.index_path,
        index,
        &[
            ("proof.usage", root, &witness.unwrap()),
            ("refusal.authority", root, &authority.to_string()),
        ],
    );
    assert_eq!(
        saved.claude_request_census_for_test().get(&key),
        Some(&record)
    );
}
