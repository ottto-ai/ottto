use super::*;

/// [regress] An empty companion below a session file cannot retract identity.
#[test]
fn empty_depth_four_companion_keeps_identity_census_complete() {
    let scratch = crate::test_scratch::ScratchDir::new("desktop-depth");
    let store = scratch.join("store");
    let bucket = store.join(concat!(
        "123e4567-e89b-12d3-a456-426614174000/",
        "123e4567-e89b-12d3-a456-426614174001/sessions"
    ));
    fs::create_dir_all(bucket.join("local_session")).unwrap();
    fs::write(
        bucket.join("local_session.json"),
        r#"{"cliSessionId":"native-session","createdAt":"2026-08-02T07:00:00Z"}"#,
    )
    .unwrap();
    let mut index = ScanIndex::default();
    let metadata = ClaudeTitleMetadata::load_from_store_dirs_with_index(
        &BTreeSet::from([store.clone()]),
        &mut index,
        "2026-08-02T08:00:00Z",
    );
    assert!(index.claude_desktop_identity_census_complete);
    assert!(!metadata.sidecar_census_incomplete);
    assert_eq!(
        metadata
            .session_account_evidence("native-session")
            .identity_disposition,
        Some("complete")
    );
    let mut census = ClaudeDesktopStoreCensus::default();
    let mut selection = BoundedPathSelection::new(None, None, 10);
    collect_claude_desktop_session_files(&store, 0, &mut 100, &mut selection, &mut census);
    assert!(!census.has_errors());
    assert_eq!(serde_json::to_value(&census).unwrap()["max_depth_seen"], 4);
}

fn indexed_sidecar(sidecar: &str) -> (ScanIndex, CandidateFile) {
    let mut candidate = crate::snapshots::tests::test_candidate(PathBuf::from("unattached.jsonl"));
    candidate.source_file_fingerprint = source_file_fingerprint_with_context(
        &candidate.path,
        0,
        0,
        SnapshotSource::ClaudeCode.parser_version(),
        sidecar,
    );
    let mut index = ScanIndex::default();
    index.record(
        candidate.clone(),
        Some("settled".into()),
        ScanParseOutcome::Snapshot,
    );
    index
        .snapshot_activity_at
        .insert("settled".into(), Some("2026-08-02T07:00:00Z".into()));
    (index, candidate)
}

/// [regress] Census loss selects only sessions carrying original evidence;
/// the other per-session sidecar inputs still participate independently.
#[test]
fn identity_census_token_selects_only_sessions_with_original_evidence() {
    for has_original in [false, true] {
        let mut metadata = ClaudeTitleMetadata::default();
        if has_original {
            metadata.original_identity_evidence.insert(
                "unattached".into(),
                BTreeSet::from([ClaudeDesktopIdentityEvidence {
                    account_identifier_hash: Some("a".repeat(64)),
                    provider_workspace_hash: Some("b".repeat(64)),
                    source_created_at: None,
                    imported: false,
                }]),
            );
        }
        let healthy = metadata.session_sidecar_fingerprint("unattached");
        let (index, mut candidate) = indexed_sidecar(&healthy);
        metadata.original_identity_census_incomplete = true;
        let incomplete = metadata.session_sidecar_fingerprint("unattached");
        assert_eq!(healthy == incomplete, !has_original);
        candidate.source_file_fingerprint = source_file_fingerprint_with_context(
            &candidate.path,
            0,
            0,
            SnapshotSource::ClaudeCode.parser_version(),
            &incomplete,
        );
        assert_eq!(
            index.candidate_decision(&candidate),
            if has_original {
                CandidateDecision::Parse
            } else {
                CandidateDecision::Skip
            }
        );
        metadata.titles.insert(
            "unattached".into(),
            ClaudeTitleCandidate {
                title: "Changed".into(),
                user_set: true,
            },
        );
        assert_ne!(
            incomplete,
            metadata.session_sidecar_fingerprint("unattached")
        );
    }
}

/// [regress] A saved old incomplete fingerprint is adopted by one ordinary
/// parse; canonical fingerprints then skip, including after census recovery.
#[test]
fn old_incomplete_fingerprint_reselects_once_on_upgrade() {
    // Base's exact sidecar digest for this evidence-less session under an
    // incomplete census, before the token was scoped. No fingerprint migration.
    const OLD_INCOMPLETE: &str = "aa9f28a1d17da35db6a3f081f7c3d0053ec24f851b2157a37b1f3e5a64d9346f";
    let mut metadata = ClaudeTitleMetadata {
        original_identity_census_incomplete: true,
        ..Default::default()
    };
    let (mut index, mut candidate) = indexed_sidecar(OLD_INCOMPLETE);
    candidate.source_file_fingerprint = source_file_fingerprint_with_context(
        &candidate.path,
        0,
        0,
        SnapshotSource::ClaudeCode.parser_version(),
        &metadata.session_sidecar_fingerprint("unattached"),
    );
    assert_eq!(
        index.candidate_decision(&candidate),
        CandidateDecision::Parse
    );
    index.record(
        candidate.clone(),
        Some("settled".into()),
        ScanParseOutcome::Snapshot,
    );
    assert_eq!(
        index.candidate_decision(&candidate),
        CandidateDecision::Skip
    );
    metadata.original_identity_census_incomplete = false;
    candidate.source_file_fingerprint = source_file_fingerprint_with_context(
        &candidate.path,
        0,
        0,
        SnapshotSource::ClaudeCode.parser_version(),
        &metadata.session_sidecar_fingerprint("unattached"),
    );
    assert_eq!(
        index.candidate_decision(&candidate),
        CandidateDecision::Skip
    );
}

/// Metadata from one store record per `(cli session, scheduledTaskId JSON)`,
/// read by the store's own parser.
fn scheduled_metadata(records: &[(&str, &str)]) -> ClaudeTitleMetadata {
    let scratch = crate::test_scratch::ScratchDir::new("desktop-scheduled");
    let mut index = ScanIndex::default();
    for (position, (session, task_id)) in records.iter().enumerate() {
        let path = scratch.join(format!("local_{position}.json"));
        fs::write(
            &path,
            format!(r#"{{"cliSessionId":"{session}","scheduledTaskId":{task_id}}}"#),
        )
        .unwrap();
        let entry = load_claude_desktop_session_title(&path, None, None)
            .unwrap()
            .unwrap();
        index
            .claude_desktop_title_files
            .insert(local_index_key(&path), entry);
    }
    ClaudeTitleMetadata::from_durable_index(&index, false)
}

/// [behaviour] A scheduled run keeps its task id only when it is valid,
/// byte-exact, and every store record with the marker agrees on it; any
/// other record keeps the scheduled marker alone.
#[test]
fn scheduled_task_id_is_one_agreed_valid_id() {
    let metadata = scheduled_metadata(&[
        ("valid", r#""nightly-report""#),
        ("padded", r#"" nightly-report""#),
        ("spaced", r#""nightly report""#),
        ("agreed", r#""nightly-report""#),
        ("agreed", r#""nightly-report""#),
        ("conflict", r#""nightly-report""#),
        ("conflict", r#""weekly-report""#),
        ("partial", r#""nightly-report""#),
        ("partial", r#"" nightly-report ""#),
        ("mixed", r#""nightly-report""#),
        ("mixed", "null"),
        ("none", "null"),
    ]);
    for (session, scheduled, task_id) in [
        ("valid", true, Some("nightly-report")),
        ("padded", true, None),
        ("spaced", true, None),
        ("agreed", true, Some("nightly-report")),
        ("conflict", true, None),
        ("partial", true, None),
        ("mixed", true, Some("nightly-report")),
        ("none", false, None),
    ] {
        assert_eq!(metadata.scheduled_task(session), scheduled, "{session}");
        assert_eq!(metadata.scheduled_task_id(session), task_id, "{session}");
    }
}

/// [behaviour] The task id never enters the sidecar fingerprint: a scheduled
/// run with or without an id, and an unscheduled run, keep the digests the
/// build before the id had, so no accepted run is selected again.
#[test]
fn scheduled_task_id_leaves_the_sidecar_fingerprint_unchanged() {
    const SCHEDULED: &str = "bb2580d94a84f6838765380c7cbabf6790f474cdf75b831b870e45567dcd2e19";
    const PLAIN: &str = "7b6788aaa511da18f4ffd727a9456eefe73c7e9f194f8dbd60cf182dbdd17a37";
    for task_id in [r#""nightly-report""#, r#"" nightly-report""#] {
        let metadata = scheduled_metadata(&[("scheduled-run", task_id), ("plain-run", "null")]);
        assert_eq!(
            metadata.session_sidecar_fingerprint("scheduled-run"),
            SCHEDULED
        );
        assert_eq!(metadata.session_sidecar_fingerprint("plain-run"), PLAIN);
    }
}

/// [format] A saved marker-only row and a row with a task id decode and save
/// back to the same bytes; a marker-only row gains no new key.
#[test]
fn scheduled_index_rows_decode_and_resave_unchanged() {
    for row in [
        r#"{"cli_session_id":"scheduled-run","user_set":false,"scheduled_task":true}"#,
        r#"{"cli_session_id":"scheduled-run","user_set":false,"scheduled_task":true,"scheduled_task_id":"nightly-report"}"#,
    ] {
        let entry: ClaudeDesktopTitleIndexEntry = serde_json::from_str(row).unwrap();
        assert!(entry.scheduled_task);
        assert_eq!(serde_json::to_string(&entry).unwrap(), row);
    }
}

/// [behaviour] The raw task id stays out of `Debug` output: a stored index
/// row and the title metadata holding an id show only its length.
#[test]
fn scheduled_task_id_stays_out_of_debug_output() {
    let metadata = scheduled_metadata(&[("scheduled-run", r#""nightly-report""#)]);
    assert_eq!(
        metadata.scheduled_task_id("scheduled-run"),
        Some("nightly-report")
    );
    let entry: ClaudeDesktopTitleIndexEntry = serde_json::from_str(
        r#"{"cli_session_id":"scheduled-run","user_set":false,"scheduled_task":true,"scheduled_task_id":"nightly-report"}"#,
    )
    .unwrap();
    for debug in [format!("{metadata:?}"), format!("{entry:?}")] {
        assert!(!debug.contains("nightly-report"), "{debug}");
        assert!(debug.contains("ClaudeDesktopTaskId(len=14)"), "{debug}");
    }
}

#[test]
fn unavailable_copy_makes_parent_window_unknown_even_with_a_warm_window() {
    let dir = crate::test_scratch::ScratchDir::new("lineage-window");
    let mut index = ScanIndex::default();
    let paths = ["live", "unavailable"].map(|name| {
        let root = dir.join(name);
        fs::create_dir_all(&root).unwrap();
        let path = root.join("parent.jsonl");
        fs::write(&path, r#"{"timestamp":"2026-08-02T07:00:00Z"}"#).unwrap();
        path
    });
    let window =
        |index: &ScanIndex| claude_transcript_live_window(index, paths.iter().map(|p| p.as_path()));
    assert!(window(&index).is_some());
    index.admission.exclude_for_test(&dir.join("unavailable"));
    assert!(window(&index).is_none());
}
