mod job_template;
mod source_registration;
mod claude_file_cap_tests {
    include!("tests/claude_file_cap_tests.rs");
}
include!("tests/claude_request_account_tests.rs");
mod claude_request_identity_tests {
    include!("tests/claude_request_identity_tests.rs");
}
mod census_held_key_tests {
    include!("tests/census_held_key_tests.rs");
}
#[cfg(unix)]
mod reread_trigger_content_tests {
    include!("tests/reread_trigger_content_tests.rs");
}
mod checkpoint_main_tests {
    include!("tests/checkpoint_main_tests.rs");
}

mod authority_proof_correction_tests {
    include!("tests/authority_proof_correction_tests.rs");
}
mod load_containment_tests {
    include!("tests/load_containment_tests.rs");
}
mod claude_context_file_birth_tests {
    include!("tests/claude_context_file_birth_tests.rs");
    mod claude_cache_gate_tests {
        include!("tests/claude_cache_gate_tests.rs");
    }
}
mod claude_request_census_tests {
    include!("tests/claude_request_census_tests.rs");
}
mod claude_census_money_invariant_tests {
    include!("tests/claude_census_money_invariant_tests.rs");
}
mod e2_disposition_tests {
    include!("tests/e2_disposition_tests.rs");
}
mod claude_family_stamp_removal_tests {
    include!("tests/claude_family_stamp_removal_tests.rs");
}
mod e2_identity_pipeline_tests {
    include!("tests/e2_identity_pipeline_tests.rs");
}
use super::*;
use base64::Engine as _;

fn temp_file(name: &str) -> PathBuf {
    let unique = crate::test_scratch::unique_name(&format!("ottto-{name}"));
    std::env::temp_dir().join(format!("{unique}.jsonl"))
}

/// Writes `jsonl` to a fresh temp file, parses it as one Claude Code
/// transcript collected at `collected_at`, removes the file and returns the
/// single snapshot.
fn parse_one_claude_jsonl(name: &str, jsonl: &str, collected_at: &str) -> SnapshotItem {
    let path = temp_file(name);
    fs::write(&path, jsonl).expect("write fixture");
    let item = parse_claude_code_jsonl_file(&path, collected_at, "file-fingerprint".to_string())
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot");
    let _ = fs::remove_file(path);
    item
}

fn temp_dir(name: &str) -> PathBuf {
    let path = crate::test_scratch::unique_path(&format!("ottto-{name}"));
    fs::create_dir_all(&path).expect("create temp dir");
    path
}

/// Writes `jsonl` to a fresh temp file, parses it as one Codex transcript
/// collected at `collected_at` with file fingerprint `fingerprint`, removes
/// the file and returns the single snapshot.
fn parse_one_codex_jsonl(
    name: &str,
    jsonl: &str,
    collected_at: &str,
    fingerprint: String,
) -> SnapshotItem {
    let path = temp_file(name);
    fs::write(&path, jsonl).expect("write fixture");
    let item = parse_codex_jsonl_file(&path, collected_at, fingerprint)
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot");
    let _ = fs::remove_file(path);
    item
}

fn max_fractional_context_curve_fixture() -> SnapshotContextCurve {
    context_curve_golden_fixture("context-curve-v1-max-fractional.json", "")
}

/// One owned request as the retired builder emitted it: ordinal 1 carries
/// the anchor, peak and tail flags.
fn single_request_context_curve(
    parser_revision: &str,
    ownership_revision: &str,
    model_evidence_revision: &str,
    observed_at: &str,
    effective_input_tokens: u64,
    model: &str,
    context_window_tokens: Option<u64>,
) -> SnapshotContextCurve {
    SnapshotContextCurve {
        contract_version: CONTEXT_CURVE_CONTRACT_VERSION.to_string(),
        parser_revision: parser_revision.to_string(),
        ownership_revision: ownership_revision.to_string(),
        sampling_revision: CONTEXT_CURVE_SAMPLING_REVISION.to_string(),
        coverage: "complete".to_string(),
        total_owned_request_count: 1,
        retained_point_count: 1,
        total_compaction_boundary_count: 0,
        retained_boundary_count: 0,
        points: vec![SnapshotContextCurvePoint {
            owned_request_ordinal: 1,
            observed_at: observed_at.to_string(),
            effective_input_tokens,
            model_window_index: 0,
            segment_ordinal: 0,
            retention_flags: CONTEXT_CURVE_RETENTION_ANCHOR
                | CONTEXT_CURVE_RETENTION_PEAK
                | CONTEXT_CURVE_RETENTION_TAIL,
            compaction_before_request_boundary_index: None,
            compaction_after_request_boundary_index: None,
        }],
        boundaries: Vec::new(),
        model_windows: vec![SnapshotContextCurveModelWindow {
            model_window_index: 0,
            model: model.to_string(),
            context_window_tokens,
            evidence_kind: if context_window_tokens.is_some() {
                "provider_reported_window"
            } else {
                "provider_reported_model"
            }
            .to_string(),
            evidence_revision: model_evidence_revision.to_string(),
        }],
    }
}

fn terminal_unhealthy_traversal(context_fingerprint: String) -> ScanTraversalCheckpoint {
    ScanTraversalCheckpoint {
        context_fingerprint,
        census_window_end: "2026-07-31T00:00:00Z".to_string(),
        scan_roots: Vec::new(),
        pending_directories: VecDeque::new(),
        pending_candidates: VecDeque::new(),
        observed_index_keys: Default::default(),

        oversized_discovery: Default::default(),

        codex_rollout_paths: BTreeSet::new(),
        codex_join_directory_census: None,
        reconciliation_upper_bound: None,
        reconciliation_after: None,
        reconciliation_started: false,
        watcher_hint_seen: false,
        codex_freshness_yield: false,
        retired_codex_parent_resolution_retry_required: serde::de::IgnoredAny,
        unhealthy_retry_attempt: 1,
        unhealthy_retry_not_before_unix_seconds: Some(0),
        counts: ScanTraversalCounts {
            disappeared_file_count: 1,
            ..ScanTraversalCounts::default()
        },
        residue: ScanTraversalResidue::default(),
        listing_started_unix_seconds: None,
        listing_owed_requeued_unix_seconds: Default::default(),
        rewalk_owed: false,
    }
}

/// [regress] A restored presence-only file is queued once at load for every source.
#[test]
fn restored_unindexed_files_are_requeued_for_every_source() {
    for source in [
        SnapshotSource::ClaudeCode,
        SnapshotSource::Codex,
        SnapshotSource::Pi,
    ] {
        let root = temp_dir("restored-file-admission");
        let path = root.join("session.jsonl");
        fs::write(&path, b"{}\n").unwrap();
        let key = local_index_key(&path);
        let mut traversal = terminal_unhealthy_traversal(String::new());
        traversal.counts = ScanTraversalCounts::default();
        traversal.scan_roots = vec![root.clone()];
        traversal.observed_index_keys.insert(key.clone());
        let index = ScanIndex {
            traversal: Some(traversal),
            ..ScanIndex::default()
        };
        let mut old = serde_json::to_value(index).unwrap();
        old["traversal"]["oversized_discovery"] = json!({
            "retired_path_hash": {"content_hash":"retired_content_hash", "observations":1}
        });
        old["traversal"]["counts"]["oversized_file_count"] = json!(1);
        let index_path = root.join("index.json");
        e2_pipeline_scan_fixture::bind_source_for_test(&index_path, source);
        let seed = serde_json::from_value(old).unwrap();
        state_v2::money_test_support::write_index_fixture(
            &seed,
            &index_path,
            &Default::default(),
            0,
        );
        let restored = ScanIndex::load_for_snapshot_source(&index_path, source).unwrap();
        let pending = &restored.traversal.as_ref().unwrap().pending_candidates;
        assert_eq!(
            pending.len(),
            1,
            "{source:?}: previously unread file must not be skipped"
        );
        assert_eq!(pending[0].path, path);
        assert!(pending[0].census_member);
        assert!(!restored.files.contains_key(&key));
        let again = ScanIndex::load_for_snapshot_source(&index_path, source).unwrap();
        assert!(
            again
                .traversal
                .as_ref()
                .unwrap()
                .pending_candidates
                .is_empty(),
            "load requeue stays once per process, without a reread loop"
        );
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn codex_sqlite_spawn_edges_restore_nested_subagent_lineage() {
    let home = temp_dir("codex-spawn-lineage");
    let codex_dir = home.join(".codex");
    let sessions_dir = codex_dir.join("sessions");
    fs::create_dir_all(&sessions_dir).expect("create sessions");
    let database = Connection::open(codex_dir.join("state_5.sqlite")).expect("open state db");
    database
        .execute_batch(
            "CREATE TABLE threads (\
                    id TEXT, title TEXT, tokens_used INTEGER,\
                    thread_source TEXT, first_user_message TEXT\
                );\
                CREATE TABLE thread_spawn_edges (\
                    parent_thread_id TEXT NOT NULL, child_thread_id TEXT NOT NULL\
                );\
                INSERT INTO thread_spawn_edges VALUES ('root-session', 'child-session');\
                INSERT INTO thread_spawn_edges VALUES ('child-session', 'grandchild-session');",
        )
        .expect("seed spawn edges");
    drop(database);
    let path = sessions_dir.join("rollout-grandchild-session.jsonl");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-08-02T06:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"grandchild-session\",\"thread_source\":\"subagent\",\"source\":{\"subagent\":{\"thread_spawn\":{\"parent_thread_id\":\"child-session\",\"agent_path\":\"/root/repair_batch_branch_cleanup\",\"agent_nickname\":\"Helmholtz\"}}}}}\n",
            "{\"timestamp\":\"2026-08-02T06:01:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":10,\"output_tokens\":2,\"request_count\":1},\"model\":\"gpt-5.6\"}}}\n"
        ),
    )
    .expect("write transcript");

    let metadata = CodexTitleMetadata::load_from_roots(std::slice::from_ref(&sessions_dir));
    let mut item = parse_codex_jsonl_file_with_title_metadata(
        &path,
        "2026-08-02T06:02:00Z",
        "fingerprint".to_string(),
        &metadata,
    )
    .expect("parse")
    .into_iter()
    .next()
    .expect("snapshot");

    let origin = item.origin.as_ref().expect("subagent origin");
    assert_eq!(origin.thread_source.as_deref(), Some("subagent"));
    assert_eq!(origin.parent_session_ref.as_deref(), Some("child-session"));
    assert!(item
        .attribution_facts
        .iter()
        .any(|fact| { fact.field == "root_session_ref" && fact.value == "root-session" }));
    assert!(item
        .attribution_facts
        .iter()
        .any(|fact| { fact.field == "spawn_depth" && fact.value == "2" }));
    assert!(item
        .attribution_facts
        .iter()
        .any(|fact| { fact.field == "agent_ref" && fact.value == "grandchild-session" }));
    let agent_kind = item
        .attribution_facts
        .iter()
        .find(|fact| fact.field == "agent_kind")
        .expect("agent kind fact");
    assert_eq!(agent_kind.value, "codex_subagent");
    assert_eq!(
        agent_kind.display_label.as_deref(),
        Some("repair batch branch cleanup")
    );
    assert_eq!(
        agent_kind.display_label_source.as_deref(),
        Some("agent_label")
    );

    let local = item.clone();
    apply_upload_policy(
        SnapshotSource::Codex,
        std::slice::from_mut(&mut item),
        SnapshotUploadPolicy {
            session_attribution_enabled: true,
            session_attribution_labels_enabled: true,
            ..SnapshotUploadPolicy::default()
        },
    );
    assert!(item.attribution_facts.iter().any(|fact| {
        fact.field == "agent_kind"
            && fact.display_label.as_deref() == Some("repair batch branch cleanup")
            && fact.display_label_source.as_deref() == Some("agent_label")
    }));
    for policy in [
        SnapshotUploadPolicy {
            session_titles_enabled: false,
            session_attribution_enabled: true,
            session_attribution_labels_enabled: true,
            ..SnapshotUploadPolicy::default()
        },
        SnapshotUploadPolicy {
            session_attribution_enabled: true,
            session_attribution_labels_enabled: false,
            ..SnapshotUploadPolicy::default()
        },
    ] {
        let mut private = local.clone();
        apply_upload_policy(
            SnapshotSource::Codex,
            std::slice::from_mut(&mut private),
            policy,
        );
        let agent_kind = private
            .attribution_facts
            .iter()
            .find(|fact| fact.field == "agent_kind")
            .expect("agent kind remains as a content-free type fact");
        assert_eq!(agent_kind.display_label, None);
        assert_eq!(agent_kind.display_label_source, None);
    }

    let _ = fs::remove_dir_all(home);
}

#[test]
fn codex_created_thread_rows_restore_desktop_delegation_lineage() {
    let home = temp_dir("codex-created-thread-lineage");
    let codex_dir = home.join(".codex");
    let sessions_dir = codex_dir.join("sessions");
    fs::create_dir_all(&sessions_dir).expect("create sessions");
    let parent = "01a02589-5e24-7f10-8a93-a0c1968d8a3a";
    let child = "01a03e97-49cf-7460-9fd7-f7dbfd2f05e4";
    let all_local_child = "01a03e98-49cf-7460-9fd7-f7dbfd2f05e4";
    let nonfresh_child = "01a03e9a-49cf-7460-9fd7-f7dbfd2f05e4";
    let conflicting_child = "01a03e99-49cf-7460-9fd7-f7dbfd2f05e4";
    let conflicting_parent = "01a02590-5e24-7f10-8a93-a0c1968d8a3a";
    let untrusted_child = "01a03eae-2513-78f1-a5cc-b0fc720b3bac";
    let database = Connection::open(codex_dir.join("state_5.sqlite")).expect("open state db");
    database
        .execute_batch(
            "CREATE TABLE threads (\
                    id TEXT NOT NULL, title TEXT, tokens_used INTEGER NOT NULL,\
                    thread_source TEXT, first_user_message TEXT\
                );\
                CREATE TABLE thread_spawn_edges (\
                    parent_thread_id TEXT NOT NULL, child_thread_id TEXT NOT NULL\
                );",
        )
        .expect("create threads table");
    database
        .execute(
            "INSERT INTO threads VALUES (?1, 'Parent task', 10, 'vscode', 'ordinary prompt')",
            rusqlite::params![parent],
        )
        .expect("seed parent");
    database
        .execute(
            "INSERT INTO threads VALUES (?1, 'Child task', 10, 'agent_created_thread', ?2)",
            rusqlite::params![
                child,
                format!(
                    "<codex_delegation>\n  <source_thread_id>{parent}</source_thread_id>\n  <input>Take over the bounded task.</input>\n</codex_delegation>"
                )
            ],
        )
        .expect("seed child");
    database
        .execute(
            "INSERT INTO threads VALUES (?1, 'All-local child', 10, 'agent_created_thread', ?2)",
            rusqlite::params![
                all_local_child,
                format!(
                    "<codex_delegation>\n  <source_thread_id>{parent}</source_thread_id>\n  <input>Start a fresh bounded task.</input>\n</codex_delegation>"
                )
            ],
        )
        .expect("seed all-local child");
    database
        .execute(
            "INSERT INTO threads VALUES (?1, 'Non-fresh child', 10, 'agent_created_thread', ?2)",
            rusqlite::params![
                nonfresh_child,
                format!(
                    "<codex_delegation>\n  <source_thread_id>{parent}</source_thread_id>\n  <input>Start an ambiguous bounded task.</input>\n</codex_delegation>"
                )
            ],
        )
        .expect("seed non-fresh child");
    database
        .execute(
            "INSERT INTO threads VALUES (?1, 'Conflicting child', 10, 'agent_created_thread', ?2)",
            rusqlite::params![
                conflicting_child,
                format!(
                    "<codex_delegation>\n  <source_thread_id>{parent}</source_thread_id>\n  <input>Conflicting edge.</input>\n</codex_delegation>"
                )
            ],
        )
        .expect("seed conflicting child");
    database
        .execute(
            "INSERT INTO thread_spawn_edges VALUES (?1, ?2)",
            rusqlite::params![conflicting_parent, conflicting_child],
        )
        .expect("seed conflicting edge");
    database
        .execute(
            "INSERT INTO threads VALUES (?1, 'User task', 10, 'vscode', ?2)",
            rusqlite::params![
                untrusted_child,
                format!(
                    "<codex_delegation>\n  <source_thread_id>{parent}</source_thread_id>\n  <input>User-authored lookalike.</input>\n</codex_delegation>"
                )
            ],
        )
        .expect("seed untrusted lookalike");
    database
        .execute(
            "INSERT INTO threads VALUES ('01a03eb0-2513-78f1-a5cc-b0fc720b3bac', 'Pending task', 10, 'agent_created_thread', NULL)",
            [],
        )
        .expect("seed empty created thread");
    drop(database);

    let parent_values = [
        json!({"timestamp":"2026-08-26T15:00:00Z","type":"session_meta","payload":{"id":parent,"thread_source":"vscode","source":"vscode"}}),
        json!({"timestamp":"2026-08-26T15:00:01Z","type":"turn_context","payload":{"turn_id":"parent-turn","model":"gpt-5.6"}}),
        codex_test_token_line(
            "2026-08-26T15:00:02Z",
            None,
            (100, 80, 10, 2),
            Some((100, 80, 10, 2)),
        ),
        json!({"timestamp":"2026-08-26T15:00:03Z","type":"compacted","payload":{"replacement_history":[]}}),
        json!({"timestamp":"2026-08-26T15:10:01Z","type":"turn_context","payload":{"turn_id":"parent-later-turn","model":"gpt-5.6"}}),
        codex_test_token_line(
            "2026-08-26T15:10:02Z",
            None,
            (150, 115, 18, 3),
            Some((50, 35, 8, 1)),
        ),
    ];
    let parent_path = sessions_dir.join(format!("rollout-{parent}.jsonl"));
    fs::write(
        &parent_path,
        parent_values
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n")
            + "\n",
    )
    .expect("write parent rollout");

    let child_values = vec![
        json!({"timestamp":"2026-08-26T15:00:10Z","type":"session_meta","payload":{"id":child,"thread_source":"agent_created_thread","source":"vscode"}}),
        parent_values[0].clone(),
        parent_values[1].clone(),
        parent_values[2].clone(),
        parent_values[3].clone(),
        json!({"timestamp":"2026-08-26T15:01:01Z","type":"turn_context","payload":{"turn_id":"child-turn-1","model":"gpt-5.6"}}),
        codex_test_token_line(
            "2026-08-26T15:01:02Z",
            None,
            (130, 100, 15, 3),
            Some((30, 20, 5, 1)),
        ),
        json!({"timestamp":"2026-08-26T15:01:03Z","type":"compacted","payload":{"replacement_history":[]}}),
        json!({"timestamp":"2026-08-26T15:01:04Z","type":"turn_context","payload":{"turn_id":"child-turn-2","model":"gpt-5.6"}}),
        codex_test_token_line(
            "2026-08-26T15:01:05Z",
            None,
            (150, 115, 19, 4),
            Some((20, 15, 4, 1)),
        ),
    ];
    let path = sessions_dir.join(format!("rollout-{child}.jsonl"));
    fs::write(
        &path,
        child_values
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n")
            + "\n",
    )
    .expect("write child rollout");

    let all_local_path = sessions_dir.join(format!("rollout-{all_local_child}.jsonl"));
    let all_local_values = [
        json!({"timestamp":"2026-08-26T15:02:00.500Z","ordinal":0,"type":"session_meta","payload":{"id":all_local_child,"session_id":all_local_child,"timestamp":"2026-08-26T15:02:00Z","history_mode":"paginated","thread_source":"agent_created_thread","source":"vscode"}}),
        json!({"timestamp":"2026-08-26T15:02:00.501Z","ordinal":1,"type":"event_msg","payload":{"type":"task_started","turn_id":"01a03e98-5000-7000-8000-000000000001","trace_id":"0123456789abcdef0123456789abcdef","started_at":1_787_756_520_u64}}),
        json!({"timestamp":"2026-08-26T15:02:01Z","ordinal":2,"type":"turn_context","payload":{"turn_id":"01a03e98-5000-7000-8000-000000000001","model":"gpt-5.6"}}),
        codex_test_token_line(
            "2026-08-26T15:02:02Z",
            Some(3),
            (12, 8, 2, 1),
            Some((12, 8, 2, 1)),
        ),
        json!({"timestamp":"2026-08-26T15:02:03Z","ordinal":4,"type":"event_msg","payload":{"type":"task_complete","turn_id":"01a03e98-5000-7000-8000-000000000001"}}),
    ];
    fs::write(
        &all_local_path,
        all_local_values
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n")
            + "\n",
    )
    .expect("write all-local child rollout");

    let nonfresh_path = sessions_dir.join(format!("rollout-{nonfresh_child}.jsonl"));
    let nonfresh_values = [
        json!({"timestamp":"2026-08-26T15:03:00Z","type":"session_meta","payload":{"id":nonfresh_child,"thread_source":"agent_created_thread","source":"vscode"}}),
        json!({"timestamp":"2026-08-26T15:03:01Z","type":"turn_context","payload":{"turn_id":"ambiguous-child-turn","model":"gpt-5.6"}}),
        codex_test_token_line(
            "2026-08-26T15:03:02Z",
            None,
            (112, 88, 12, 2),
            Some((12, 8, 2, 1)),
        ),
    ];
    fs::write(
        &nonfresh_path,
        nonfresh_values
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n")
            + "\n",
    )
    .expect("write non-fresh child rollout");

    let without_edge = CodexTitleMetadata::default().session_sidecar_fingerprint(child);
    let mut metadata = CodexTitleMetadata::load_from_roots(std::slice::from_ref(&sessions_dir));
    metadata
        .state_threads
        .get_mut(all_local_child)
        .expect("all-local child state row")
        .make_mut()
        .created_at = Some("2026-08-26T15:02:00Z".to_string());
    // File binding reads the home's row; keep this fixture override in sync
    // with its merged row without changing the expected ownership proof.
    Arc::make_mut(
        metadata
            .root_sidecars
            .get_mut(&codex_dir)
            .expect("loaded Codex home"),
    )
    .threads
    .get_mut(all_local_child)
    .expect("all-local child home row")
    .make_mut()
    .created_at = Some("2026-08-26T15:02:00Z".to_string());
    assert_ne!(metadata.session_sidecar_fingerprint(child), without_edge);
    assert!(metadata.state_created_threads.contains(child));
    assert!(metadata.state_created_threads.contains(all_local_child));
    assert!(metadata.state_created_threads.contains(conflicting_child));
    assert!(!metadata.state_created_threads.contains(untrusted_child));
    assert_eq!(metadata.family_position(untrusted_child), None);
    assert_eq!(metadata.family_position(conflicting_child), None);
    assert!(metadata.spawn_parent_conflicts.contains(conflicting_child));
    assert!(!metadata.state_census_incomplete);
    let unresolved = parse_codex_test_with_metadata(&path, &metadata);
    assert!(unresolved.snapshots.is_empty());

    assert_eq!(unresolved.ownership_incomplete_file_count, 1);
    assert_eq!(unresolved.codex_parent_session_ref.as_deref(), Some(parent));
    let with_legacy_ledger = parse_codex_test_with_metadata(&path, &metadata);
    assert!(with_legacy_ledger.snapshots.is_empty());
    assert_eq!(with_legacy_ledger.ownership_incomplete_file_count, 1);

    let all_local = parse_codex_test_with_metadata(&all_local_path, &metadata);
    assert_eq!(all_local.recognized_usage_drop_count, 0);
    assert!(!all_local.zero_snapshot_usage_evidence);

    let all_local_item = all_local.snapshots.into_iter().next().expect("snapshot");
    let origin = all_local_item.origin.as_ref().expect("child origin");
    assert_eq!(origin.thread_source.as_deref(), Some("subagent"));
    assert_eq!(origin.parent_session_ref.as_deref(), Some(parent));
    assert!(all_local_item
        .attribution_facts
        .iter()
        .any(|fact| fact.field == "parent_session_ref" && fact.value == parent));
    assert!(all_local_item
        .attribution_facts
        .iter()
        .any(|fact| fact.field == "root_session_ref" && fact.value == parent));
    assert!(all_local_item
        .attribution_facts
        .iter()
        .any(|fact| fact.field == "spawn_depth" && fact.value == "1"));
    assert!(all_local_item
        .attribution_facts
        .iter()
        .any(|fact| fact.field == "agent_kind" && fact.value == "codex_subagent"));
    assert_eq!(
        (
            all_local_item.input_tokens,
            all_local_item.cache_read_tokens,
            all_local_item.output_tokens,
            all_local_item.request_count,
        ),
        (12, 8, 2, 1)
    );
    assert_eq!(all_local_item.first_turn_context_tokens, Some(12));

    let nonfresh = parse_codex_test_with_metadata(&nonfresh_path, &metadata);
    assert!(nonfresh.snapshots.is_empty());
    assert_eq!(nonfresh.recognized_usage_drop_count, 1);
    assert_eq!(nonfresh.ownership_incomplete_file_count, 1);
    assert_eq!(nonfresh.dropped_usage_record_count, 1);
    assert!(nonfresh.zero_snapshot_usage_evidence);

    let _ = fs::remove_dir_all(home);
}

#[test]
fn codex_created_thread_parent_rejects_untrusted_or_malformed_wrappers() {
    let parent = "01a02589-5e24-7f10-8a93-a0c1968d8a3a";
    let child = "01a03e97-49cf-7460-9fd7-f7dbfd2f05e4";
    let valid = format!(
        "<codex_delegation>\n  <source_thread_id>{parent}</source_thread_id>\n  <input>Task.</input>\n</codex_delegation>"
    );
    assert_eq!(
        codex_created_thread_parent(child, &valid).as_deref(),
        Some(parent)
    );
    assert_eq!(codex_created_thread_parent(parent, &valid), None);
    assert_eq!(
        codex_created_thread_parent(child, &format!("ordinary user text {valid}")),
        None
    );
    assert_eq!(
        codex_created_thread_parent(
            child,
            "<codex_delegation>\n  <source_thread_id>not-a-thread</source_thread_id>\n  <input>Task.</input>\n</codex_delegation>"
        ),
        None
    );
    assert_eq!(
        codex_created_thread_parent(
            child,
            &format!(
                "<codex_delegation>\n  <source_thread_id>{parent}</source_thread_id>\n  <input>Task.</input>\n</codex_delegation>\nextra"
            )
        ),
        None
    );
}

#[test]
fn claude_skill_evidence_separates_invocations_from_references() {
    let tool_use = |id: &str, name: &str, input: Value| json!({"type":"assistant","sessionId":"claude-skills","timestamp":"2026-10-18T06:00:00Z","message":{"id":format!("msg-{id}"),"role":"assistant","content":[{"type":"tool_use","id":id,"name":name,"input":input}]}});
    let mut accumulator = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
    for line in [
        tool_use("t1", "Skill", json!({"skill":"Repo-Task-Lifecycle"})),
        json!({"type":"assistant","sessionId":"claude-skills","attributionSkill":"repo-task-lifecycle","message":{"role":"assistant","content":[]}}),
        tool_use(
            "t2",
            "Read",
            json!({"file_path":"/u/.claude/plugins/cache/m/p/1.0.0/skills/Review/SKILL.md"}),
        ),
        tool_use(
            "t3",
            "Read",
            json!({"file_path":"/u/notes/x/SKILL.md.backup"}),
        ),
        tool_use(
            "t4",
            "Bash",
            json!({"command":"sed -n 1,20p /u/skills/a/README.md /u/skills/pdf/SKILL.md; await tools.foo(1)"}),
        ),
        tool_use(
            "t5",
            "Edit",
            json!({"file_path":"/u/skills/authoring/SKILL.md"}),
        ),
        // Casing variants of skills already seen: the invoked one and pdf.
        tool_use(
            "t7",
            "Read",
            json!({"file_path":"/u/.claude/skills/Repo-Task-Lifecycle/SKILL.md"}),
        ),
        tool_use("t8", "Read", json!({"file_path":"/u/skills/PDF/SKILL.md"})),
    ] {
        apply_claude_code_line(&line, &mut accumulator);
    }
    assert_eq!(
        accumulator.provider_skills.iter().collect::<Vec<_>>(),
        vec!["repo-task-lifecycle"]
    );
    // One spelling per skill, the one its `skill_id` fact hashes: backend
    // admission promotes these names by exact bytes.
    let summary = accumulator.activity_summary().expect("activity summary");
    assert_eq!(summary.skills, vec!["repo-task-lifecycle", "Review", "pdf"]);
    assert_eq!(
        summary.capability_collection_version.as_deref(),
        Some("agent_capability_usage:v2")
    );
    assert_eq!(summary.tool_calls, 0);
    assert!(summary.tool_counts.is_empty());
    let encoded = serde_json::to_string(&summary).expect("serialize");
    assert!(!encoded.contains("/u/"));

    // An unnamed reference keeps v1: this session cannot prove "no skill".
    apply_claude_code_line(
        &tool_use("t6", "Bash", json!({"command":"cat SKILL.md"})),
        &mut accumulator,
    );
    let summary = accumulator.activity_summary().expect("activity summary");
    assert_eq!(
        summary.capability_collection_version.as_deref(),
        Some("agent_capability_usage:v1")
    );

    // Bounded: one name past the wire cap is kept, so truncation shows.
    let mut accumulator = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
    for index in 0..40 {
        apply_claude_code_line(
            &tool_use(
                &format!("r{index}"),
                "Read",
                json!({"file_path": format!("/s/skill-{index:02}/SKILL.md")}),
            ),
            &mut accumulator,
        );
        accumulator.note_provider_skill(Some(format!("invoked-{index:02}")));
    }
    assert_eq!(accumulator.activity_skills.len(), MAX_ACTIVITY_SKILLS + 1);
    assert_eq!(
        accumulator.provider_skills.len(),
        crate::session_attribution::MAX_SKILL_FACTS + 1
    );
    let summary = accumulator.activity_summary().expect("activity summary");
    assert_eq!(summary.skills.len(), MAX_ACTIVITY_SKILLS);
}

#[test]
fn skill_detector_upgrade_republishes_retained_claude_history_once() {
    let home = temp_dir("claude-skill-detector-upgrade");
    let projects_root = home.join(".claude").join("projects");
    let project_dir = projects_root.join("-Users-dev-repo");
    fs::create_dir_all(&project_dir).expect("create project dir");
    let usage = |session_id: &str| json!({"timestamp":"2026-07-31T10:01:00Z","sessionId":session_id,"message":{"model":"claude-opus-4-8","usage":{"input_tokens":35,"output_tokens":8}}});
    let skilled = "55555555-6666-7777-8888-999999999999";
    let empty = "66666666-7777-8888-9999-aaaaaaaaaaaa";
    let read_skill = json!({"timestamp":"2026-07-31T10:02:00Z","type":"assistant","sessionId":skilled,"message":{"id":"msg-read","role":"assistant","content":[{"type":"tool_use","id":"read-1","name":"Read","input":{"file_path":"/u/.claude/skills/pdf/SKILL.md"}}]}});
    fs::write(
        project_dir.join(format!("{skilled}.jsonl")),
        format!("{}\n{read_skill}\n", usage(skilled)),
    )
    .expect("write skilled transcript");
    fs::write(
        project_dir.join(format!("{empty}.jsonl")),
        format!("{}\n", usage(empty)),
    )
    .expect("write empty transcript");
    let scan = |index: &mut ScanIndex, at: &str| {
        scan_source_roots(
            SnapshotSource::ClaudeCode,
            std::slice::from_ref(&projects_root),
            index,
            at,
            BACKFILL_WINDOW_DAYS,
        )
        .expect("scan")
    };
    let content_hash = |item: &SnapshotItem| {
        snapshot_content_hash(
            SnapshotSource::ClaudeCode,
            &item.source_session_id,
            &snapshot_semantic_component_hashes(SnapshotSource::ClaudeCode, item),
        )
    };

    let mut index = ScanIndex::default();
    let current = scan(&mut index, "2026-07-31T10:04:00Z");
    assert_eq!(current.snapshots.len(), 2);
    // Rewind the index to what the previous daemon left: the old scan
    // identity and a settled v1 body without Claude skill evidence.
    let mut previous = BTreeMap::new();
    for entry in index.files.values_mut() {
        let mut old = current
            .snapshots
            .iter()
            .find(|item| {
                item.source_file_fingerprint.as_deref()
                    == Some(entry.source_file_fingerprint.as_str())
            })
            .expect("indexed snapshot")
            .clone();
        let summary = old.activity_summary.as_mut().expect("activity summary");
        summary.capability_collection_version = Some("agent_capability_usage:v1".to_string());
        summary.skills.clear();
        entry.scan_identity_version = Some("claude_code_jsonl:v29".to_string());
        entry.source_file_fingerprint = format!("v29:{}", entry.source_file_fingerprint);
        entry.last_snapshot_fingerprint =
            Some(snapshot_fingerprint(SnapshotSource::ClaudeCode, &old));
        previous.insert(old.source_session_id.clone(), old);
    }

    let upgraded = scan(&mut index, "2026-07-31T10:05:00Z");
    assert_eq!(upgraded.semantic_noop_count, 0);
    assert_eq!(
        upgraded.snapshots.len(),
        2,
        "every retained session republishes"
    );
    for item in &upgraded.snapshots {
        let old = &previous[&item.source_session_id];
        assert_eq!(content_hash(item), content_hash(old));
        assert_eq!(
            (item.input_tokens, item.output_tokens),
            (old.input_tokens, old.output_tokens)
        );
        let summary = item.activity_summary.as_ref().expect("activity summary");
        assert_eq!(
            summary.capability_collection_version.as_deref(),
            Some("agent_capability_usage:v2")
        );
        let expected: &[&str] = if item.source_session_id == skilled {
            &["pdf"]
        } else {
            &[]
        };
        assert_eq!(summary.skills, expected);
    }
    let mut labels_off = upgraded.snapshots.clone();
    apply_upload_policy(
        SnapshotSource::ClaudeCode,
        &mut labels_off,
        SnapshotUploadPolicy {
            session_titles_enabled: true,
            workspace_labels_enabled: true,
            session_artifacts_enabled: true,
            session_attribution_enabled: false,
            session_attribution_labels_enabled: false,
        },
    );
    assert!(labels_off.iter().all(|item| item
        .activity_summary
        .as_ref()
        .is_some_and(|summary| summary.skills.is_empty())
        && item.attribution_facts.is_empty()));

    let settled = scan(&mut index, "2026-07-31T10:06:00Z");
    assert!(
        settled.snapshots.is_empty(),
        "converges after one republish"
    );

    let _ = fs::remove_dir_all(home);
}

#[test]
fn codex_activity_summary_counts_actions_without_uploading_content() {
    let path = temp_file("codex-activity-summary");
    let lines = vec![
        json!({"timestamp":"2026-08-02T06:00:00Z","type":"session_meta","payload":{"id":"activity-session"}}),
        json!({"timestamp":"2026-08-02T06:00:01Z","type":"response_item","payload":{"type":"function_call","name":"exec_command","arguments":"{\"cmd\":\"secret command\"}"}}),
        json!({"timestamp":"2026-08-02T06:00:02Z","type":"response_item","payload":{"type":"custom_tool_call","name":"exec","input":"await tools.exec_command({}); await tools.write_stdin({}); /skills/repo-task-lifecycle/SKILL.md; cat /c/skills/.system/imagegen/SKILL.md"}}),
        json!({"timestamp":"2026-08-02T06:00:03Z","type":"response_item","payload":{"type":"custom_tool_call","name":"apply_patch","input":"private patch content"}}),
        json!({"timestamp":"2026-08-02T06:00:04Z","type":"event_msg","payload":{"type":"patch_apply_end","changes":{"src/private.rs":{"unified_diff":"--- a/src/private.rs\n+++ b/src/private.rs\n-old\n+new\n"},"tests/secret.rs":{"unified_diff":"--- /dev/null\n+++ b/tests/secret.rs\n+test\n"}}}}),
        json!({"timestamp":"2026-08-02T06:00:05Z","type":"response_item","payload":{"type":"web_search_end"}}),
        json!({"timestamp":"2026-08-02T06:00:05.500Z","type":"response_item","payload":{"type":"function_call","name":"_get_pr_info","call_id":"mcp-call","arguments":"{}"}}),
        json!({"timestamp":"2026-08-02T06:00:06Z","type":"event_msg","payload":{"type":"mcp_tool_call_end","call_id":"mcp-call","app_name":"GitHub","action_name":"get_pr_info"}}),
        json!({"timestamp":"2026-08-02T06:00:06.500Z","type":"response_item","payload":{"type":"mcp_tool_call_end","invocation":{"server":"chrome_devtools","tool":"take_snapshot"},"result":{"Ok":{"content":[]}}}}),
        json!({"timestamp":"2026-08-02T06:00:07Z","type":"event_msg","payload":{"type":"sub_agent_activity","kind":"started"}}),
        json!({"timestamp":"2026-08-02T06:01:00Z","type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":10,"output_tokens":2,"request_count":1},"model":"gpt-5.6"}}}),
    ];
    fs::write(
        &path,
        lines
            .into_iter()
            .map(|line| line.to_string())
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .expect("write transcript");

    let item = parse_codex_jsonl_file(&path, "2026-08-02T06:02:00Z", "fp".to_string())
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot");
    let summary = item.activity_summary.as_ref().expect("activity summary");
    assert_eq!(summary.tool_calls, 6);
    assert_eq!(summary.shell_commands, 2);
    assert_eq!(summary.patch_operations, 1);
    assert_eq!(summary.changed_files, 2);
    assert_eq!(summary.lines_added, 2);
    assert_eq!(summary.lines_deleted, 1);
    assert_eq!(summary.web_searches, 1);
    assert_eq!(summary.mcp_calls, 2);
    assert_eq!(summary.subagent_spawns, 1);
    assert_eq!(summary.skills, vec!["imagegen", "repo-task-lifecycle"]);
    assert_eq!(
        summary.capability_collection_version.as_deref(),
        Some("agent_capability_usage:v2")
    );
    assert!(summary
        .mcp_tool_counts
        .iter()
        .any(|row| row.name == "GitHub.get_pr_info" && row.count == 1));
    assert!(summary
        .mcp_tool_counts
        .iter()
        .any(|row| row.name == "chrome_devtools.take_snapshot" && row.count == 1));
    let encoded = serde_json::to_string(summary).expect("serialize");
    assert!(!encoded.contains("src/private.rs"));
    assert!(!encoded.contains("secret command"));
    assert!(!encoded.contains("private patch content"));
    let tool_usage = |name: &str, count: u64| SnapshotToolUsage {
        name: name.to_string(),
        count,
    };
    // The reclassified `_get_pr_info` function_call is counted once, as MCP;
    // the `exec` transport wrapper is replaced by its nested tools.
    assert_eq!(
        item.tool_usage.as_deref(),
        Some(
            &[
                tool_usage("exec_command", 2),
                tool_usage("apply_patch", 1),
                tool_usage("mcp__GitHub__get_pr_info", 1),
                tool_usage("mcp__chrome_devtools__take_snapshot", 1),
                tool_usage("write_stdin", 1),
            ][..]
        )
    );
    assert!(!item.tool_usage_truncated);
    let wire = serde_json::to_string(&item).expect("serialize snapshot item");
    assert!(wire.contains("mcp__chrome_devtools__take_snapshot"));
    assert!(!wire.contains("secret command"));
    assert!(!wire.contains("private patch content"));
    assert!(!wire.contains("src/private.rs"));

    let original_fingerprint = item.snapshot_fingerprint.clone();
    let mut labels_disabled = item.clone();
    apply_upload_policy(
        SnapshotSource::Codex,
        std::slice::from_mut(&mut labels_disabled),
        SnapshotUploadPolicy {
            session_titles_enabled: true,
            session_attribution_enabled: true,
            session_attribution_labels_enabled: false,
            ..SnapshotUploadPolicy::default()
        },
    );
    assert!(labels_disabled
        .activity_summary
        .as_ref()
        .expect("activity summary")
        .skills
        .is_empty());
    assert_ne!(labels_disabled.snapshot_fingerprint, original_fingerprint);

    let _ = fs::remove_file(path);
}

fn parse_codex_activity_fixture(name: &str, lines: &[Value]) -> SnapshotItem {
    let path = temp_file(name);
    fs::write(
        &path,
        lines
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .expect("write transcript");
    let item = parse_codex_jsonl_file(&path, "2026-10-12T06:02:00Z", "fp".to_string())
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot");
    let _ = fs::remove_file(path);
    item
}

/// [regress] Paginated Codex history writes `item_completed` items instead of
/// the end events legacy history writes. Both spellings of one session give
/// the same activity summary and tool usage: an MCP call made directly (its
/// namespaced call and its completion) and one made from code mode (the
/// completion only) count once each, a repeated completion counts nothing,
/// and a patch, a web search and a started subagent count as before.
#[test]
fn codex_paginated_items_count_like_legacy_end_events() {
    let at = |s: u32| format!("2026-10-12T06:00:{s:02}Z");
    let line = |s: u32, kind: &str, payload: Value| json!({"timestamp": at(s), "type": kind, "payload": payload});
    let event = |s: u32, payload: Value| line(s, "event_msg", payload);
    let item = |s: u32, item: Value| event(s, json!({"type": "item_completed", "item": item}));
    let call = line(
        1,
        "response_item",
        json!({"type":"function_call","name":"search","namespace":"mcp__docs","call_id":"direct","arguments":"{}"}),
    );
    let output = line(
        3,
        "response_item",
        json!({"type":"function_call_output","call_id":"direct","output":"private output"}),
    );
    let diff = "--- a/src/private.rs\n+++ b/src/private.rs\n-old\n+new\n+more\n";
    let changes = json!({"src/private.rs": {"type": "update", "unified_diff": diff}});
    let header =
        json!({"timestamp":at(0),"type":"session_meta","payload":{"id":"paginated-session"}});
    let usage = event(
        9,
        json!({"type":"token_count","info":{"total_token_usage":{"input_tokens":10,"output_tokens":2},"model":"gpt-5.6"}}),
    );
    let legacy = [
        header.clone(),
        call.clone(),
        event(
            2,
            json!({"type":"mcp_tool_call_end","call_id":"direct","invocation":{"server":"docs","tool":"search"}}),
        ),
        output.clone(),
        event(
            4,
            json!({"type":"mcp_tool_call_end","call_id":"code","invocation":{"server":"browser","tool":"open"}}),
        ),
        event(5, json!({"type":"patch_apply_end","changes":changes})),
        event(6, json!({"type":"web_search_end"})),
        event(7, json!({"type":"sub_agent_activity","kind":"started"})),
        usage.clone(),
    ];
    let paginated = [
        header,
        call,
        item(
            2,
            json!({"type":"McpToolCall","id":"direct","server":"docs","tool":"search","arguments":{},"status":"completed"}),
        ),
        output,
        item(
            4,
            json!({"type":"McpToolCall","id":"code","server":"browser","tool":"open","arguments":{},"status":"completed"}),
        ),
        item(
            4,
            json!({"type":"McpToolCall","id":"code","server":"browser","tool":"open","arguments":{},"status":"completed"}),
        ),
        item(
            5,
            json!({"type":"FileChange","id":"patch","changes":changes,"status":"completed"}),
        ),
        item(
            6,
            json!({"type":"Extension","id":"web","kind":"web.search"}),
        ),
        item(
            7,
            json!({"type":"SubAgentActivity","id":"agent","kind":"started"}),
        ),
        item(
            8,
            json!({"type":"SubAgentActivity","id":"agent","kind":"completed"}),
        ),
        usage,
    ];
    let legacy = parse_codex_activity_fixture("codex-legacy-end-events", &legacy);
    let paginated = parse_codex_activity_fixture("codex-paginated-items", &paginated);
    let summary = paginated
        .activity_summary
        .as_ref()
        .expect("activity summary");
    assert_eq!(summary.mcp_calls, 2);
    assert_eq!(summary.patch_operations, 1);
    assert_eq!(summary.changed_files, 1);
    assert_eq!((summary.lines_added, summary.lines_deleted), (2, 1));
    assert_eq!(summary.web_searches, 1);
    assert_eq!(summary.subagent_spawns, 1);
    assert_eq!(
        serde_json::to_value(&paginated.activity_summary).unwrap(),
        serde_json::to_value(&legacy.activity_summary).unwrap(),
        "same summary as the legacy spelling"
    );
    assert_eq!(paginated.tool_usage, legacy.tool_usage);
    let wire = serde_json::to_string(&paginated).expect("serialize snapshot item");
    assert!(!wire.contains("src/private.rs"));
    assert!(!wire.contains("private output"));
}

#[test]
fn codex_namespaced_mcp_calls_keep_their_explicit_server_once() {
    let call = |call_id: &str, name: &str, namespace: Option<&str>| {
        let mut payload =
            json!({"type":"function_call","name":name,"call_id":call_id,"arguments":"{}"});
        if let Some(namespace) = namespace {
            payload["namespace"] = json!(namespace);
        }
        json!({"timestamp":"2026-10-12T06:00:01Z","type":"response_item","payload":payload})
    };
    let output = |call_id: &str| json!({"timestamp":"2026-10-12T06:00:01Z","type":"response_item","payload":{"type":"function_call_output","call_id":call_id,"output":"private output"}});
    let end = |call_id: &str, server: &str, meta: Value| json!({"timestamp":"2026-10-12T06:00:01Z","type":"event_msg","payload":{"type":"mcp_tool_call_end","call_id":call_id,"invocation":{"server":server,"tool":"js"},"result":{"Ok":{"_meta":meta}}}});
    let computer_use = json!({"codex/toolSurface":{"kind":"computerUse","backend":null}});
    let ns = Some("mcp__cua_repl");
    let lines = vec![
        json!({"timestamp":"2026-10-12T06:00:00Z","type":"session_meta","payload":{"id":"namespace-session"}}),
        // Bare tool name; the server is named only by the namespace.
        call("n1", "js", ns),
        output("n1"),
        // Already qualified, or prefixed with the same server: not re-prefixed.
        call("n2", "mcp__cua_repl__js", ns),
        output("n2"),
        call("n3", "cua_repl__js_reset", ns),
        // Absent namespace: the bare name stays an ordinary tool; no server
        // is inferred from the name or from the namespaced calls around it.
        call("b1", "js", None),
        output("b1"),
        // Conflicting, non-MCP and malformed namespaces are not applied.
        call("x1", "mcp__other__js", ns),
        call("x2", "spawn_agent", Some("multi_agent_v1")),
        call("x3", "js", Some("mcp__")),
        call("x4", "js", Some("mcp__a__b")),
        // Completion after the call, then a repeated completion.
        call("o1", "js", ns),
        end("o1", "cua_repl", computer_use.clone()),
        end("o1", "cua_repl", computer_use),
        output("o1"),
        // Completion before the call, with and without a namespace.
        end("o2", "cua_repl", json!({})),
        call("o2", "js", ns),
        end("o3", "node_repl", json!({})),
        call("o3", "js", None),
        output("o2"),
        output("o3"),
        call("e1", "exec_command", None),
        output("e1"),
        json!({"timestamp":"2026-10-12T06:01:00Z","type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":10,"output_tokens":2,"request_count":1},"model":"gpt-5.6"}}}),
    ];
    let item = parse_codex_activity_fixture("codex-mcp-namespace", &lines);

    let tool_usage = |name: &str, count: u64| SnapshotToolUsage {
        name: name.to_string(),
        count,
    };
    assert_eq!(
        item.tool_usage.as_deref(),
        Some(
            &[
                tool_usage("mcp__cua_repl__js", 4),
                tool_usage("js", 3),
                tool_usage("exec_command", 1),
                tool_usage("mcp__cua_repl__js_reset", 1),
                tool_usage("mcp__node_repl__js", 1),
                tool_usage("mcp__other__js", 1),
                tool_usage("spawn_agent", 1),
            ][..]
        )
    );
    let summary = item.activity_summary.as_ref().expect("activity summary");
    // Twelve function calls, each counted exactly once.
    assert_eq!(summary.tool_calls, 12);
    assert_eq!(summary.mcp_calls, 6);
    assert_eq!(summary.shell_commands, 1);
    fn count_of(rows: &[SnapshotActivityCount], name: &str) -> Option<u64> {
        rows.iter()
            .find(|row| row.name == name)
            .map(|row| row.count)
    }
    assert_eq!(count_of(&summary.mcp_tool_counts, "cua_repl.js"), Some(4));
    assert_eq!(
        count_of(&summary.mcp_tool_counts, "cua_repl.js_reset"),
        Some(1)
    );
    assert_eq!(count_of(&summary.mcp_tool_counts, "node_repl.js"), Some(1));
    assert_eq!(summary.mcp_tool_counts.len(), 3);
    assert_eq!(count_of(&summary.tool_counts, "js"), Some(3));
    assert_eq!(count_of(&summary.tool_counts, "mcp__other__js"), Some(1));
    // Capability comes only from the completion event's explicit tool
    // surface, once per call; the namespace alone adds none.
    assert_eq!(summary.capability_counts.len(), 1);
    assert_eq!(summary.capability_counts[0].capability_id, "computer.use");
    assert_eq!(summary.capability_counts[0].count, 1);
    assert!(!serde_json::to_string(&item)
        .expect("serialize")
        .contains("private output"));

    // Usage and accounting are independent of the namespace field.
    let stripped = lines
        .iter()
        .cloned()
        .map(|mut line| {
            if let Some(payload) = line.get_mut("payload").and_then(Value::as_object_mut) {
                payload.remove("namespace");
            }
            line
        })
        .collect::<Vec<_>>();
    let legacy = parse_codex_activity_fixture("codex-mcp-namespace-absent", &stripped);
    assert_eq!(
        (
            legacy.input_tokens,
            legacy.output_tokens,
            legacy.cache_read_tokens,
            legacy.reasoning_output_tokens,
            legacy.request_count,
        ),
        (
            item.input_tokens,
            item.output_tokens,
            item.cache_read_tokens,
            item.reasoning_output_tokens,
            item.request_count,
        )
    );
    assert_eq!(
        serde_json::to_value(&legacy.model_usage).expect("model usage"),
        serde_json::to_value(&item.model_usage).expect("model usage")
    );
    assert_eq!(
        serde_json::to_value(&legacy.usage_buckets).expect("usage buckets"),
        serde_json::to_value(&item.usage_buckets).expect("usage buckets")
    );
    assert_eq!(
        serde_json::to_value(&legacy.cost).expect("cost"),
        serde_json::to_value(&item.cost).expect("cost")
    );
    assert_eq!(legacy.attribution_facts, item.attribution_facts);
    let legacy_usage = legacy.tool_usage.as_deref().expect("legacy tool usage");
    assert!(legacy_usage
        .iter()
        .all(|row| row.name != "mcp__cua_repl__js_reset"));
    assert!(legacy_usage.iter().any(|row| row.name == "js"));
}

#[test]
fn tool_usage_wire_contract_per_source() {
    for capped in [false, true] {
        let path = temp_file("tool-usage-wire");
        let lines = {
            let mut lines = vec![
                json!({"timestamp":"2026-08-02T06:00:00Z","type":"session_meta","payload":{"id":"codex-tool-cap-session"}}),
            ];
            if capped {
                for _ in 0..3 {
                    lines.push(json!({"timestamp":"2026-08-02T06:00:01Z","type":"response_item","payload":{"type":"function_call","name":"exec_command","arguments":"{\"cmd\":\"never-upload\"}"}}));
                }
                for index in 0..MAX_TOOL_USAGE_NAMES {
                    lines.push(json!({"timestamp":"2026-08-02T06:00:02Z","type":"event_msg","payload":{"type":"mcp_tool_call_end","invocation":{"server":"fixture","tool":format!("tool_{index}"),"arguments":{"secret":"never-upload"}}}}));
                }
            }
            lines.push(json!({"timestamp":"2026-08-02T06:01:00Z","type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":10,"output_tokens":2,"request_count":1},"model":"gpt-5.6"}}}));
            lines
        };
        fs::write(
            &path,
            lines
                .into_iter()
                .map(|line| line.to_string())
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .expect("transcript");
        let items =
            parse_codex_jsonl_file(&path, "2026-08-02T07:02:00Z", "fp".into()).expect("parse");
        let item = &items[0];
        let usage = item.tool_usage.as_deref().expect("tool contract");
        assert_eq!(usage.len(), if capped { MAX_TOOL_USAGE_NAMES } else { 0 });
        assert_eq!(item.tool_usage_truncated, capped);
        if capped {
            assert_eq!(
                usage[0],
                SnapshotToolUsage {
                    name: "exec_command".into(),
                    count: 3
                }
            );
        }
        assert!(usage
            .iter()
            .all(|row| row.name.chars().count() <= MAX_TOOL_USAGE_NAME_LENGTH));
        let wire = serde_json::to_string(item).expect("wire");
        assert!(!wire.contains("never-upload"));
        if !capped {
            assert!(wire.contains("\"tool_usage\":[]"));
        }
        let _ = fs::remove_file(path);
    }
}

#[test]
fn codex_capability_activity_uses_only_allowlisted_tool_surface_metadata() {
    let path = temp_file("codex-capability-activity");
    let lines = vec![
        json!({"timestamp":"2026-08-02T06:00:00Z","type":"session_meta","payload":{"id":"capability-session"}}),
        json!({"timestamp":"2026-08-02T06:05:00Z","type":"event_msg","payload":{"type":"mcp_tool_call_end","invocation":{"server":"node_repl","tool":"js","arguments":{"secret":"never upload"}},"result":{"Ok":{"_meta":{"codex/toolSurface":{"kind":"browserUse","backend":"chrome"},"browserId":"private-browser"},"content":[{"type":"image","data":"private-image"}]}}}}),
        json!({"timestamp":"2026-08-02T07:05:00Z","type":"event_msg","payload":{"type":"mcp_tool_call_end","invocation":{"server":"node_repl","tool":"js"},"result":{"Ok":{"_meta":{"codex/toolSurface":{"kind":"browserUse","backend":"iab"}}}}}}),
        json!({"timestamp":"2026-08-02T07:06:00Z","type":"event_msg","payload":{"type":"mcp_tool_call_end","invocation":{"server":"node_repl","tool":"js"},"result":{"Ok":{"_meta":{"codex/toolSurface":{"kind":"computerUse","backend":null}}}}}}),
        json!({"timestamp":"2026-08-02T07:10:00Z","type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":10,"output_tokens":2,"request_count":1},"model":"gpt-5.6"}}}),
    ];
    fs::write(
        &path,
        lines
            .into_iter()
            .map(|line| line.to_string())
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .expect("write transcript");

    let item = parse_codex_jsonl_file(&path, "2026-08-02T07:11:00Z", "fp".to_string())
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot");
    let summary = item.activity_summary.as_ref().expect("activity summary");
    assert_eq!(summary.tool_calls, 3);
    assert_eq!(summary.mcp_calls, 3);
    assert_eq!(summary.capability_counts.len(), 3);
    assert!(summary.capability_counts.iter().any(|row| {
        row.capability_id == "browser.chrome"
            && row.raw_origin == "browser:chrome"
            && row.count == 1
    }));
    assert!(summary.capability_counts.iter().any(|row| {
        row.capability_id == "browser.in_app" && row.raw_origin == "browser:iab" && row.count == 1
    }));
    assert!(summary.capability_counts.iter().any(|row| {
        row.capability_id == "computer.use" && row.raw_origin == "computer-use" && row.count == 1
    }));
    assert_eq!(summary.capability_buckets.len(), 3);
    let encoded = serde_json::to_string(summary).expect("serialize");
    assert!(!encoded.contains("never upload"));
    assert!(!encoded.contains("private-browser"));
    assert!(!encoded.contains("private-image"));
    let _ = fs::remove_file(path);
}

#[test]
fn claude_capability_activity_normalizes_built_in_mcp_names_and_dedupes_tool_use_ids() {
    let path = temp_file("claude-capability-activity");
    let lines = vec![
        json!({"timestamp":"2026-08-02T06:00:00Z","type":"user","sessionId":"claude-capability-session","message":{"role":"user","content":"open the page"}}),
        json!({"timestamp":"2026-08-02T06:01:00Z","type":"assistant","sessionId":"claude-capability-session","requestId":"req-1","message":{"id":"msg-1","role":"assistant","model":"claude-opus-4-1","usage":{"input_tokens":10,"output_tokens":2},"content":[{"type":"tool_use","id":"tool-1","name":"mcp__claude-in-chrome__navigate","input":{"url":"https://private.example"}}]}}),
        json!({"timestamp":"2026-08-02T06:01:00Z","type":"assistant","sessionId":"claude-capability-session","requestId":"req-1","message":{"id":"msg-1","role":"assistant","model":"claude-opus-4-1","usage":{"input_tokens":10,"output_tokens":2},"content":[{"type":"tool_use","id":"tool-1","name":"mcp__claude-in-chrome__navigate","input":{"url":"https://private.example"}}]}}),
        json!({"timestamp":"2026-08-02T07:01:00Z","type":"assistant","sessionId":"claude-capability-session","requestId":"req-2","message":{"id":"msg-2","role":"assistant","model":"claude-opus-4-1","usage":{"input_tokens":5,"output_tokens":1},"content":[{"type":"tool_use","id":"tool-2","name":"mcp__Claude_Browser__computer","input":{"screenshot":"private"}},{"type":"tool_use","id":"tool-3","name":"mcp__computer-use__computer_batch","input":{"actions":["private"]}}]}}),
    ];
    fs::write(
        &path,
        lines
            .into_iter()
            .map(|line| line.to_string())
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .expect("write transcript");

    let item = parse_claude_code_jsonl_file(&path, "2026-08-02T07:02:00Z", "fp".to_string())
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot");
    let summary = item.activity_summary.as_ref().expect("activity summary");
    assert_eq!(summary.tool_calls, 0);
    assert_eq!(summary.mcp_calls, 0);
    assert_eq!(summary.capability_counts.len(), 3);
    assert!(summary.capability_counts.iter().any(|row| {
        row.capability_id == "browser.chrome"
            && row.raw_origin == "claude-in-chrome"
            && row.count == 1
    }));
    assert!(summary.capability_counts.iter().any(|row| {
        row.capability_id == "browser.claude_browser"
            && row.raw_origin == "Claude_Browser"
            && row.count == 1
    }));
    assert!(summary.capability_counts.iter().any(|row| {
        row.capability_id == "computer.use" && row.raw_origin == "computer-use" && row.count == 1
    }));
    assert_eq!(
        item.tool_usage.as_deref(),
        Some(
            &[
                SnapshotToolUsage {
                    name: "mcp__Claude_Browser__computer".to_string(),
                    count: 1,
                },
                SnapshotToolUsage {
                    name: "mcp__claude-in-chrome__navigate".to_string(),
                    count: 1,
                },
                SnapshotToolUsage {
                    name: "mcp__computer-use__computer_batch".to_string(),
                    count: 1,
                },
            ][..]
        )
    );
    assert!(!item.tool_usage_truncated);
    let encoded = serde_json::to_string(summary).expect("serialize");
    assert!(!encoded.contains("private.example"));
    assert!(!encoded.contains("screenshot"));
    assert!(!encoded.contains("actions"));
    let wire = serde_json::to_string(&item).expect("serialize snapshot item");
    assert!(wire.contains("mcp__claude-in-chrome__navigate"));
    assert!(!wire.contains("private.example"));
    assert!(!wire.contains("screenshot"));
    assert!(!wire.contains("actions"));
    let _ = fs::remove_file(path);
}

#[test]
fn scan_index_ignores_truncated_old_json_and_saves_natively() {
    let root = temp_dir("scan-index-recovery");
    let path = root.join("codex-scan-index.json");
    e2_pipeline_scan_fixture::bind_source_for_test(&path, SnapshotSource::Codex);
    e2_pipeline_scan_fixture::legacy_input_for_test(&path, br#"{"files":{"partial""#);
    let recovered = e2_pipeline_scan_fixture::load_source_for_test(&path, SnapshotSource::Codex)
        .expect("fresh publication adopts native custody")
        .0;
    assert!(recovered.files.is_empty());

    let mut replacement = ScanIndex {
        files: SharedMap::from([(
            "content-free-key".to_string(),
            ScanIndexEntry {
                codex_fragment: None,
                size_bytes: 42,
                modified_unix_seconds: 1_700_000_000,
                modified_unix_nanos: Some(1_700_000_000_000_000_000),
                source_file_fingerprint: "sha256:test".to_string(),
                last_snapshot_fingerprint: Some("sha256:snapshot".to_string()),

                scan_identity_version: Some(LOCAL_SCAN_INDEX_IDENTITY_VERSION.to_string()),
                ..manifest_index_entry(None)
            },
        )]),
        ..ScanIndex::default()
    };
    replacement
        .save_fixture(&path)
        .expect("save replacement index");

    assert_eq!(
        ScanIndex::load(&path)
            .expect("load replacement")
            .files
            .len(),
        1
    );
    let temp_path = path.with_extension(format!("json.{}.tmp", std::process::id()));
    assert!(!temp_path.exists());
    let _ = fs::remove_dir_all(root);
    crate::snapshots::state_v2::close_removed_routes_for_test();
}

/// [format] A typed unsettled flag with no cause survives load as unattributed.
/// Wrong-type JSON diagnostics were repaired only by the removed file reader.
#[test]
fn scan_index_load_keeps_unattributed_unsettled_upload() {
    let root = temp_dir("scan-index-malformed-unsettled-causes");
    for flag in [true, false] {
        let path = root.join(format!("claude-scan-index-{flag}.json"));
        // A fresh path takes generation 0; the save makes it 1.
        let mut index = ScanIndex {
            resume_after_path: Some("content-free-cursor".to_string()),
            ..ScanIndex::default()
        };
        index.bounded_sweep_had_unsettled_upload = flag;
        index.save_fixture(&path).expect("persist index");
        let saved = serde_json::to_value(&index).unwrap();
        let loaded = ScanIndex::load(&path).expect("a diagnostic leaf never fails load");
        assert!(path.exists(), "load preserves the index");
        assert_eq!(loaded.bounded_sweep_had_unsettled_upload, flag);
        assert_eq!(
            loaded.bounded_sweep_unsettled_cause_names(),
            if flag { vec!["unattributed"] } else { vec![] },
            "{flag}"
        );
        let reloaded = serde_json::to_value(&loaded).unwrap();
        assert_eq!(reloaded, saved);
        assert_eq!(loaded.generation, 1);
        assert_eq!(
            loaded.resume_after_path.as_deref(),
            Some("content-free-cursor")
        );
    }
    assert_eq!(
        fs::read_dir(&root)
            .expect("read index directory")
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains("corrupt"))
            .count(),
        0
    );
    let _ = fs::remove_dir_all(root);
    crate::snapshots::state_v2::close_removed_routes_for_test();
}

#[test]
fn scan_index_save_drops_only_a_syntactically_valid_corrupt_activity_witness() {
    let root = temp_dir("scan-index-corrupt-activity");
    let path = root.join("codex-scan-index-v2.json");
    let fingerprint = "a".repeat(64);
    let mut corrupt = ScanIndex {
        files: SharedMap::from([(
            "content-free-key".to_string(),
            manifest_index_entry(Some(&fingerprint)),
        )]),
        file_snapshot_fingerprints: SharedMap::from([(
            "content-free-key".to_string(),
            BTreeSet::from([fingerprint.clone()]),
        )]),
        snapshot_activity_at: SharedMap::from([(
            fingerprint,
            Some("syntactically-json-but-not-rfc3339".to_string()),
        )]),
        ..ScanIndex::default()
    };
    corrupt
        .save_fixture(&path)
        .expect("persist corrupt semantic clock");

    let recovered = ScanIndex::load(&path).expect("corrupt semantic clock should self-heal");
    assert_eq!(recovered.generation, 1);
    assert_eq!(recovered.file_snapshot_fingerprints.len(), 1);
    assert!(recovered.snapshot_activity_at.is_empty());
    assert_eq!(
        recovered.files["content-free-key"].source_file_fingerprint, "source",
        "the candidate gate re-reads a missing clock without a re-arm"
    );
    assert!(path.exists());
    assert_eq!(
        fs::read_dir(&root)
            .expect("read quarantine directory")
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains("corrupt"))
            .count(),
        0
    );
    let _ = fs::remove_dir_all(root);
    crate::snapshots::state_v2::close_removed_routes_for_test();
}

#[test]
fn quarantine_deadline_never_becomes_authoritative_after_clock_rollback() {
    let original_now = 1_000_000;
    let record = SnapshotQuarantineRecord {
        witness: snapshot_quarantine_witness(SnapshotSource::Codex),
        retry_after_unix_seconds: original_now
            + SNAPSHOT_QUARANTINE_RETRY_SECONDS.saturating_mul(2),
        upload_body_witness: None,
        failed_reconstruction_count: 1,
        disposition: SnapshotQuarantineDisposition::RetryPending,
    };
    assert!(snapshot_quarantine_deadline_is_bounded_at(
        &record,
        original_now
    ));
    assert!(!snapshot_quarantine_deadline_is_bounded_at(
        &record,
        original_now - 1
    ));
    let far_future = SnapshotQuarantineRecord {
        retry_after_unix_seconds: u64::MAX,
        ..record
    };
    assert!(!snapshot_quarantine_deadline_is_bounded_at(
        &far_future,
        original_now
    ));
}

#[test]
fn snapshot_admission_boundaries_match_backend_640_kib() {
    assert_eq!(MAX_SNAPSHOT_ITEM_WIRE_BYTES, 655_360);
    for (size, allowed) in [
        (128 * 1024, true),
        (128 * 1024 + 1, true),
        (640 * 1024, true),
        (655_361, false),
    ] {
        assert_eq!(size <= MAX_SNAPSHOT_ITEM_WIRE_BYTES, allowed);
    }
}

#[test]
fn admission_reoffer_reconstructs_terminal_file_through_existing_scanner() {
    let root = temp_dir("admission-reoffer-scanner");
    fs::create_dir_all(&root).unwrap();
    for id in ["refused", "healthy"] {
        fs::write(root.join(format!("{id}.jsonl")), format!(
            "{{\"type\":\"session\",\"id\":\"{id}\",\"timestamp\":\"2026-01-01T00:00:00Z\"}}\n{{\"type\":\"message\",\"timestamp\":\"2026-01-01T00:01:00Z\",\"message\":{{\"role\":\"assistant\",\"provider\":\"openai\",\"model\":\"gpt-5.4\",\"usage\":{{\"input\":12,\"output\":4}}}}}}\n"
        )).unwrap();
    }
    // Older than the receipt window, inside the first-read bound.
    let old_mtime = OffsetDateTime::parse("2026-09-01T00:02:00Z", &Rfc3339)
        .unwrap()
        .unix_timestamp() as u64;
    for id in ["refused", "healthy"] {
        fs::File::open(root.join(format!("{id}.jsonl")))
            .unwrap()
            .set_times(
                fs::FileTimes::new()
                    .set_modified(UNIX_EPOCH + std::time::Duration::from_secs(old_mtime)),
            )
            .unwrap();
    }
    let source = SnapshotSource::Pi;
    let mut index = ScanIndex::default();
    let first = scan_source_roots(
        source,
        std::slice::from_ref(&root),
        &mut index,
        "2026-10-05T00:00:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .unwrap();
    assert_eq!(first.snapshots.len(), 2);
    let refused = first
        .snapshots
        .iter()
        .find(|s| s.source_session_id == "refused")
        .unwrap();
    let healthy = first
        .snapshots
        .iter()
        .find(|s| s.source_session_id == "healthy")
        .unwrap();
    let mut record = snapshot_quarantine_record(source);
    record.witness.item_wire_byte_limit = 128 * 1024;
    record.retry_after_unix_seconds = 0;
    record.failed_reconstruction_count = MAX_SNAPSHOT_RECONSTRUCTION_FAILURES;
    record.disposition = SnapshotQuarantineDisposition::UnprovenTerminal;
    record.upload_body_witness = Some(snapshot_upload_body_witness(refused));
    index
        .quarantined_snapshot_fingerprints
        .insert(refused.snapshot_fingerprint.clone(), record);
    index.record_accepted_snapshot_fingerprints(&BTreeSet::from([healthy
        .snapshot_fingerprint
        .clone()]));
    let suppressed = scan_source_roots(
        source,
        std::slice::from_ref(&root),
        &mut index,
        "2026-10-05T00:01:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .unwrap();
    assert!(
        suppressed.snapshots.is_empty(),
        "unchanged terminal and accepted bodies were settled"
    );
    assert!(index.prepare_snapshot_admission_reoffer(50));
    let path = root.join("index.json");
    index
        .save_fixture_for_source(&path, SnapshotSource::Pi)
        .unwrap();
    index = ScanIndex::load(&path).unwrap();
    assert_eq!(
        index.bounded_sweep_unsettled_cause_names(),
        ["admission_reoffer"]
    );
    let replay = scan_source_roots(
        source,
        std::slice::from_ref(&root),
        &mut index,
        "2026-10-05T00:02:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .unwrap();
    assert_eq!(replay.snapshots.len(), 1);
    assert_eq!(replay.snapshots[0].source_session_id, "refused");
    assert_eq!(
        replay.snapshots[0].snapshot_fingerprint,
        refused.snapshot_fingerprint
    );
    assert_eq!(replay.snapshots[0].input_tokens, 12);
    assert!(index
        .accepted_snapshot_fingerprints
        .contains(&healthy.snapshot_fingerprint));
    let record = index
        .quarantined_snapshot_fingerprints
        .get_mut(&refused.snapshot_fingerprint)
        .unwrap();
    record.failed_reconstruction_count = 1;
    record.retry_after_unix_seconds = 0;
    assert!(index.snapshot_admission_reoffer_pending());
    let window = if index.snapshot_admission_reoffer_pending() {
        u64::MAX
    } else {
        7
    };
    let after_conflict = scan_source_roots(
        source,
        std::slice::from_ref(&root),
        &mut index,
        "2026-10-05T00:03:00Z",
        window,
    )
    .unwrap();
    assert_eq!(
        after_conflict.snapshots.len(),
        1,
        "old-mtime conflict body stays retryable beyond receipt window"
    );
    assert_eq!(
        after_conflict.snapshots[0].snapshot_fingerprint,
        refused.snapshot_fingerprint
    );
    let _ = fs::remove_dir_all(root);
}

#[test]
fn admission_reoffer_is_bounded_durable_and_preserves_terminal_disclosure() {
    let mut index = ScanIndex::default();
    let current = (0..61)
        .map(|n| format!("{n:064x}"))
        .collect::<BTreeSet<_>>();
    index
        .file_snapshot_fingerprints
        .insert("synthetic.jsonl".into(), current.clone());
    for fingerprint in &current {
        let mut record = snapshot_quarantine_record(SnapshotSource::Pi);
        record.witness.item_wire_byte_limit = 128 * 1024;
        record.disposition = SnapshotQuarantineDisposition::UnprovenTerminal;
        record.failed_reconstruction_count = MAX_SNAPSHOT_RECONSTRUCTION_FAILURES;
        record.retry_after_unix_seconds = 0;
        index
            .quarantined_snapshot_fingerprints
            .insert(fingerprint.clone(), record);
    }
    let accepted = format!("{:064x}", 60);
    index
        .accepted_snapshot_fingerprints
        .insert(accepted.clone());
    let absent = "e".repeat(64);
    let superseded = format!("{:064x}", 59);
    let mut absent_record = index.quarantined_snapshot_fingerprints[&superseded].clone();
    index
        .quarantined_snapshot_fingerprints
        .insert(absent.clone(), absent_record.clone());
    index
        .quarantined_snapshot_fingerprints
        .get_mut(&superseded)
        .unwrap()
        .disposition = SnapshotQuarantineDisposition::SupersededTerminal;
    // Deserialize actual old witness shape, with no admission policy field.
    let mut old = serde_json::to_value(&index).unwrap();
    for record in old["quarantined_snapshot_fingerprints"]
        .as_object_mut()
        .unwrap()
        .values_mut()
    {
        record["witness"]
            .as_object_mut()
            .unwrap()
            .remove("item_wire_byte_limit");
    }
    index = serde_json::from_value(old).unwrap();
    assert!(index.prepare_snapshot_admission_reoffer(50));
    assert_eq!(
        index
            .quarantined_snapshot_fingerprints
            .values()
            .filter(|r| r.failed_reconstruction_count == 0)
            .count(),
        50
    );
    assert!(index.snapshot_admission_reoffer_pending());
    let mut resumed: ScanIndex =
        serde_json::from_slice(&serde_json::to_vec(&index).unwrap()).unwrap();
    assert!(resumed.prepare_snapshot_admission_reoffer(50));
    assert!(
        !resumed.prepare_snapshot_admission_reoffer(50),
        "no second policy rearm"
    );
    assert_eq!(
        resumed.quarantined_snapshot_fingerprints[&absent],
        absent_record
    );
    assert_eq!(
        resumed.quarantined_snapshot_fingerprints[&superseded].disposition,
        SnapshotQuarantineDisposition::SupersededTerminal
    );
    assert!(resumed.accepted_snapshot_fingerprints.contains(&accepted));
    let rearmed = format!("{:064x}", 0);
    absent_record.witness.item_wire_byte_limit = MAX_SNAPSHOT_ITEM_WIRE_BYTES;
    resumed
        .quarantined_snapshot_fingerprints
        .insert(rearmed.clone(), absent_record);
    assert!(
        !resumed.prepare_snapshot_admission_reoffer(50),
        "four failures under new admission stay terminal"
    );
}

#[test]
fn historical_replay_preserves_absent_terminal_disclosure_and_counters() {
    let root = temp_dir("scan-index-replay-absent-terminals");
    let path = root.join("codex-scan-index-v3.json");
    let unproven = "a".repeat(64);
    let superseded = "b".repeat(64);
    let mut unproven_record = snapshot_quarantine_record(SnapshotSource::Codex);
    unproven_record.retry_after_unix_seconds = 0;
    unproven_record.failed_reconstruction_count = MAX_SNAPSHOT_RECONSTRUCTION_FAILURES;
    unproven_record.disposition = SnapshotQuarantineDisposition::UnprovenTerminal;
    let mut superseded_record = snapshot_quarantine_record(SnapshotSource::Codex);
    superseded_record.retry_after_unix_seconds = 0;
    superseded_record.disposition = SnapshotQuarantineDisposition::SupersededTerminal;
    let mut index = ScanIndex {
        quarantined_snapshot_fingerprints: BTreeMap::from([
            (unproven.clone(), unproven_record),
            (superseded.clone(), superseded_record),
        ]),
        ..ScanIndex::default()
    };

    index.prepare_historical_replay("replay-r3".to_string());
    index.retain_quarantined_fingerprints(&BTreeMap::new());
    assert_eq!(index.snapshot_unproven_terminal_count(), 1);
    assert_eq!(index.snapshot_superseded_terminal_count(), 1);
    index
        .save_fixture(&path)
        .expect("persist replay-safe terminals");

    let restarted = ScanIndex::load(&path).expect("reload replay-safe terminals");
    assert_eq!(restarted.snapshot_unproven_terminal_count(), 1);
    assert_eq!(restarted.snapshot_superseded_terminal_count(), 1);
    assert!(restarted
        .quarantined_snapshot_fingerprints
        .contains_key(&unproven));
    assert!(restarted
        .quarantined_snapshot_fingerprints
        .contains_key(&superseded));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn large_scan_index_save_preserves_bytes_and_generation_fence() {
    let root = temp_dir("large-scan-index-durability");
    let path = root.join("scan-index.json");
    let mut index = ScanIndex {
        resume_after_path: Some("synthetic-checkpoint".repeat(4096)),
        ..ScanIndex::default()
    };
    index.save_fixture(&path).expect("save large generation");
    assert_eq!(
        serde_json::to_vec(&ScanIndex::load(&path).expect("read durable index")).unwrap(),
        serde_json::to_vec(&index).unwrap()
    );
    let mut stale = ScanIndex::load(&path).expect("load stale generation");
    let mut winner = ScanIndex::load(&path).expect("load winning generation");
    winner.resume_after_path = Some("replacement-checkpoint".repeat(8192));
    winner.save_fixture(&path).expect("save larger replacement");
    stale
        .save_fixture(&path)
        .expect_err("stale generation stays fenced");
    assert_eq!(
        serde_json::to_vec(&ScanIndex::load(&path).expect("read winning graph")).unwrap(),
        serde_json::to_vec(&winner).unwrap()
    );
    let observed = ScanIndex::load(&path).expect("reload winning generation");
    assert_eq!(observed.generation, 2);
    assert_eq!(observed.resume_after_path, winner.resume_after_path);
    let temp_path = path.with_extension(format!("json.{}.tmp", std::process::id()));
    assert!(!temp_path.exists());
    let _ = fs::remove_dir_all(root);
    crate::snapshots::state_v2::close_removed_routes_for_test();
}

pub(super) fn test_candidate(path: PathBuf) -> CandidateFile {
    let scan_root = path
        .parent()
        .unwrap_or_else(|| Path::new("/"))
        .to_path_buf();
    CandidateFile {
        physical_identity: None,
        scan_root,
        path,
        size_bytes: 0,
        modified_unix_seconds: 0,
        modified_unix_nanos: 0,
        source_file_fingerprint: String::new(),
        legacy_source_file_fingerprint: String::new(),
        legacy_config_reconciliation_required: false,
        opened_object_identity: String::new(),
        fingerprint_changed_nanos: 0,
        fingerprint_birth_nanos: 0,
        withheld_content_stamp: None,
    }
}

#[test]
fn frozen_sweep_visits_every_preexisting_key_despite_sustained_tail_churn() {
    let root = Path::new("/opaque-root");
    let preexisting = [
        "a.jsonl", "b.jsonl", "c.jsonl", "d.jsonl", "e.jsonl", "f.jsonl",
    ];
    let mut cursor = None;
    let mut upper_bound = None;
    let mut visited = BTreeSet::new();
    for cycle in 0..3 {
        let mut selection = BoundedCandidateSelection::new(cursor.clone(), upper_bound.clone(), 2);
        for name in preexisting {
            selection.insert(test_candidate(root.join(name)));
        }
        for tail in 0..cycle {
            selection.insert(test_candidate(root.join(format!("z-{tail}.jsonl"))));
        }
        let (selected, complete, next_cursor, next_upper_bound) =
            selection.finish(preexisting.len() + cycle);
        visited.extend(selected.into_iter().filter_map(|candidate| {
            candidate
                .path
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_string)
        }));
        cursor = next_cursor;
        upper_bound = next_upper_bound;
        assert_eq!(complete, cycle == 2);
    }
    assert_eq!(
        visited,
        preexisting.into_iter().map(str::to_string).collect()
    );
}

#[test]
fn upload_context_without_receipt_stays_owed_and_reads_nothing_under_any_context() {
    let root = temp_dir("upload-context-aba");
    let path = root.join("session-019e2700-1111-7000-9000-111111111111.jsonl");
    fs::write(
        &path,
        concat!(
            "{\"type\":\"session\",\"session_id\":\"019e2700-1111-7000-9000-111111111111\",\"cwd\":\"/tmp/ottto\",\"timestamp\":\"2026-07-22T08:00:00Z\"}\n",
            "{\"type\":\"message_end\",\"message\":{\"provider\":\"openai\",\"model\":\"gpt-5.4\",\"api\":\"responses\",\"timestamp\":1784707201000,\"usage\":{\"input\":12,\"output\":4,\"cacheRead\":0,\"cacheWrite\":0}}}\n"
        ),
    )
    .expect("write fixture");
    let mut index = ScanIndex::default();

    let mut scan_with_context = |context: &str| {
        index.activate_upload_context(context.to_string());
        let mut result = scan_source_roots_with_limit(
            SnapshotSource::Pi,
            std::slice::from_ref(&root),
            &mut index,
            "2026-07-22T08:02:00Z",
            BACKFILL_WINDOW_DAYS,
            MAX_BACKFILL_FILES_PER_SOURCE,
        )
        .expect("scan");
        finalize_scan_after_policy(SnapshotSource::Pi, &mut result, &mut index);
        result
    };

    // No ACK, no receipt: a complete census alone proves nothing, so the
    // file stays owed under every context until its own receipt exists.
    // Owed proof selects no read: neither the same context again nor a
    // new one reads the closed file (forward-only).
    assert_eq!(scan_with_context("context-a").scanned_file_count, 1);
    assert_eq!(scan_with_context("context-a").scanned_file_count, 0);
    assert_eq!(scan_with_context("context-b").scanned_file_count, 0);
    assert!(index.file_upload_context_requires_adoption(&local_index_key(&path)));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn historical_replay_generation_clears_once_then_resumes_its_frozen_cursor() {
    let mut index = ScanIndex {
        files: SharedMap::from([("old.jsonl".to_string(), manifest_index_entry(Some("old")))]),
        resume_after_path: Some("page-one.jsonl".to_string()),
        resume_upper_bound_path: Some("page-three.jsonl".to_string()),
        ..ScanIndex::default()
    };
    index.prepare_historical_replay("replay-v1".to_string());
    assert!(index.files.is_empty());
    assert!(index.resume_after_path.is_none());

    index.files.insert(
        "page-one.jsonl".to_string(),
        manifest_index_entry(Some("accepted-page-one")),
    );
    index.resume_after_path = Some("page-one.jsonl".to_string());
    index.resume_upper_bound_path = Some("page-three.jsonl".to_string());
    index.prepare_historical_replay("replay-v1".to_string());
    assert!(index.files.contains_key("page-one.jsonl"));
    assert_eq!(
        index.resume_after_path.as_deref(),
        Some("page-one.jsonl"),
        "a restart of the same replay generation resumes instead of clearing"
    );

    index.prepare_historical_replay("replay-v2".to_string());
    assert!(index.files.is_empty());
    assert!(index.resume_after_path.is_none());
}

#[test]
fn opened_replacement_is_rechecked_against_the_frozen_lookback_window() {
    let root = temp_dir("opened-object-age-recheck");
    let path = root.join("session.jsonl");
    fs::write(&path, b"{}\n").expect("write recent discovery object");
    let census_at = rfc3339_unix_seconds("2026-07-31T00:00:00Z");
    let mut census = ScanCensus::default();
    let mut candidate = candidate_from_traversal_path(
        SnapshotSource::Pi,
        ScanTraversalPath {
            scan_root: root.clone(),
            path: path.clone(),
            census_member: true,
            watcher_hint: false,
        },
        &mut census,
        census_at,
        BACKFILL_WINDOW_DAYS,
        &mut crate::snapshots::CandidateDiscovery::new(&mut ScanIndex::default(), None),
    )
    .expect("recent path is discovered");

    let replacement = fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("open replacement");
    replacement
        .set_times(
            fs::FileTimes::new()
                .set_modified(UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000)),
        )
        .expect("restore replacement to old mtime");
    drop(replacement);
    open_candidate_file(SnapshotSource::Pi, &mut candidate).expect("open exact replacement object");

    assert!(
        !opened_candidate_is_within_frozen_window(&candidate, census_at, BACKFILL_WINDOW_DAYS,),
        "eligibility must follow the opened object's mtime"
    );
    let _ = fs::remove_dir_all(root);
}

#[cfg(unix)]
#[test]
fn opened_object_identity_moves_on_middle_rewrite_with_size_and_mtime_restored() {
    use std::io::Write;

    let root = temp_dir("opened-object-middle-rewrite");
    let path = root.join("session.jsonl");
    fs::write(&path, vec![b'a'; FILE_CONTENT_SAMPLE_BYTES * 3]).expect("write original content");
    let original_metadata = fs::metadata(&path).expect("original metadata");
    let mut first = test_candidate(path.clone());
    open_candidate_file(SnapshotSource::ClaudeCode, &mut first).expect("open first content");

    let mut rewrite = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("open middle rewrite");
    rewrite
        .seek(SeekFrom::Start((FILE_CONTENT_SAMPLE_BYTES + 128) as u64))
        .expect("seek middle");
    rewrite
        .write_all(b"changed-middle")
        .expect("rewrite middle");
    rewrite.sync_all().expect("sync middle rewrite");
    let times = [
        libc::timespec {
            tv_sec: original_metadata.atime(),
            tv_nsec: original_metadata.atime_nsec(),
        },
        libc::timespec {
            tv_sec: original_metadata.mtime(),
            tv_nsec: original_metadata.mtime_nsec(),
        },
    ];
    assert_eq!(
        unsafe { libc::futimens(rewrite.as_raw_fd(), times.as_ptr()) },
        0
    );
    drop(rewrite);

    let mut second = test_candidate(path);
    open_candidate_file(SnapshotSource::ClaudeCode, &mut second).expect("open rewritten file");
    assert_eq!(first.size_bytes, second.size_bytes);
    assert_eq!(first.modified_unix_nanos, second.modified_unix_nanos);
    assert_ne!(first.opened_object_identity, second.opened_object_identity);
    let _ = fs::remove_dir_all(root);
}

#[cfg(unix)]
#[test]
fn scanner_allows_one_configured_root_symlink_but_not_nested_symlinks() {
    use std::os::unix::fs::symlink;

    let parent = temp_dir("scan-configured-root-symlink");
    let real_root = parent.join("real-sessions");
    let configured_root = parent.join("configured-sessions");
    fs::create_dir_all(&real_root).expect("create real scan root");
    fs::write(
        real_root.join("session.jsonl"),
        concat!(
            "{\"type\":\"session\",\"session_id\":\"019e2700-1111-7000-9000-111111111111\",\"cwd\":\"/tmp/ottto\",\"timestamp\":\"2026-07-22T08:00:00Z\"}\n",
            "{\"type\":\"message_end\",\"message\":{\"provider\":\"openai\",\"model\":\"gpt-5.4\",\"api\":\"responses\",\"timestamp\":1784707201000,\"usage\":{\"input\":12,\"output\":4,\"cacheRead\":0,\"cacheWrite\":0}}}\n"
        ),
    )
    .expect("write transcript");
    symlink(&real_root, &configured_root).expect("create configured root symlink");

    let mut index = ScanIndex::default();
    let scan = scan_source_roots_with_limit(
        SnapshotSource::Pi,
        std::slice::from_ref(&configured_root),
        &mut index,
        "2026-07-22T08:02:00Z",
        BACKFILL_WINDOW_DAYS,
        MAX_BACKFILL_FILES_PER_SOURCE,
    )
    .expect("trusted configured root is resolved once");
    assert!(scan.census_complete);
    assert_eq!(scan.symlink_rejected_count, 0);
    assert_eq!(scan.snapshots.len(), 1);
    assert_eq!(index.files.len(), 1);

    let _ = fs::remove_dir_all(parent);
}

#[cfg(unix)]
#[test]
fn opened_candidate_cannot_escape_through_replaced_intermediate_directory() {
    use std::os::unix::fs::symlink;

    let root = temp_dir("scan-intermediate-root");
    let outside = temp_dir("scan-intermediate-outside");
    let nested = root.join("nested");
    fs::create_dir_all(&nested).expect("nested root");
    fs::write(nested.join("session.jsonl"), b"{}\n").expect("inside transcript");
    fs::write(outside.join("session.jsonl"), b"{\"outside\":true}\n").expect("outside transcript");
    let mut candidate = test_candidate(nested.join("session.jsonl"));
    candidate.scan_root = root.clone();

    fs::rename(&nested, root.join("nested-original")).expect("move discovered directory");
    symlink(&outside, &nested).expect("replace intermediate component with symlink");
    open_candidate_file(SnapshotSource::ClaudeCode, &mut candidate)
        .expect_err("component-wise O_NOFOLLOW must reject the escape");

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(outside);
}

#[test]
fn quarantined_entities_are_excluded_from_non_vacuous_manifest() {
    let keep = "a".repeat(64);
    let quarantine = "b".repeat(64);
    let mut index = ScanIndex {
        file_snapshot_fingerprints: SharedMap::from([(
            "opaque-file".to_string(),
            BTreeSet::from([keep.clone(), quarantine.clone()]),
        )]),
        snapshot_activity_at: SharedMap::from([(
            keep.clone(),
            Some("2050-01-01T00:00:00Z".to_string()),
        )]),
        quarantined_snapshot_fingerprints: BTreeMap::from([(
            quarantine.clone(),
            snapshot_quarantine_record(SnapshotSource::Codex),
        )]),
        ..ScanIndex::default()
    };
    let manifest = index.manifest(SnapshotSource::Codex, 183);
    assert_eq!(manifest.entity_count, 1);

    index
        .snapshot_activity_at
        .insert(quarantine.clone(), Some("2050-01-01T00:00:00Z".to_string()));
    index.retain_quarantined_fingerprints(&BTreeMap::new());
    assert_eq!(index.manifest(SnapshotSource::Codex, 183).entity_count, 2);
}

/// [regress] A release label keeps the deadline; a contract change retries.
#[test]
fn scan_index_retries_same_fingerprint_after_quarantine_contract_upgrade() {
    let path = PathBuf::from("/opaque/session.jsonl");
    let fingerprint = "e".repeat(64);
    let candidate = CandidateFile {
        physical_identity: None,
        scan_root: PathBuf::from("/opaque"),
        path: path.clone(),
        size_bytes: 42,
        modified_unix_seconds: 7,
        modified_unix_nanos: 7_000_000_001,
        source_file_fingerprint: "same-source-file".to_string(),
        legacy_source_file_fingerprint: "legacy".to_string(),
        legacy_config_reconciliation_required: false,
        opened_object_identity: "opened".to_string(),
        fingerprint_changed_nanos: 0,
        fingerprint_birth_nanos: 0,
        withheld_content_stamp: None,
    };
    let mut stale_witness = snapshot_quarantine_witness(SnapshotSource::Codex);
    stale_witness.collector_version.push_str("-old");
    let mut index = ScanIndex {
        files: SharedMap::from([(
            local_index_key(&path),
            ScanIndexEntry {
                codex_fragment: None,
                size_bytes: candidate.size_bytes,
                modified_unix_seconds: candidate.modified_unix_seconds,
                modified_unix_nanos: Some(candidate.modified_unix_nanos),
                source_file_fingerprint: candidate.source_file_fingerprint.clone(),
                last_snapshot_fingerprint: Some("group".to_string()),
                last_upload_body_witness: None,
                effective_upload_body_witness_revision: 0,
                scan_identity_version: Some(LOCAL_SCAN_INDEX_IDENTITY_VERSION.to_string()),
                codex_joined_member_set: None,
                codex_captured_joined_member_set: None,
                codex_protected_owner: None,
                codex_applied_tier_receipt: None,
                codex_applied_tier_receipt_required: false,
                codex_captured_tier_receipt: None,
                codex_captured_tier_receipt_required: false,
                codex_captured_uncommitted: false,
                codex_counting_v2: false,
                codex_counting_owner: None,
                opened_changed_nanos: 0,
                opened_birth_nanos: 0,
                upload_context_receipt: None,
            },
        )]),
        file_snapshot_fingerprints: SharedMap::from([(
            local_index_key(&path),
            BTreeSet::from([fingerprint.clone()]),
        )]),
        snapshot_activity_at: SharedMap::from([(
            fingerprint.clone(),
            Some("2050-01-01T00:00:00Z".to_string()),
        )]),
        quarantined_snapshot_fingerprints: BTreeMap::from([(
            fingerprint,
            SnapshotQuarantineRecord {
                witness: stale_witness,
                retry_after_unix_seconds: u64::MAX,
                upload_body_witness: None,
                failed_reconstruction_count: 1,
                disposition: SnapshotQuarantineDisposition::RetryPending,
            },
        )]),
        ..ScanIndex::default()
    };
    index.activate_quarantine_witness(SnapshotSource::Codex);
    assert_eq!(
        index.candidate_decision(&candidate),
        CandidateDecision::Skip
    );
    index
        .quarantined_snapshot_fingerprints
        .values_mut()
        .next()
        .unwrap()
        .witness
        .contract
        .push_str("-old");
    assert_eq!(
        index.candidate_decision(&candidate),
        CandidateDecision::Parse
    );
}

#[test]
fn claude_authority_quarantine_is_durable_and_retries_on_change_or_deadline() {
    let root_session_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let root = temp_dir("claude-authority-quarantine-retry");
    let transcript = root.join(format!("{root_session_id}.jsonl"));
    fs::write(&transcript, "{}\n").expect("write authority retry transcript");
    let current_revision = "a".repeat(64);
    let witness = ClaudeUsageFamilyWitness {
        evidence_fingerprint: "provider-evidence".to_string(),
        member_request_id_fingerprints: BTreeMap::from([(
            root_session_id.to_string(),
            "requests".to_string(),
        )]),
        member_occurrence_fingerprints: BTreeMap::from([(
            root_session_id.to_string(),
            "occurrences".to_string(),
        )]),
        assigned_request_id_fingerprints: BTreeMap::from([(
            root_session_id.to_string(),
            "assigned".to_string(),
        )]),
        legacy_excluded_request_id_hashes: BTreeMap::new(),
        legacy_exclusion_evidence_fingerprint: None,
        legacy_owner_roots: BTreeSet::new(),
    };
    let witness_fingerprint = claude_usage_family_witness_fingerprint(&witness);
    let mut candidate = test_candidate(transcript.clone());
    candidate.source_file_fingerprint = current_revision.clone();
    let mut entry = manifest_index_entry(Some(&"b".repeat(64)));
    entry.size_bytes = candidate.size_bytes;
    entry.modified_unix_seconds = candidate.modified_unix_seconds;
    entry.modified_unix_nanos = Some(candidate.modified_unix_nanos);
    entry.source_file_fingerprint = current_revision.clone();
    entry.scan_identity_version = Some(LOCAL_SCAN_INDEX_IDENTITY_VERSION.to_string());
    let mut index = ScanIndex::default();
    index.files.insert(local_index_key(&transcript), entry);
    index
        .claude_usage_family_witnesses
        .insert(root_session_id.to_string(), witness);
    index.claude_usage_authority_quarantine.insert(
        root_session_id.to_string(),
        ClaudeUsageAuthorityQuarantineRecord {
            proof_correction: None,
            contract: CLAUDE_USAGE_AUTHORITY_QUARANTINE_CONTRACT_VERSION.to_string(),
            proven_witness_fingerprint: witness_fingerprint.clone(),
            member_source_file_fingerprints: BTreeMap::from([(
                root_session_id.to_string(),
                current_revision,
            )]),
            failed_reconstruction_count: 1,
            disposition: ClaudeUsageAuthorityQuarantineDisposition::RetryPending,
            retry_after_unix_seconds: claude_usage_authority_retry_deadline(
                root_session_id,
                &witness_fingerprint,
            ),
        },
    );

    assert_eq!(
        index.candidate_decision(&candidate),
        CandidateDecision::Skip
    );
    index.activate_effective_upload_body_witness_revision(1);
    assert_eq!(
        index.candidate_decision(&candidate),
        CandidateDecision::Skip,
        "held family retry gate takes precedence over projection adoption"
    );
    let index_path = root.join("scan-index.json");
    index
        .save_fixture(&index_path)
        .expect("persist authority quarantine");
    let mut loaded = ScanIndex::load(&index_path).expect("reload authority quarantine");
    loaded.activate_effective_upload_body_witness_revision(1);
    assert_eq!(
        loaded.candidate_decision(&candidate),
        CandidateDecision::Skip
    );

    for terminal in [false, true] {
        let mut held = loaded.clone();
        if terminal {
            let record = held
                .claude_usage_authority_quarantine
                .get_mut(root_session_id)
                .unwrap();
            record.failed_reconstruction_count = MAX_CLAUDE_USAGE_AUTHORITY_FAILURES;
            record.disposition = ClaudeUsageAuthorityQuarantineDisposition::UnprovenTerminal;
            record.retry_after_unix_seconds = 0;
        }
        let original = held.files[&local_index_key(&transcript)]
            .source_file_fingerprint
            .clone();
        for tick in 0..2 {
            // Isolate two fresh-generation boundaries; actual census/usage
            // fixtures below separately exercise queue completion.
            held.traversal = None;
            ensure_bounded_traversal(
                SnapshotSource::ClaudeCode,
                std::slice::from_ref(&root),
                &mut held,
                &format!("2026-08-20T10:0{tick}:00Z"),
                BACKFILL_WINDOW_DAYS,
            );
            assert_eq!(
                held.files[&local_index_key(&transcript)].source_file_fingerprint,
                original
            );
            assert_eq!(
                held.candidate_decision(&candidate),
                CandidateDecision::Skip,
                "fresh census must preserve authority quarantine retry/terminal gates"
            );
        }
    }
    let mut malformed = loaded.clone();
    malformed
        .claude_usage_authority_quarantine
        .get_mut(root_session_id)
        .unwrap()
        .proven_witness_fingerprint = "f".repeat(64);
    assert_eq!(
        malformed.candidate_decision(&candidate),
        CandidateDecision::Parse,
        "an unbound stale authority proof does not hold its family"
    );

    let mut changed = candidate.clone();
    changed.source_file_fingerprint = "d".repeat(64);
    assert_eq!(
        loaded.candidate_decision(&changed),
        CandidateDecision::Parse
    );
    loaded
        .claude_usage_authority_quarantine
        .get_mut(root_session_id)
        .expect("loaded authority quarantine")
        .retry_after_unix_seconds = 0;
    assert_eq!(
        loaded.candidate_decision(&candidate),
        CandidateDecision::Parse
    );
    let terminal = loaded
        .claude_usage_authority_quarantine
        .get_mut(root_session_id)
        .expect("loaded authority quarantine");
    terminal.failed_reconstruction_count = MAX_CLAUDE_USAGE_AUTHORITY_FAILURES;
    terminal.disposition = ClaudeUsageAuthorityQuarantineDisposition::UnprovenTerminal;
    assert_eq!(
        loaded.candidate_decision(&candidate),
        CandidateDecision::Skip,
        "terminal loss does not retry unchanged evidence forever"
    );
    assert_eq!(
        loaded.candidate_decision(&changed),
        CandidateDecision::Parse,
        "terminal loss still retries immediately after family evolution"
    );

    let _ = fs::remove_dir_all(root);
}

#[test]
fn claude_authority_preflight_identity_fence_is_family_scoped() {
    let root = temp_dir("claude-authority-preflight-family-scope");
    let quarantined_root = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let healthy_root = "11111111-2222-3333-4444-555555555555";
    let quarantined_path = root.join(format!("{quarantined_root}.jsonl"));
    let healthy_path = root.join(format!("{healthy_root}.jsonl"));
    fs::write(&quarantined_path, "{}\n").expect("write quarantined transcript");
    fs::write(&healthy_path, "{}\n").expect("write healthy transcript");

    let mut index = ScanIndex::default();
    index.claude_usage_authority_quarantine.insert(
        quarantined_root.to_string(),
        ClaudeUsageAuthorityQuarantineRecord {
            proof_correction: None,
            contract: CLAUDE_USAGE_AUTHORITY_QUARANTINE_CONTRACT_VERSION.to_string(),
            proven_witness_fingerprint: "witness".to_string(),
            member_source_file_fingerprints: BTreeMap::new(),
            failed_reconstruction_count: 1,
            disposition: ClaudeUsageAuthorityQuarantineDisposition::RetryPending,
            retry_after_unix_seconds: u64::MAX,
        },
    );
    let mut quarantined = test_candidate(quarantined_path);
    quarantined.source_file_fingerprint = "quarantined-revision".to_string();
    let mut healthy = test_candidate(healthy_path);
    healthy.source_file_fingerprint = "healthy-revision".to_string();

    assert_eq!(
        claude_authority_preflight_fingerprint(&index, &quarantined).as_deref(),
        Some("quarantined-revision"),
        "the family under reconstruction keeps the exact preflight fence"
    );
    assert_eq!(
        claude_authority_preflight_fingerprint(&index, &healthy),
        None,
        "an unrelated live session may advance before its authoritative parse open"
    );

    let _ = fs::remove_dir_all(root);
}

#[test]
fn claude_authority_family_evolution_reparses_every_quarantined_sibling() {
    let root_session_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let root = temp_dir("claude-authority-family-evolution");
    let write_member = |agent_id: Option<&str>| {
        let path = match agent_id {
            Some(agent_id) => root
                .join(root_session_id)
                .join("subagents")
                .join(format!("agent-{agent_id}.jsonl")),
            None => root.join(format!("{root_session_id}.jsonl")),
        };
        fs::create_dir_all(path.parent().expect("member parent")).expect("create family directory");
        let request_id = agent_id.unwrap_or("root");
        fs::write(
            &path,
            format!(
                "{}\n",
                json!({
                    "timestamp": "2026-08-23T18:20:00Z",
                    "type": "assistant",
                    "sessionId": root_session_id,
                    "agentId": agent_id,
                    "isSidechain": agent_id.is_some(),
                    "requestId": format!("request-{request_id}"),
                    "message": {
                        "id": format!("message-{request_id}"),
                        "model": "claude-haiku-4-5",
                        "usage": {"input_tokens": 10, "output_tokens": 1}
                    }
                })
            ),
        )
        .expect("write family member");
        path
    };
    write_member(None);
    let revised_member = write_member(Some("0000000000000001"));
    write_member(Some("0000000000000002"));

    let mut index = ScanIndex::default();
    let initial = scan_source_roots(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&root),
        &mut index,
        "2026-08-23T18:30:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("index initial family");
    assert_eq!(initial.scanned_file_count, 3);
    let members = index
        .files
        .iter()
        .filter_map(|(index_key, entry)| {
            let (family_root, member) = claude_index_path_family_member(Path::new(index_key))?;
            (family_root == root_session_id)
                .then(|| (member, entry.source_file_fingerprint.clone()))
        })
        .collect::<BTreeMap<_, _>>();
    assert_eq!(members.len(), 3);
    let witness = ClaudeUsageFamilyWitness {
        evidence_fingerprint: "provider-evidence".to_string(),
        member_request_id_fingerprints: members
            .keys()
            .map(|member| (member.clone(), "requests".to_string()))
            .collect(),
        member_occurrence_fingerprints: members
            .keys()
            .map(|member| (member.clone(), "occurrences".to_string()))
            .collect(),
        assigned_request_id_fingerprints: members
            .keys()
            .map(|member| (member.clone(), "assigned".to_string()))
            .collect(),
        legacy_excluded_request_id_hashes: BTreeMap::new(),
        legacy_exclusion_evidence_fingerprint: None,
        legacy_owner_roots: BTreeSet::new(),
    };
    let witness_fingerprint = claude_usage_family_witness_fingerprint(&witness);
    index
        .claude_usage_family_witnesses
        .insert(root_session_id.to_string(), witness);
    index.claude_usage_authority_quarantine.insert(
        root_session_id.to_string(),
        ClaudeUsageAuthorityQuarantineRecord {
            proof_correction: None,
            contract: CLAUDE_USAGE_AUTHORITY_QUARANTINE_CONTRACT_VERSION.to_string(),
            proven_witness_fingerprint: witness_fingerprint,
            member_source_file_fingerprints: members,
            failed_reconstruction_count: 1,
            disposition: ClaudeUsageAuthorityQuarantineDisposition::RetryPending,
            retry_after_unix_seconds: u64::MAX,
        },
    );

    let unchanged = scan_source_roots(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&root),
        &mut index,
        "2026-08-23T18:31:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("scan unchanged quarantined family");
    assert_eq!(unchanged.scanned_file_count, 0);

    fs::OpenOptions::new()
        .append(true)
        .open(&revised_member)
        .and_then(|mut file| std::io::Write::write_all(&mut file, b"{}\n"))
        .expect("revise one family member");
    let revised = scan_source_roots_before_policy(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&root),
        &mut index,
        "2026-08-23T18:31:30Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("scan revised quarantined family");
    assert_eq!(revised.scanned_file_count, 3);
    assert_eq!(
        revised.snapshots.len(),
        3,
        "one revision change reparses the changed member and every unchanged sibling"
    );

    write_member(Some("0000000000000003"));
    let evolved = scan_source_roots_before_policy(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&root),
        &mut index,
        "2026-08-23T18:32:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("scan expanded quarantined family");
    assert_eq!(evolved.scanned_file_count, 4);
    assert_eq!(
        evolved.snapshots.len(),
        4,
        "one membership change reparses the new member and every unchanged sibling"
    );

    let _ = fs::remove_dir_all(root);
}

#[test]
fn parsed_semantic_noop_is_not_returned_for_upload() {
    let root = temp_dir("semantic-noop");
    let path = root.join("session-019e2700-1111-7000-9000-111111111111.jsonl");
    let base = concat!(
        "{\"type\":\"session\",\"session_id\":\"019e2700-1111-7000-9000-111111111111\",\"cwd\":\"/tmp/ottto\",\"timestamp\":\"2026-07-22T08:00:00Z\"}\n",
        "{\"type\":\"message_end\",\"message\":{\"provider\":\"openai\",\"model\":\"gpt-5.4\",\"api\":\"responses\",\"timestamp\":1784707201000,\"usage\":{\"input\":12,\"output\":4,\"cacheRead\":0,\"cacheWrite\":0}}}\n"
    );
    fs::write(&path, base).expect("write first fixture");
    let mut index = ScanIndex::default();
    let first = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-22T08:02:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("first scan");
    assert_eq!(first.snapshots.len(), 1);

    fs::write(&path, format!("{base}{{}}\n")).expect("add ignored row");
    let noop = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-22T08:03:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("noop scan");
    assert_eq!(noop.scanned_file_count, 1);
    assert_eq!(noop.scanned_session_count, 1);
    assert_eq!(noop.semantic_noop_count, 1);
    assert!(noop.snapshots.is_empty());

    fs::write(
        &path,
        format!(
            "{base}{{\"type\":\"message_end\",\"message\":{{\"provider\":\"openai\",\"model\":\"gpt-5.4\",\"api\":\"responses\",\"timestamp\":1784707202000,\"usage\":{{\"input\":3,\"output\":1,\"cacheRead\":0,\"cacheWrite\":0}}}}}}\n"
        ),
    )
    .expect("add real usage");
    let changed = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-22T08:04:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("changed scan");
    assert_eq!(changed.snapshots.len(), 1);
    assert_eq!(changed.semantic_noop_count, 0);
    assert_eq!(changed.snapshots[0].input_tokens, 15);

    let _ = fs::remove_dir_all(root);
}

#[test]
fn due_quarantine_retry_is_not_suppressed_as_a_semantic_noop() {
    let root = temp_dir("semantic-noop-quarantine-retry");
    let path = root.join("session.jsonl");
    fs::write(
        &path,
        concat!(
            "{\"type\":\"session\",\"id\":\"fixture-session\",\"timestamp\":\"2026-07-22T08:00:00Z\"}\n",
            "{\"type\":\"message_end\",\"message\":{\"model\":\"gpt-5.4\",\"timestamp\":1784707201000,\"usage\":{\"input\":12,\"output\":4}}}\n",
        ),
    )
    .expect("write fixture");
    let mut index = ScanIndex::default();
    let first = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-22T08:02:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("first scan");
    let fingerprint = first.snapshots[0].snapshot_fingerprint.clone();
    index.quarantined_snapshot_fingerprints.insert(
        fingerprint.clone(),
        SnapshotQuarantineRecord {
            witness: snapshot_quarantine_witness(SnapshotSource::Pi),
            retry_after_unix_seconds: 0,
            upload_body_witness: None,
            failed_reconstruction_count: 1,
            disposition: SnapshotQuarantineDisposition::RetryPending,
        },
    );

    let retry = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-22T08:03:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("due quarantine retry");
    assert_eq!(retry.scanned_file_count, 1);
    assert_eq!(retry.semantic_noop_count, 0);
    assert_eq!(retry.snapshots.len(), 1);
    assert_eq!(retry.snapshots[0].snapshot_fingerprint, fingerprint);

    let _ = fs::remove_dir_all(root);
}

const WALK_SOURCES: [SnapshotSource; 3] = [
    SnapshotSource::ClaudeCode,
    SnapshotSource::Codex,
    SnapshotSource::Pi,
];

fn write_sessions(directory: &Path, count: usize) {
    for index in 0..count {
        fs::write(directory.join(format!("session-{index}.jsonl")), b"{}\n")
            .expect("write wide directory fixture");
    }
}

/// One walk tick with a directory budget of 3 entries.
fn walk_tick(source: SnapshotSource, index: &mut ScanIndex) {
    advance_bounded_directory_traversal_with_budget(
        source,
        index,
        BACKFILL_WINDOW_DAYS,
        3,
        None,
        |_| {},
    );
}

fn start_walk(source: SnapshotSource, root: &Path) -> ScanIndex {
    let mut index = ScanIndex::default();
    ensure_bounded_traversal(
        source,
        &[root.to_path_buf()],
        &mut index,
        "2026-07-31T00:00:00Z",
        BACKFILL_WINDOW_DAYS,
    );
    index
}

fn candidate_paths(index: &ScanIndex) -> BTreeSet<PathBuf> {
    let traversal = index.traversal.as_ref().expect("traversal");
    traversal
        .pending_candidates
        .iter()
        .map(|candidate| candidate.path.clone())
        .collect()
}

/// [regress] A directory wider than the whole per-tick budget is listed
/// in full on a fresh tick: the budget paces the walk, never refuses a
/// directory, so the generation stays green.
#[test]
fn wide_single_directory_lists_in_full_on_a_fresh_tick() {
    for source in WALK_SOURCES {
        let root = fs::canonicalize(temp_dir("bounded-wide-directory")).expect("canonical root");
        write_sessions(&root, 4);
        let mut index = start_walk(source, &root);
        walk_tick(source, &mut index);
        let traversal = index.traversal.as_ref().expect("traversal");

        assert_eq!(traversal.pending_candidates.len(), 4, "{source:?}");
        assert!(traversal.pending_directories.is_empty(), "{source:?}");
        assert_eq!(
            traversal.counts.directory_entry_cap_exceeded_count, 0,
            "{source:?}"
        );
        assert!(!traversal.has_errors(), "{source:?}");
        let _ = fs::remove_dir_all(root);
    }
}

/// [regress] Pacing is unchanged: a wide directory that does not fit a
/// partly spent tick is deferred to the front of the queue, and the next
/// (fresh) tick lists it in full.
#[test]
fn wide_directory_defers_on_a_partly_spent_tick_then_lists_in_full() {
    for source in WALK_SOURCES {
        let root =
            fs::canonicalize(temp_dir("bounded-wide-directory-paced")).expect("canonical root");
        let wide = root.join("wide");
        fs::create_dir_all(&wide).expect("create wide directory");
        write_sessions(&wide, 4);
        fs::write(root.join("root.jsonl"), b"{}\n").expect("write root fixture");
        let mut index = start_walk(source, &root);

        walk_tick(source, &mut index);
        let traversal = index.traversal.as_ref().expect("traversal");
        assert_eq!(
            traversal
                .pending_directories
                .front()
                .map(|directory| directory.path.clone()),
            Some(wide.clone()),
            "{source:?}: deferred to the front"
        );
        assert_eq!(traversal.pending_directories.len(), 1, "{source:?}");
        assert_eq!(
            candidate_paths(&index),
            BTreeSet::from([root.join("root.jsonl")]),
            "{source:?}"
        );

        walk_tick(source, &mut index);
        let traversal = index.traversal.as_ref().expect("traversal");
        assert!(traversal.pending_directories.is_empty(), "{source:?}");
        assert_eq!(traversal.pending_candidates.len(), 5, "{source:?}");
        assert_eq!(
            traversal.counts.directory_entry_cap_exceeded_count, 0,
            "{source:?}"
        );
        assert!(!traversal.has_errors(), "{source:?}");
        let _ = fs::remove_dir_all(root);
    }
}

/// [regress] A subdirectory inside a directory wider than the budget is
/// queued by its full listing and its file is discovered next tick.
#[test]
fn subdirectory_inside_a_wide_directory_is_discovered() {
    for source in WALK_SOURCES {
        let root =
            fs::canonicalize(temp_dir("bounded-wide-directory-nested")).expect("canonical root");
        write_sessions(&root, 4);
        let nested = root.join("nested");
        fs::create_dir_all(&nested).expect("create nested directory");
        let deep = nested.join("deep.jsonl");
        fs::write(&deep, b"{}\n").expect("write nested fixture");
        let mut index = start_walk(source, &root);

        walk_tick(source, &mut index);
        assert_eq!(candidate_paths(&index).len(), 4, "{source:?}");
        walk_tick(source, &mut index);
        let traversal = index.traversal.as_ref().expect("traversal");
        assert!(traversal.pending_directories.is_empty(), "{source:?}");
        assert_eq!(
            traversal.counts.directory_entry_cap_exceeded_count, 0,
            "{source:?}"
        );
        assert!(!traversal.has_errors(), "{source:?}");
        let paths = candidate_paths(&index);
        assert_eq!(paths.len(), 5, "{source:?}");
        assert!(paths.contains(&deep), "{source:?}: nested file discovered");
        let _ = fs::remove_dir_all(root);
    }
}

#[test]
fn traversal_restart_after_scan_derivation_upgrade_revisits_consumed_prefix() {
    let root = temp_dir("bounded-traversal-derivation-upgrade");
    fs::write(
        root.join("session.jsonl"),
        "{\"type\":\"message_end\",\"message\":{\"model\":\"gpt-5.4\",\"timestamp\":1784707201000,\"usage\":{\"input\":3,\"output\":1}}}\n",
    )
    .expect("write traversal fixture");
    let roots = vec![root.clone()];
    let mut index = ScanIndex::default();

    // Exact pre-repair context: it bound scope/policy but not the scan,
    // local-index, or exact-open derivations. Its empty queue represents a
    // prefix already consumed by the older daemon before restart.
    let mut legacy = Sha256::new();
    update_length_prefixed(&mut legacy, b"ottto:snapshot-bounded-traversal:v1");
    update_length_prefixed(&mut legacy, SnapshotSource::Pi.api_slug().as_bytes());
    update_length_prefixed(&mut legacy, &BACKFILL_WINDOW_DAYS.to_be_bytes());
    update_length_prefixed(&mut legacy, b"none");
    update_length_prefixed(&mut legacy, b"none");
    for scan_root in &roots {
        update_length_prefixed(&mut legacy, scan_root.to_string_lossy().as_bytes());
    }
    index.traversal = Some(ScanTraversalCheckpoint {
        context_fingerprint: format!("{:x}", legacy.finalize()),
        census_window_end: "2026-07-31T00:00:00Z".to_string(),
        scan_roots: roots.clone(),
        pending_directories: VecDeque::new(),
        pending_candidates: VecDeque::new(),
        observed_index_keys: Default::default(),

        oversized_discovery: Default::default(),

        codex_rollout_paths: BTreeSet::new(),
        codex_join_directory_census: None,
        reconciliation_upper_bound: None,
        reconciliation_after: None,
        reconciliation_started: false,
        watcher_hint_seen: false,
        codex_freshness_yield: false,
        retired_codex_parent_resolution_retry_required: serde::de::IgnoredAny,
        unhealthy_retry_attempt: 0,
        unhealthy_retry_not_before_unix_seconds: None,
        counts: ScanTraversalCounts::default(),
        residue: ScanTraversalResidue::default(),
        listing_started_unix_seconds: None,
        listing_owed_requeued_unix_seconds: Default::default(),
        rewalk_owed: false,
    });

    let scan = scan_source_roots(
        SnapshotSource::Pi,
        &roots,
        &mut index,
        "2026-07-31T00:05:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("scan derivation change starts a fresh bounded traversal");

    assert_eq!(scan.census_window_end, "2026-07-31T00:05:00Z");
    assert_eq!(scan.discovered_file_count, 1);
    assert_eq!(scan.scanned_file_count, 1);
    assert!(scan.census_complete);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn bounded_traversal_resumes_after_scan_index_restart() {
    let root = temp_dir("bounded-traversal-restart");
    for index in 0..4 {
        fs::write(
            root.join(format!("session-{index}.jsonl")),
            format!(
                "{{\"type\":\"message_end\",\"message\":{{\"model\":\"gpt-5.4\",\"timestamp\":1784707201000,\"usage\":{{\"input\":{},\"output\":1}}}}}}\n",
                index + 1
            ),
        )
        .expect("write traversal fixture");
    }
    let index_path = root.join("scan-index.json");
    let mut index = ScanIndex::default();
    let first = scan_source_roots_with_limit(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-31T00:00:00Z",
        BACKFILL_WINDOW_DAYS,
        3,
    )
    .expect("first page");
    assert!(!first.census_complete);
    assert_eq!(first.scanned_file_count, 3);
    index
        .save_fixture_for_source(&index_path, SnapshotSource::Pi)
        .expect("save traversal checkpoint");

    let mut resumed = ScanIndex::load(&index_path).expect("reload traversal checkpoint");
    let second = scan_source_roots_with_limit(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut resumed,
        "2026-07-31T00:05:00Z",
        BACKFILL_WINDOW_DAYS,
        3,
    )
    .expect("resume second page");
    assert!(second.census_complete);
    assert_eq!(second.scanned_file_count, 1);
    assert_eq!(second.census_window_end, "2026-07-31T00:00:00Z");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn unsettled_bounded_page_requires_one_clean_followup_generation() {
    let root = temp_dir("bounded-traversal-unsettled-followup");
    for index in 0..4 {
        fs::write(
            root.join(format!("session-{index}.jsonl")),
            format!(
                "{{\"type\":\"message_end\",\"message\":{{\"model\":\"gpt-5.4\",\"timestamp\":1784707201000,\"usage\":{{\"input\":{},\"output\":1}}}}}}\n",
                index + 1
            ),
        )
        .expect("write traversal fixture");
    }
    let mut index = ScanIndex::default();
    let mut first = scan_source_roots_with_limit(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-31T00:00:00Z",
        BACKFILL_WINDOW_DAYS,
        3,
    )
    .expect("first page");
    finalize_scan_after_policy(SnapshotSource::Pi, &mut first, &mut index);
    assert!(!first.census_complete);

    // Model the shed branch's durable partial checkpoint. Its traversal
    // cursor has consumed this page, but not every replacement entity was
    // accepted, so the final page cannot become terminal authority.
    index.mark_bounded_sweep_unsettled();
    let mut final_page = scan_source_roots_with_limit(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-31T00:05:00Z",
        BACKFILL_WINDOW_DAYS,
        3,
    )
    .expect("finish unsettled generation");
    finalize_scan_after_policy(SnapshotSource::Pi, &mut final_page, &mut index);
    assert!(!final_page.census_complete);
    assert!(final_page.scan_cap_hit);
    assert!(index.traversal.is_none());
    assert!(index.bounded_sweep_had_unsettled_upload);

    let mut clean_followup = scan_source_roots_with_limit(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-31T00:10:00Z",
        BACKFILL_WINDOW_DAYS,
        4,
    )
    .expect("run clean follow-up generation");
    finalize_scan_after_policy(SnapshotSource::Pi, &mut clean_followup, &mut index);
    assert!(clean_followup.census_complete);
    assert!(!clean_followup.scan_cap_hit);
    assert!(!index.bounded_sweep_had_unsettled_upload);

    let _ = fs::remove_dir_all(root);
}

#[test]
fn claude_future_quarantine_survives_partial_census_recovery() {
    exercise_claude_partial_census_recovery(true, true);
}

fn exercise_claude_partial_census_recovery(duplicate: bool, future_quarantine: bool) {
    let root = temp_dir("claude-stable-owned-start-conflict-census");
    let stable = root.join("a-stable.jsonl");
    fs::write(&stable, concat!(
        "{\"timestamp\":\"2026-08-20T10:00:00Z\",\"sessionId\":\"a-stable\",\"type\":\"assistant\",\"forkedFrom\":{\"sessionId\":\"parent\",\"messageUuid\":\"parent-message\"},\"requestId\":\"req_parent\",\"message\":{\"id\":\"msg_parent\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":900000,\"output_tokens\":2}}}\n",
        "{\"timestamp\":\"2026-08-20T10:01:00Z\",\"sessionId\":\"a-stable\",\"type\":\"assistant\",\"requestId\":\"req_owned\",\"message\":{\"id\":\"msg_owned\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":10000,\"cache_read_input_tokens\":90000,\"cache_creation_input_tokens\":0,\"output_tokens\":2}}}\n",
        "{\"timestamp\":\"2026-08-20T10:01:10Z\",\"sessionId\":\"a-stable\",\"type\":\"assistant\",\"requestId\":\"req_cold\",\"message\":{\"id\":\"msg_cold\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":100000,\"cache_read_input_tokens\":0,\"cache_creation_input_tokens\":0,\"output_tokens\":2}}}\n",
        "{\"timestamp\":\"2026-08-20T10:01:20Z\",\"sessionId\":\"a-stable\",\"type\":\"assistant\",\"requestId\":\"req_recovered\",\"message\":{\"id\":\"msg_recovered\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":10000,\"cache_read_input_tokens\":90000,\"cache_creation_input_tokens\":0,\"output_tokens\":2}}}\n"
    )).expect("stable fork fixture");
    for member in ["b-conflict", "c-sibling", "d-sibling"] {
        fs::write(root.join(format!("{member}.jsonl")), format!(
            "{{\"timestamp\":\"2026-08-20T10:01:00Z\",\"sessionId\":\"{member}\",\"type\":\"assistant\",\"requestId\":\"req_{member}\",\"message\":{{\"id\":\"msg_{member}\",\"model\":\"claude-opus-4-8\",\"usage\":{{\"input_tokens\":10,\"output_tokens\":2}}}}}}\n"
        )).expect("unrelated fixture");
    }
    if duplicate {
        let path = root.join("d-sibling.jsonl");
        let contents = String::from_utf8(fs::read(&path).expect("late duplicate fixture"))
            .expect("UTF-8 duplicate fixture");
        fs::write(path, contents.replace("req_d-sibling", "req_owned"))
            .expect("duplicate request on final page");
    }
    let mut index = ScanIndex::default();
    let api = crate::claude_local_otel::ClaudeLocalOtelLoadReport::default();
    let trace = crate::claude_local_otel::ClaudeTraceOwnershipLoadReport::default();
    let checkpoint = root.join("checkpoint.json");
    let mut held_conflict = None;
    for generation in 0..5 {
        if generation == 4 {
            // Change the file without changing its owned usage. This is the
            // real source-fingerprint retry route, not a forced index replay.
            let mut contents = String::from_utf8(fs::read(&stable).expect("stable fixture"))
                .expect("UTF-8 stable fixture");
            contents.push_str("{\"timestamp\":\"2026-08-20T10:09:00Z\",\"sessionId\":\"a-stable\",\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"synthetic change\"}}\n");
            fs::write(&stable, contents).expect("changed stable fixture");
        }
        let previous = index.clone();
        let started = format!("2026-08-20T10:{:02}:00Z", 2 + generation * 2);
        let mut first = scan_source_roots_with_limit(
            SnapshotSource::ClaudeCode,
            std::slice::from_ref(&root),
            &mut index,
            &started,
            BACKFILL_WINDOW_DAYS,
            3,
        )
        .expect("first bounded page");
        apply_claude_reported_usage_with_index(&mut first.snapshots, &api, &trace, &mut index);
        finalize_scan_after_policy(SnapshotSource::ClaudeCode, &mut first, &mut index);
        assert!(!first.census_complete);
        if generation == 0 {
            let conflict = first
                .snapshots
                .iter()
                .find(|item| item.source_session_id == "b-conflict")
                .expect("unrelated conflict is on first page")
                .snapshot_fingerprint
                .clone();
            let accepted = first
                .snapshots
                .iter()
                .filter(|item| item.source_session_id != "b-conflict")
                .map(|item| item.snapshot_fingerprint.clone())
                .collect::<BTreeSet<_>>();
            assert!(first
                .snapshots
                .iter()
                .any(|item| item.source_session_id == "a-stable"
                    && accepted.contains(&item.snapshot_fingerprint)));
            let mut record = snapshot_quarantine_record(SnapshotSource::ClaudeCode);
            // Fixed-clock retry metadata is synthetic and already due. No
            // body witness or server ACK digest/version is manufactured.
            if !future_quarantine {
                record.retry_after_unix_seconds = 1787227500;
            }
            held_conflict = Some((conflict.clone(), record.retry_after_unix_seconds));
            let quarantine = BTreeMap::from([(conflict.clone(), record)]);
            index = index.committable_subset(&previous, &accepted, &quarantine);
            assert!(!index.accepted_snapshot_fingerprints.contains(&conflict));
            assert!(accepted
                .iter()
                .all(|fp| index.accepted_snapshot_fingerprints.contains(fp)));
            index.mark_bounded_sweep_unsettled();
        }
        index
            .save_fixture(&checkpoint)
            .expect("persist partial page");
        index = ScanIndex::load(&checkpoint).expect("reload partial page");
        let finished = format!("2026-08-20T10:{:02}:00Z", 3 + generation * 2);
        let mut last = scan_source_roots_with_limit(
            SnapshotSource::ClaudeCode,
            std::slice::from_ref(&root),
            &mut index,
            &finished,
            BACKFILL_WINDOW_DAYS,
            3,
        )
        .expect("last bounded page");
        apply_claude_reported_usage_with_index(&mut last.snapshots, &api, &trace, &mut index);
        finalize_scan_after_policy(SnapshotSource::ClaudeCode, &mut last, &mut index);
        assert!(index.traversal.is_none(), "directory census drained");
        assert_eq!(last.census_complete, generation >= 1);
        index
            .save_fixture(&checkpoint)
            .expect("persist terminal page");
        index = ScanIndex::load(&checkpoint).expect("reload terminal page");
        if future_quarantine {
            let (fingerprint, deadline) = held_conflict.as_ref().expect("future conflict");
            let record = &index.quarantined_snapshot_fingerprints[fingerprint];
            assert_eq!(record.retry_after_unix_seconds, *deadline);
            assert_eq!(
                record.disposition,
                SnapshotQuarantineDisposition::RetryPending
            );
            assert!(!index.accepted_snapshot_fingerprints.contains(fingerprint));
            assert!(
                !index.quarantine_requires_retry(fingerprint),
                "census reconstruction must not release future delivery quarantine"
            );
        }
    }
    let _ = fs::remove_dir_all(root);
}

#[test]
fn census_window_is_pinned_only_while_traversal_scope_matches() {
    let first_root = temp_dir("bounded-traversal-pinned-scope-first");
    let second_root = temp_dir("bounded-traversal-pinned-scope-second");
    let mut index = ScanIndex::default();

    ensure_bounded_traversal(
        SnapshotSource::Pi,
        std::slice::from_ref(&first_root),
        &mut index,
        "2026-07-31T00:00:00Z",
        BACKFILL_WINDOW_DAYS,
    );
    ensure_bounded_traversal(
        SnapshotSource::Pi,
        std::slice::from_ref(&first_root),
        &mut index,
        "2027-07-31T00:00:00Z",
        BACKFILL_WINDOW_DAYS,
    );
    assert_eq!(
        index
            .traversal
            .as_ref()
            .expect("matching traversal resumes")
            .census_window_end,
        "2026-07-31T00:00:00Z",
        "elapsed wall time cannot move a resumed census boundary"
    );

    ensure_bounded_traversal(
        SnapshotSource::Pi,
        std::slice::from_ref(&second_root),
        &mut index,
        "2027-07-31T00:05:00Z",
        BACKFILL_WINDOW_DAYS,
    );
    let restarted = index
        .traversal
        .as_ref()
        .expect("changed root scope starts a new traversal");
    assert_eq!(restarted.census_window_end, "2027-07-31T00:05:00Z");
    assert_eq!(restarted.scan_roots, vec![second_root.clone()]);

    let _ = fs::remove_dir_all(first_root);
    let _ = fs::remove_dir_all(second_root);
}

#[test]
fn new_tail_waits_for_next_bounded_traversal_generation() {
    let root = temp_dir("bounded-traversal-new-tail");
    let fixture = |tokens: usize| {
        format!(
            "{{\"type\":\"message_end\",\"message\":{{\"model\":\"gpt-5.4\",\"timestamp\":1784707201000,\"usage\":{{\"input\":{tokens},\"output\":1}}}}}}\n"
        )
    };
    for index in 0..4 {
        fs::write(
            root.join(format!("session-{index}.jsonl")),
            fixture(index + 1),
        )
        .expect("write frozen generation fixture");
    }
    let mut index = ScanIndex::default();
    let mut first = scan_source_roots_with_limit(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-31T00:00:00Z",
        BACKFILL_WINDOW_DAYS,
        3,
    )
    .expect("first page");
    finalize_scan_after_policy(SnapshotSource::Pi, &mut first, &mut index);
    assert!(!first.census_complete);
    fs::write(root.join("session-4.jsonl"), fixture(5)).expect("write new tail");

    let mut second = scan_source_roots_with_limit(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-31T00:05:00Z",
        BACKFILL_WINDOW_DAYS,
        3,
    )
    .expect("finish frozen generation");
    finalize_scan_after_policy(SnapshotSource::Pi, &mut second, &mut index);
    assert!(second.census_complete);
    assert_eq!(second.scanned_file_count, 1);
    assert_eq!(second.census_window_end, "2026-07-31T00:00:00Z");

    let mut third = scan_source_roots_with_limit(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-31T00:10:00Z",
        BACKFILL_WINDOW_DAYS,
        3,
    )
    .expect("next generation sees tail");
    finalize_scan_after_policy(SnapshotSource::Pi, &mut third, &mut index);
    assert!(!third.census_complete);
    assert_eq!(third.discovered_file_count, 5);
    let fourth = scan_source_roots_with_limit(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-31T00:15:00Z",
        BACKFILL_WINDOW_DAYS,
        3,
    )
    .expect("next generation drains tail");
    assert!(fourth.census_complete);
    assert_eq!(fourth.scanned_file_count, 1);
    assert_eq!(fourth.snapshots.len(), 1);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn deletion_reconciliation_is_bounded_and_resumable() {
    let mut index = ScanIndex {
        files: ["a", "b", "c", "d"]
            .into_iter()
            .map(|key| (key.to_string(), manifest_index_entry(Some(key))))
            .collect(),
        traversal: Some(ScanTraversalCheckpoint {
            context_fingerprint: "context".to_string(),
            census_window_end: "2026-07-31T00:00:00Z".to_string(),
            scan_roots: Vec::new(),
            pending_directories: VecDeque::new(),
            pending_candidates: VecDeque::new(),
            observed_index_keys: ["b".to_string(), "d".to_string()].into_iter().collect(),

            oversized_discovery: Default::default(),

            codex_rollout_paths: BTreeSet::new(),
            codex_join_directory_census: None,
            reconciliation_upper_bound: Some("d".to_string()),
            reconciliation_after: None,
            reconciliation_started: false,
            watcher_hint_seen: false,
            codex_freshness_yield: false,
            retired_codex_parent_resolution_retry_required: serde::de::IgnoredAny,
            unhealthy_retry_attempt: 0,
            unhealthy_retry_not_before_unix_seconds: None,
            counts: ScanTraversalCounts::default(),
            residue: ScanTraversalResidue::default(),
            listing_started_unix_seconds: None,
            listing_owed_requeued_unix_seconds: Default::default(),
            rewalk_owed: false,
        }),
        ..ScanIndex::default()
    };
    assert!(!reconcile_missing_index_entries_with_limit(&mut index, 2));
    assert_eq!(
        index.files.keys().cloned().collect::<Vec<_>>(),
        ["b", "c", "d"]
    );
    assert!(reconcile_missing_index_entries_with_limit(&mut index, 2));
    assert_eq!(index.files.keys().cloned().collect::<Vec<_>>(), ["b", "d"]);
}

#[test]
fn repeated_watcher_hints_cannot_starve_bounded_census() {
    let root = temp_dir("bounded-repeated-watcher-hint");
    let fixture = |tokens: u64| {
        format!(
            "{{\"type\":\"message_end\",\"message\":{{\"model\":\"gpt-5.4\",\"timestamp\":1784707201000,\"usage\":{{\"input\":{tokens},\"output\":1}}}}}}\n"
        )
    };
    let active_path = root.join("a-active.jsonl");
    fs::write(&active_path, fixture(1)).expect("write active fixture");
    fs::write(root.join("b.jsonl"), fixture(2)).expect("write second fixture");
    fs::write(root.join("c.jsonl"), fixture(3)).expect("write third fixture");
    let mut index = ScanIndex::default();

    for tick in 0..3 {
        let scan = scan_source_roots_with_limit_and_attribution(
            SnapshotSource::Pi,
            std::slice::from_ref(&root),
            &mut index,
            &format!("2026-07-31T00:0{tick}:00Z"),
            BACKFILL_WINDOW_DAYS,
            1,
            None,
            None,
            std::slice::from_ref(&active_path),
            false,
        )
        .expect("bounded hinted scan");
        if tick < 2 {
            assert!(!scan.census_complete);
            assert_eq!(scan.census_window_end, "2026-07-31T00:00:00Z");
        } else {
            assert!(scan.census_complete);
            assert!(index.traversal.is_none());
        }
    }
    let _ = fs::remove_dir_all(root);
}

#[test]
fn rename_hint_removes_old_index_key_despite_repeated_active_hints() {
    let root = temp_dir("bounded-watcher-rename");
    let fixture = |tokens: u64| {
        format!(
            "{{\"type\":\"message_end\",\"message\":{{\"model\":\"gpt-5.4\",\"timestamp\":1784707201000,\"usage\":{{\"input\":{tokens},\"output\":1}}}}}}\n"
        )
    };
    let old_path = root.join("a-old.jsonl");
    let new_path = root.join("b-new.jsonl");
    let active_path = root.join("c-active.jsonl");
    fs::write(&old_path, fixture(1)).expect("write old fixture");
    fs::write(&active_path, fixture(2)).expect("write active fixture");
    let mut index = ScanIndex::default();

    let initial = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-31T00:00:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("initial complete scan");
    assert!(initial.census_complete);
    assert!(index.files.contains_key(&local_index_key(&old_path)));

    fs::rename(&old_path, &new_path).expect("rename fixture");
    let initial_hints = vec![old_path.clone(), new_path.clone(), active_path.clone()];
    let mut completed = false;
    for tick in 1..=6 {
        let hints = if tick == 1 {
            initial_hints.as_slice()
        } else {
            std::slice::from_ref(&active_path)
        };
        let mut scan = scan_source_roots_with_limit_and_attribution(
            SnapshotSource::Pi,
            std::slice::from_ref(&root),
            &mut index,
            &format!("2026-07-31T00:0{tick}:00Z"),
            BACKFILL_WINDOW_DAYS,
            1,
            None,
            None,
            hints,
            false,
        )
        .expect("bounded rename scan");
        finalize_scan_after_policy(SnapshotSource::Pi, &mut scan, &mut index);
        assert_eq!(scan.disappeared_file_count, 0);
        if scan.census_complete {
            completed = true;
            break;
        }
    }

    assert!(completed, "rename/remove hint must settle under activity");
    assert!(!index.files.contains_key(&local_index_key(&old_path)));
    assert!(index.files.contains_key(&local_index_key(&new_path)));
    assert!(index.files.contains_key(&local_index_key(&active_path)));
    assert_eq!(index.files.len(), 2);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn late_remove_hint_retires_key_already_passed_by_reconciliation() {
    let root = temp_dir("bounded-watcher-late-remove");
    let fixture = |tokens: u64| {
        format!(
            "{{\"type\":\"message_end\",\"message\":{{\"model\":\"gpt-5.4\",\"timestamp\":1784707201000,\"usage\":{{\"input\":{tokens},\"output\":1}}}}}}\n"
        )
    };
    let removed_path = root.join("a-removed.jsonl");
    let retained_path = root.join("b-retained.jsonl");
    fs::write(&removed_path, fixture(1)).expect("write removed fixture");
    fs::write(&retained_path, fixture(2)).expect("write retained fixture");
    let mut index = ScanIndex::default();

    let initial = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-31T00:00:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("initial complete scan");
    assert!(initial.census_complete);

    let removed_key = local_index_key(&removed_path);
    let retained_key = local_index_key(&retained_path);
    ensure_bounded_traversal(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-31T00:05:00Z",
        BACKFILL_WINDOW_DAYS,
    );
    let traversal = index.traversal.as_mut().expect("traversal");
    traversal.pending_directories.clear();
    traversal.pending_candidates.clear();
    traversal.observed_index_keys =
        BTreeSet::from([removed_key.clone(), retained_key.clone()]).into();
    traversal.reconciliation_upper_bound = Some(retained_key.clone());
    traversal.reconciliation_after = Some(removed_key.clone());
    traversal.reconciliation_started = true;

    fs::remove_file(&removed_path).expect("remove already-reconciled fixture");
    let scan = scan_source_roots_with_limit_and_attribution(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-31T00:05:30Z",
        BACKFILL_WINDOW_DAYS,
        1,
        None,
        None,
        std::slice::from_ref(&removed_path),
        false,
    )
    .expect("settle late remove hint");

    assert!(scan.census_complete);
    assert!(!index.files.contains_key(&removed_key));
    assert!(index.files.contains_key(&retained_key));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn watcher_overflow_dirties_generation_and_clean_sweep_repairs_missed_change() {
    let root = temp_dir("bounded-watcher-overflow");
    let first_path = root.join("a.jsonl");
    let second_path = root.join("b.jsonl");
    let fixture = |tokens: u64| {
        format!(
            "{{\"type\":\"message_end\",\"message\":{{\"model\":\"gpt-5.4\",\"timestamp\":1784707201000,\"usage\":{{\"input\":{tokens},\"output\":1}}}}}}\n"
        )
    };
    fs::write(&first_path, fixture(1)).expect("write first fixture");
    fs::write(&second_path, fixture(2)).expect("write second fixture");
    let mut index = ScanIndex::default();

    let mut first = scan_source_roots_with_limit_and_attribution(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-31T00:00:00Z",
        BACKFILL_WINDOW_DAYS,
        1,
        None,
        None,
        &[],
        false,
    )
    .expect("start frozen generation");
    finalize_scan_after_policy(SnapshotSource::Pi, &mut first, &mut index);
    assert!(!first.census_complete);
    assert_eq!(first.snapshots[0].input_tokens, 1);

    // The raw watcher overflow loses this exact path after its directory
    // was already traversed. The overflow witness must prevent the current
    // generation from publishing a terminal manifest.
    fs::write(&first_path, fixture(99)).expect("change already traversed file");
    let mut overflowed = scan_source_roots_with_limit_and_attribution(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-31T00:00:30Z",
        BACKFILL_WINDOW_DAYS,
        1,
        None,
        None,
        &[],
        true,
    )
    .expect("finish dirty generation");
    finalize_scan_after_policy(SnapshotSource::Pi, &mut overflowed, &mut index);
    assert!(!overflowed.census_complete);
    assert!(overflowed.scan_cap_hit);
    assert!(index.traversal.is_none());

    let mut repaired = scan_source_roots_with_limit_and_attribution(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-31T00:01:00Z",
        BACKFILL_WINDOW_DAYS,
        1,
        None,
        None,
        &[],
        false,
    )
    .expect("clean repair generation");
    assert!(repaired.snapshots.is_empty()); // The one-slot page reserves the cold member.
    finalize_scan_after_policy(SnapshotSource::Pi, &mut repaired, &mut index);
    assert!(!repaired.census_complete);
    let final_page = scan_source_roots_with_limit_and_attribution(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-31T00:01:30Z",
        BACKFILL_WINDOW_DAYS,
        1,
        None,
        None,
        &[],
        false,
    )
    .expect("finish clean repair generation");
    assert!(final_page.census_complete);
    assert_eq!(final_page.snapshots.len(), 1);
    assert_eq!(final_page.snapshots[0].input_tokens, 99);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn unhealthy_generation_retries_with_backoff_while_hints_still_progress() {
    let root = temp_dir("bounded-unhealthy-retry");
    let malformed = root.join("a-malformed.jsonl");
    fs::write(&malformed, "not-json\n").expect("write malformed fixture");
    let mut index = ScanIndex::default();
    let first = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-31T00:00:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("first unhealthy scan");
    assert_eq!(first.scanned_file_count, 1);
    assert!(!first.census_complete);
    assert!(index.traversal.is_some(), "red witness stays durable");

    let quiet = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-31T00:00:30Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("retry remains backed off");
    assert_eq!(quiet.scanned_file_count, 0);
    assert!(!quiet.census_complete);

    let sibling = root.join("z-healthy.jsonl");
    fs::write(
        &sibling,
        "{\"type\":\"message_end\",\"message\":{\"model\":\"gpt-5.4\",\"timestamp\":1784707201000,\"usage\":{\"input\":7,\"output\":1}}}\n",
    )
    .expect("write healthy sibling");
    let hinted = scan_source_roots_with_limit_and_attribution(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-31T00:00:40Z",
        BACKFILL_WINDOW_DAYS,
        MAX_BACKFILL_FILES_PER_SOURCE,
        None,
        None,
        std::slice::from_ref(&sibling),
        false,
    )
    .expect("healthy hint progresses under red witness");
    assert_eq!(hinted.snapshots.len(), 1);
    assert_eq!(hinted.snapshots[0].input_tokens, 7);
    assert!(!hinted.census_complete);

    let retried = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-31T00:01:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("bounded retry becomes due");
    assert_eq!(retried.scanned_file_count, 2);
    assert!(!retried.census_complete);
    let _ = fs::remove_dir_all(root);
}

// ---------------------------------------------------------------------
// Non-progressing census residue and the bounded unhealthy-retry latch.
// ---------------------------------------------------------------------

/// A Codex home with both configured roots and a state database. A thread
/// whose state row declares a provider-created thread while its rollout
/// carries only a file-controlled pagination marker is ownership-incomplete
/// with no parent evidence outstanding: the exact shape that re-derives
/// the same residue on every generation.
struct CodexResidueFixture {
    home: PathBuf,
    sessions: PathBuf,
    archived: PathBuf,
}

impl CodexResidueFixture {
    fn create(name: &str) -> Self {
        let home = temp_dir(name);
        let codex_dir = home.join(".codex");
        let sessions = codex_dir.join("sessions");
        let archived = codex_dir.join("archived_sessions");
        fs::create_dir_all(&sessions).expect("create sessions root");
        fs::create_dir_all(&archived).expect("create archived root");
        Connection::open(codex_dir.join("state_5.sqlite"))
            .expect("open state database")
            .execute_batch(
                "CREATE TABLE threads (\
                        id TEXT NOT NULL, title TEXT, tokens_used INTEGER NOT NULL,\
                        thread_source TEXT, first_user_message TEXT\
                    );",
            )
            .expect("create threads table");
        Self {
            home,
            sessions,
            archived,
        }
    }

    fn roots(&self) -> Vec<PathBuf> {
        vec![self.sessions.clone(), self.archived.clone()]
    }

    fn insert_thread(&self, session_id: &str, tokens_used: i64, thread_source: &str) {
        Connection::open(self.home.join(".codex").join("state_5.sqlite"))
            .expect("open state database")
            .execute(
                "INSERT INTO threads VALUES (?1, 'Thread', ?2, ?3, NULL)",
                rusqlite::params![session_id, tokens_used, thread_source],
            )
            .expect("insert thread row");
    }

    fn set_thread_source(&self, session_id: &str, thread_source: &str) {
        Connection::open(self.home.join(".codex").join("state_5.sqlite"))
            .expect("open state database")
            .execute(
                "UPDATE threads SET thread_source = ?2 WHERE id = ?1",
                rusqlite::params![session_id, thread_source],
            )
            .expect("update thread row");
    }

    /// A file-controlled paginated rollout with one usage record. With a
    /// `user` state row it is all-local and yields one entity; with an
    /// `agent_created_thread` state row the two declarations disagree and
    /// the rollout is ownership-incomplete with nothing left to wait for.
    fn write_rollout(&self, root: &Path, session_id: &str, stamp: &str) -> PathBuf {
        let path = root.join(format!("rollout-{stamp}-{session_id}.jsonl"));
        let values = [
            json!({"timestamp":"2026-07-30T11:35:45Z","type":"session_meta","payload":{"id":session_id,"session_id":session_id,"history_mode":"paginated","history_base":{"cursor":"file-controlled"},"source":"cli"}}),
            json!({"timestamp":"2026-07-30T11:35:46Z","type":"turn_context","payload":{"turn_id":"residue-turn","model":"gpt-5.6-sol"}}),
            codex_test_token_line(
                "2026-07-30T11:35:47Z",
                None,
                (30, 8, 12, 1),
                Some((30, 8, 12, 1)),
            ),
        ];
        fs::write(
            &path,
            values
                .iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("\n")
                + "\n",
        )
        .expect("write rollout");
        path
    }
}

const RESIDUE_SESSION: &str = "019fb22a-0000-7000-8000-000000000001";
const ACTIVE_RESIDUE_SESSION: &str = "019fb22a-0000-7000-8000-000000000002";
const HEALTHY_SESSIONS: [&str; 3] = [
    "019fb22b-0000-7000-8000-000000000011",
    "019fb22b-0000-7000-8000-000000000012",
    "019fb22b-0000-7000-8000-000000000013",
];

fn cycle_clock(cycle: u64) -> String {
    format!("2026-09-03T00:{:02}:00Z", 5 * cycle)
}

#[test]
fn non_progressing_residue_settles_only_without_retryable_problems() {
    let checkpoint = |counts: ScanTraversalCounts| ScanTraversalCheckpoint {
        counts,
        ..traversal_checkpoint()
    };
    let residue = checkpoint(ScanTraversalCounts {
        ownership_incomplete_file_count: 1,
        zero_snapshot_usage_evidence_count: 1,
        recognized_usage_drop_count: 1_105,
        dropped_usage_record_count: 1_105,
        ..ScanTraversalCounts::default()
    });
    assert!(residue.has_errors());
    assert!(!residue.has_retryable_problems());
    assert!(residue.has_unsettled_residue());

    // Every retryable class vetoes settlement: a walk that could not
    // enter, open, read or parse something has not proved the residue
    // non-progressing.
    let vetoes: [fn(&mut ScanTraversalCounts); 7] = [
        |counts| counts.symlink_rejected_count = 1,
        |counts| counts.directory_entry_cap_exceeded_count = 1,
        |counts| counts.unreadable_path_count = 1,
        |counts| counts.disappeared_file_count = 1,
        |counts| counts.malformed_json_line_count = 1,
        |counts| counts.invalid_utf8_line_count = 1,
        |counts| counts.over_line_cap_count = 1,
    ];
    for veto in vetoes {
        let mut red = residue.clone();
        veto(&mut red.counts);
        assert!(!red.settle_non_progressing_residue());
        assert!(red.has_errors());
        assert!(red.has_unsettled_residue());
        assert_eq!(red.counts.terminal_ownership_incomplete_file_count, 0);
        assert!(red.counts.settled_residue().is_none());
    }
    // An unreleased Codex inventory hold vetoes settlement the same way,
    // though it adds no count; alone it still keeps the generation red.
    let hold = Some(CodexInventoryHold::default());
    let mut held = residue.clone();
    held.residue.codex_inventory_hold = hold.clone();
    assert!(held.has_retryable_problems());
    assert!(!held.settle_non_progressing_residue());
    assert!(held.has_errors());
    assert!(held.counts.settled_residue().is_none());
    let mut held_only = checkpoint(ScanTraversalCounts::default());
    held_only.residue.codex_inventory_hold = hold;
    assert!(held_only.has_errors());
    assert!(!held_only.has_unsettled_residue());

    let mut settled = residue.clone();
    assert!(settled.settle_non_progressing_residue());
    assert!(!settled.has_errors());
    assert_eq!(
        settled.counts.settled_residue(),
        Some(SettledScanResidue {
            ownership_incomplete_file_count: 1,
            zero_snapshot_usage_evidence_count: 1,
            dropped_usage_record_count: 1_105,
        })
    );
    assert!(
        !settled.settle_non_progressing_residue(),
        "settling is idempotent within a generation"
    );

    // Legacy cap fields no longer subtract from the terminal drop residue.
    let mut with_cap_loss = checkpoint(ScanTraversalCounts {
        over_line_cap_count: 11,
        terminal_over_line_cap_count: 11,
        recognized_usage_drop_count: 11 + 577,
        terminal_recognized_usage_drop_count: 11,
        dropped_usage_record_count: 11 + 577,
        terminal_dropped_usage_record_count: 11,
        ownership_incomplete_file_count: 2,
        zero_snapshot_usage_evidence_count: 1,
        ..ScanTraversalCounts::default()
    });
    assert!(with_cap_loss.settle_non_progressing_residue());
    assert!(!with_cap_loss.has_errors());
    assert_eq!(
        with_cap_loss.counts.settled_residue(),
        Some(SettledScanResidue {
            ownership_incomplete_file_count: 2,
            zero_snapshot_usage_evidence_count: 1,
            dropped_usage_record_count: 588,
        })
    );

    let clean = checkpoint(ScanTraversalCounts::default());
    assert!(!clean.has_errors());
    assert!(clean.counts.settled_residue().is_none());
}

/// Residue is settled only once discovery has finished: a page that still
/// has candidates queued keeps the census red and the counts unsettled.
#[test]
fn residue_is_not_settled_while_candidates_are_still_pending() {
    let fixture = CodexResidueFixture::create("codex-residue-pending-candidates");
    fixture.insert_thread(ACTIVE_RESIDUE_SESSION, 577, "agent_created_thread");
    // Sorts before the healthy rollouts so the first bounded page parses it.
    fixture.write_rollout(
        &fixture.sessions,
        ACTIVE_RESIDUE_SESSION,
        "2026-07-30T11-35-45",
    );
    for (position, session_id) in HEALTHY_SESSIONS.iter().take(2).enumerate() {
        fixture.insert_thread(session_id, 40, "user");
        fixture.write_rollout(
            &fixture.sessions,
            session_id,
            &format!("2026-08-2{position}T09-00-00"),
        );
    }
    let roots = fixture.roots();
    let mut index = ScanIndex::default();
    let first = scan_source_roots_with_limit(
        SnapshotSource::Codex,
        &roots,
        &mut index,
        &cycle_clock(0),
        BACKFILL_WINDOW_DAYS,
        1,
    )
    .expect("first bounded page");
    assert_eq!(first.scanned_file_count, 1);
    assert_eq!(first.ownership_incomplete_file_count, 1);
    assert!(!first.census_complete);
    assert!(first.scan_cap_hit);
    let traversal = index
        .traversal
        .as_ref()
        .expect("bounded traversal continues");
    assert!(!traversal.pending_candidates.is_empty());
    assert_eq!(traversal.counts.terminal_ownership_incomplete_file_count, 0);
    assert!(traversal.has_unsettled_residue());
    assert_eq!(
        traversal.unhealthy_retry_attempt, 0,
        "not a retry, just paging"
    );
    assert!(index.scan_residue_witness.is_none());

    let mut last = first;
    for cycle in 1..4 {
        last = scan_source_roots_with_limit(
            SnapshotSource::Codex,
            &roots,
            &mut index,
            &cycle_clock(cycle),
            BACKFILL_WINDOW_DAYS,
            1,
        )
        .expect("later bounded page");
        if last.census_complete {
            break;
        }
    }
    assert!(last.census_complete, "{last:#?}");
    assert!(index.traversal.is_none());
    assert_eq!(
        index
            .scan_residue_witness
            .as_ref()
            .map(|witness| witness.ownership_incomplete_file_count),
        Some(1)
    );
    let _ = fs::remove_dir_all(fixture.home);
}

/// A genuine retryable problem beside the residue keeps the census red,
/// leaves the residue unsettled, and re-arms the bounded latch on the
/// usual backoff - up to the cap, never past it.
#[cfg(unix)]
#[test]
fn retryable_problem_keeps_the_census_red_and_the_latch_bounded() {
    use std::os::unix::fs::symlink;

    let fixture = CodexResidueFixture::create("codex-residue-with-retryable-problem");
    fixture.insert_thread(RESIDUE_SESSION, 1_105, "agent_created_thread");
    fixture.write_rollout(&fixture.archived, RESIDUE_SESSION, "2026-07-30T11-35-45");
    fixture.insert_thread(HEALTHY_SESSIONS[0], 40, "user");
    fixture.write_rollout(
        &fixture.sessions,
        HEALTHY_SESSIONS[0],
        "2026-08-20T09-00-00",
    );
    let outside = temp_dir("codex-residue-symlink-target");
    symlink(&outside, fixture.sessions.join("escape")).expect("create directory symlink");
    let roots = fixture.roots();
    let mut index = ScanIndex::default();

    let started = "2026-09-03T00:00:00Z";
    let first = scan_source_roots(
        SnapshotSource::Codex,
        &roots,
        &mut index,
        started,
        BACKFILL_WINDOW_DAYS,
    )
    .expect("first unhealthy generation");
    assert_eq!(first.symlink_rejected_count, 1);
    // The rejected directory prevents proving that either physical file is
    // the whole logical session, so both remain held before a replacement:
    // the inventory hold owes them, and they add no ownership count.
    assert_eq!(first.ownership_incomplete_file_count, 0);
    assert_eq!(
        index
            .traversal
            .as_ref()
            .and_then(|traversal| traversal.residue.codex_inventory_hold.as_ref())
            .map(|hold| hold.owed.len()),
        Some(2)
    );
    assert!(first.snapshots.is_empty());
    assert!(!first.census_complete);
    assert!(first.scan_cap_hit);
    assert!(index.scan_residue_witness.is_none());
    // The receipt-facing view of the same veto: the loss is disclosed,
    // none of it is terminal, and no witness counts describe this scan.
    assert_eq!(first.terminal_ownership_incomplete_file_count, 0);
    assert_eq!(first.terminal_dropped_usage_record_count, 0);
    assert_eq!(first.census_residue_index_key_count, 0);
    assert_eq!(first.census_residue_archived_rollout_count, 0);
    let now = rfc3339_unix_seconds(started).expect("fixture clock");
    {
        let traversal = index.traversal.as_ref().expect("red witness stays durable");
        assert_eq!(traversal.counts.terminal_ownership_incomplete_file_count, 0);
        assert!(traversal.has_retryable_problems());
        assert_eq!(traversal.unhealthy_retry_attempt, 1);
        assert_eq!(
            traversal.unhealthy_retry_not_before_unix_seconds,
            Some(now + 60)
        );
    }

    let quiet = scan_source_roots(
        SnapshotSource::Codex,
        &roots,
        &mut index,
        "2026-09-03T00:00:30Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("retry not yet due");
    assert_eq!(quiet.scanned_file_count, 0);
    assert!(!quiet.census_complete);
    assert_eq!(
        index
            .traversal
            .as_ref()
            .map(|traversal| traversal.unhealthy_retry_attempt),
        Some(1)
    );

    // Each due retry re-walks, stays red, and re-arms on the next delay;
    // the attempt saturates at the cap and the delay at one hour.
    let expected_attempts = [2_u8, 3, 4, 5, 6, 7, 7, 7, 7];
    for expected in expected_attempts {
        let deadline = index
            .traversal
            .as_ref()
            .and_then(|traversal| traversal.unhealthy_retry_not_before_unix_seconds)
            .expect("an unhealthy traversal always carries a deadline");
        let collected_at = OffsetDateTime::from_unix_timestamp(deadline as i64)
            .expect("deadline")
            .format(&Rfc3339)
            .expect("format");
        let retried = scan_source_roots(
            SnapshotSource::Codex,
            &roots,
            &mut index,
            &collected_at,
            BACKFILL_WINDOW_DAYS,
        )
        .expect("due retry");
        assert!(!retried.census_complete);
        assert_eq!(retried.symlink_rejected_count, 1);
        let traversal = index.traversal.as_ref().expect("still red");
        assert_eq!(
            traversal.census_window_end, collected_at,
            "the retry re-walked"
        );
        assert_eq!(traversal.unhealthy_retry_attempt, expected);
        assert!(traversal.unhealthy_retry_attempt <= UNHEALTHY_SCAN_RETRY_MAX_ATTEMPTS);
        let next = traversal
            .unhealthy_retry_not_before_unix_seconds
            .expect("re-armed");
        assert_eq!(
            next,
            deadline + unhealthy_scan_retry_delay_seconds(expected)
        );
        assert!(next <= deadline + UNHEALTHY_SCAN_RETRY_MAX_SECONDS);
    }
    assert_eq!(
        unhealthy_scan_retry_delay_seconds(7),
        UNHEALTHY_SCAN_RETRY_MAX_SECONDS
    );

    // Removing the retryable problem lets the next due retry settle the
    // residue and complete.
    fs::remove_file(fixture.sessions.join("escape")).expect("remove symlink");
    let deadline = index
        .traversal
        .as_ref()
        .and_then(|traversal| traversal.unhealthy_retry_not_before_unix_seconds)
        .expect("deadline");
    let collected_at = OffsetDateTime::from_unix_timestamp(deadline as i64)
        .expect("deadline")
        .format(&Rfc3339)
        .expect("format");
    let repaired = scan_source_roots(
        SnapshotSource::Codex,
        &roots,
        &mut index,
        &collected_at,
        BACKFILL_WINDOW_DAYS,
    )
    .expect("repaired generation");
    assert!(repaired.census_complete, "{repaired:#?}");
    assert_eq!(repaired.ownership_incomplete_file_count, 1);
    assert!(index.traversal.is_none());
    assert_eq!(
        index
            .scan_residue_witness
            .as_ref()
            .map(|witness| witness.archived_residue_file_count()),
        Some(1)
    );
    let _ = fs::remove_dir_all(fixture.home);
    let _ = fs::remove_dir_all(outside);
}

/// The dormant-slot shape - attempt 46 with a deadline fifteen hours stale -
/// is retried immediately and clamped to the cap, and a persisted witness
/// with no deadline at all (written before the deadline existed) is due
/// now rather than fenced forever.
#[cfg(unix)]
#[test]
fn unhealthy_retry_latch_saturates_at_its_cap_and_a_missing_deadline_is_due_now() {
    use std::os::unix::fs::symlink;

    let root = temp_dir("latch-cap-root");
    let outside = temp_dir("latch-cap-outside");
    symlink(&outside, root.join("escape")).expect("create directory symlink");
    fs::write(
        root.join("session.jsonl"),
        "{\"type\":\"message_end\",\"message\":{\"model\":\"gpt-5.4\",\"timestamp\":1784707201000,\"usage\":{\"input\":3,\"output\":1}}}\n",
    )
    .expect("write healthy transcript");
    let roots = vec![root.clone()];
    let mut index = ScanIndex::default();
    let started = "2026-09-03T00:00:00Z";
    let now = rfc3339_unix_seconds(started).expect("fixture clock");
    let stale_witness =
        |_: &ScanIndex, attempt: u8, deadline: Option<u64>| ScanTraversalCheckpoint {
            context_fingerprint: scan_traversal_context_fingerprint(
                SnapshotSource::Pi,
                &roots,
                BACKFILL_WINDOW_DAYS,
            ),
            census_window_end: "2026-09-02T09:00:00Z".to_string(),
            scan_roots: Vec::new(),
            pending_directories: VecDeque::new(),
            pending_candidates: VecDeque::new(),
            observed_index_keys: Default::default(),

            oversized_discovery: Default::default(),

            codex_rollout_paths: BTreeSet::new(),
            codex_join_directory_census: None,
            reconciliation_upper_bound: None,
            reconciliation_after: None,
            reconciliation_started: false,
            watcher_hint_seen: false,
            codex_freshness_yield: false,
            retired_codex_parent_resolution_retry_required: serde::de::IgnoredAny,
            unhealthy_retry_attempt: attempt,
            unhealthy_retry_not_before_unix_seconds: deadline,
            counts: ScanTraversalCounts {
                symlink_rejected_count: 1,
                ..ScanTraversalCounts::default()
            },
            residue: ScanTraversalResidue::default(),
            listing_started_unix_seconds: None,
            listing_owed_requeued_unix_seconds: Default::default(),
            rewalk_owed: false,
        };

    index.traversal = Some(stale_witness(&index, 46, Some(now - 15 * 60 * 60)));
    let scan = scan_source_roots(
        SnapshotSource::Pi,
        &roots,
        &mut index,
        started,
        BACKFILL_WINDOW_DAYS,
    )
    .expect("stale deadline is due now");
    assert!(!scan.census_complete);
    assert_eq!(scan.scanned_file_count, 1, "the retry re-walked the root");
    let traversal = index.traversal.as_ref().expect("still red");
    assert_eq!(traversal.census_window_end, started);
    assert_eq!(
        traversal.unhealthy_retry_attempt,
        UNHEALTHY_SCAN_RETRY_MAX_ATTEMPTS
    );
    assert_eq!(
        traversal.unhealthy_retry_not_before_unix_seconds,
        Some(now + UNHEALTHY_SCAN_RETRY_MAX_SECONDS)
    );

    for hour in 1..4_u64 {
        let collected_at = OffsetDateTime::from_unix_timestamp(
            (now + hour * UNHEALTHY_SCAN_RETRY_MAX_SECONDS) as i64,
        )
        .expect("clock")
        .format(&Rfc3339)
        .expect("format");
        let scan = scan_source_roots(
            SnapshotSource::Pi,
            &roots,
            &mut index,
            &collected_at,
            BACKFILL_WINDOW_DAYS,
        )
        .expect("hourly retry");
        assert!(!scan.census_complete);
        let traversal = index.traversal.as_ref().expect("still red");
        assert_eq!(traversal.census_window_end, collected_at);
        assert_eq!(
            traversal.unhealthy_retry_attempt,
            UNHEALTHY_SCAN_RETRY_MAX_ATTEMPTS
        );
        assert_eq!(
            traversal.unhealthy_retry_not_before_unix_seconds,
            Some(now + (hour + 1) * UNHEALTHY_SCAN_RETRY_MAX_SECONDS)
        );
    }

    // No deadline at all: due now, and the counter resumes from where the
    // persisted witness left it.
    index.traversal = Some(stale_witness(&index, 3, None));
    let later = "2026-09-03T06:00:00Z";
    let scan = scan_source_roots(
        SnapshotSource::Pi,
        &roots,
        &mut index,
        later,
        BACKFILL_WINDOW_DAYS,
    )
    .expect("missing deadline is due now");
    assert!(!scan.census_complete);
    let traversal = index.traversal.as_ref().expect("still red");
    assert_eq!(traversal.census_window_end, later, "the retry re-walked");
    assert_eq!(traversal.unhealthy_retry_attempt, 4);
    assert_eq!(
        traversal.unhealthy_retry_not_before_unix_seconds,
        Some(rfc3339_unix_seconds(later).expect("clock") + 480)
    );

    // The latch clears with the problem: the next due retry completes and
    // drops the traversal, so a fresh generation starts at zero.
    fs::remove_file(root.join("escape")).expect("remove symlink");
    let scan = scan_source_roots(
        SnapshotSource::Pi,
        &roots,
        &mut index,
        "2026-09-03T06:08:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("repaired generation");
    assert!(scan.census_complete);
    assert!(index.traversal.is_none());
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(outside);
}

/// Residue rollouts under the archived root and under the active root are
/// handled alike: the witness names which of them sits under an archived
/// root, and a state row without a rollout emits nothing even once the
/// census completes.
#[test]
fn archived_and_active_residue_is_witnessed_and_state_rows_emit_nothing() {
    let fixture = CodexResidueFixture::create("codex-residue-archived-and-active");
    fixture.insert_thread(RESIDUE_SESSION, 1_105, "agent_created_thread");
    let archived_path =
        fixture.write_rollout(&fixture.archived, RESIDUE_SESSION, "2026-07-30T11-35-45");
    fixture.insert_thread(ACTIVE_RESIDUE_SESSION, 900, "agent_created_thread");
    let active_path = fixture.write_rollout(
        &fixture.sessions,
        ACTIVE_RESIDUE_SESSION,
        "2026-08-01T08-00-00",
    );
    let state_only = "019fb22c-0000-7000-8000-000000000077";
    fixture.insert_thread(state_only, 77, "user");
    fixture.insert_thread(HEALTHY_SESSIONS[0], 40, "user");
    fixture.write_rollout(
        &fixture.sessions,
        HEALTHY_SESSIONS[0],
        "2026-08-20T09-00-00",
    );
    let roots = fixture.roots();
    let mut index = ScanIndex::default();

    let scan = scan_source_roots(
        SnapshotSource::Codex,
        &roots,
        &mut index,
        &cycle_clock(0),
        BACKFILL_WINDOW_DAYS,
    )
    .expect("scan archived and active residue");
    assert!(scan.census_complete, "{scan:#?}");
    assert_eq!(scan.ownership_incomplete_file_count, 2);
    // What the terminal receipt will read off this scan: every disclosed
    // loss class equals its settled counterpart, and the witness is
    // reported as counts only (two residue keys, one under an archived
    // root).
    assert_eq!(scan.terminal_ownership_incomplete_file_count, 2);
    assert_eq!(
        scan.terminal_zero_snapshot_usage_evidence_count,
        scan.zero_snapshot_usage_evidence_count
    );
    assert_eq!(
        scan.terminal_recognized_usage_drop_count,
        scan.recognized_usage_drop_count
    );
    assert_eq!(
        scan.terminal_dropped_usage_record_count,
        scan.dropped_usage_record_count
    );
    assert_eq!(scan.terminal_over_line_cap_count, scan.over_line_cap_count);
    assert_eq!(scan.census_residue_index_key_count, 2);
    assert_eq!(scan.census_residue_archived_rollout_count, 1);
    let emitted = scan
        .snapshots
        .iter()
        .map(|snapshot| snapshot.source_session_id.as_str())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        emitted,
        BTreeSet::from([HEALTHY_SESSIONS[0]]),
        "the file-backed entity only; {state_only} has no rollout"
    );
    let witness = index.scan_residue_witness.clone().expect("residue witness");
    assert_eq!(witness.ownership_incomplete_file_count, 2);
    assert_eq!(
        witness.index_keys,
        BTreeSet::from([
            local_index_key(&archived_path),
            local_index_key(&active_path)
        ])
    );
    assert_eq!(witness.archived_residue_file_count(), 1);

    // The witness survives a round trip and an unchanged generation.
    let persisted = serde_json::to_vec(&index).expect("serialize index");
    let mut index: ScanIndex = serde_json::from_slice(&persisted).expect("restore index");
    assert_eq!(index.scan_residue_witness.as_ref(), Some(&witness));
    let again = scan_source_roots(
        SnapshotSource::Codex,
        &roots,
        &mut index,
        &cycle_clock(1),
        BACKFILL_WINDOW_DAYS,
    )
    .expect("unchanged generation");
    assert!(again.census_complete);
    assert_eq!(again.ownership_incomplete_file_count, 2);
    assert!(index
        .scan_residue_witness
        .as_ref()
        .is_some_and(|next| next.same_residue(&witness)));

    // New input - the state rows stop declaring provider-created threads -
    // re-derives both files as ordinary all-local rollouts and clears the
    // witness. Nothing about the earlier settlement had to be undone.
    fixture.set_thread_source(RESIDUE_SESSION, "user");
    fixture.set_thread_source(ACTIVE_RESIDUE_SESSION, "user");
    let resolved = scan_source_roots(
        SnapshotSource::Codex,
        &roots,
        &mut index,
        &cycle_clock(2),
        BACKFILL_WINDOW_DAYS,
    )
    .expect("resolved generation");
    assert!(resolved.census_complete, "{resolved:#?}");
    assert_eq!(resolved.ownership_incomplete_file_count, 0);
    assert_eq!(resolved.dropped_usage_record_count, 0);
    // A clean census reports no settled share and no witness counts.
    assert_eq!(resolved.terminal_ownership_incomplete_file_count, 0);
    assert_eq!(resolved.terminal_dropped_usage_record_count, 0);
    assert_eq!(resolved.census_residue_index_key_count, 0);
    assert_eq!(resolved.census_residue_archived_rollout_count, 0);
    let emitted = resolved
        .snapshots
        .iter()
        .map(|snapshot| snapshot.source_session_id.as_str())
        .collect::<BTreeSet<_>>();
    assert!(emitted.contains(RESIDUE_SESSION));
    assert!(emitted.contains(ACTIVE_RESIDUE_SESSION));
    assert!(index.scan_residue_witness.is_none());
    let _ = fs::remove_dir_all(fixture.home);
}

#[test]
fn periodic_scan_discovers_root_created_after_watcher_startup() {
    let parent = temp_dir("late-scan-root-parent");
    let root = parent.join("sessions-created-later");
    let mut index = ScanIndex::default();
    let (absent, disappearance_events) = disappearance_diagnostics::observe(|| {
        scan_source_roots(
            SnapshotSource::Pi,
            std::slice::from_ref(&root),
            &mut index,
            "2026-07-31T00:00:00Z",
            BACKFILL_WINDOW_DAYS,
        )
        .expect("missing optional root is complete-empty")
    });
    assert_eq!(disappearance_events, [[0; 4], [0; 4], [0, 0, 0, 0]]);
    assert!(absent.census_complete);
    assert!(index.known_configured_scan_roots.is_empty());

    fs::create_dir_all(&root).expect("create root after watcher startup");
    fs::write(
        root.join("session.jsonl"),
        "{\"type\":\"message_end\",\"message\":{\"model\":\"gpt-5.4\",\"timestamp\":1784707201000,\"usage\":{\"input\":3,\"output\":1}}}\n",
    )
    .expect("write late session");
    let found = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-31T00:05:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("periodic scan finds late root");
    assert!(found.census_complete);
    assert_eq!(found.snapshots.len(), 1);
    assert!(index
        .known_configured_scan_roots
        .contains(&local_index_key(&root)));
    let _ = fs::remove_dir_all(parent);
}

#[test]
fn previously_observed_root_disappearance_fails_red_until_root_returns() {
    let parent = temp_dir("disappearing-scan-root-parent");
    let root = parent.join("sessions");
    fs::create_dir_all(&root).expect("create observed root");
    fs::write(
        root.join("session.jsonl"),
        "{\"type\":\"message_end\",\"message\":{\"model\":\"gpt-5.4\",\"timestamp\":1784707201000,\"usage\":{\"input\":3,\"output\":1}}}\n",
    )
    .expect("write observed entity");
    let mut index = ScanIndex::default();
    let first = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-31T00:00:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("observe configured root");
    assert!(first.census_complete);
    assert_eq!(index.files.len(), 1);

    let authoritative_files = serde_json::to_vec(&index.files).unwrap();
    fs::remove_dir_all(&root).expect("temporarily remove configured root");
    let (missing, disappearance_events) = disappearance_diagnostics::observe(|| {
        scan_source_roots(
            SnapshotSource::Pi,
            std::slice::from_ref(&root),
            &mut index,
            "2026-07-31T00:05:00Z",
            BACKFILL_WINDOW_DAYS,
        )
        .expect("missing root is a source-local red witness")
    });
    assert_eq!(disappearance_events, [[0; 4], [0; 4], [0, 1, 0, 0]]);
    assert_eq!(
        serde_json::to_vec(&index.files).unwrap(),
        authoritative_files,
        "missing-root diagnostics preserve prior authoritative entries byte-for-byte"
    );
    assert!(!missing.census_complete);
    assert_eq!(missing.disappeared_file_count, 1);
    assert_eq!(index.files.len(), 1, "prior entities remain authoritative");

    fs::create_dir_all(&root).expect("restore configured root empty");
    let restored = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-31T00:06:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("restored root converges through a fresh complete census");
    assert!(restored.census_complete);
    assert!(index.files.is_empty());
    let _ = fs::remove_dir_all(parent);
}

#[test]
fn bounded_reader_step_io_error_cannot_resume_a_partial_line() {
    struct FailingReader {
        data: &'static [u8],
        offset: usize,
        fail_after: usize,
        fills: usize,
        kind: std::io::ErrorKind,
    }
    impl std::io::Read for FailingReader {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            let bytes = self.fill_buf()?;
            let n = bytes.len().min(out.len());
            out[..n].copy_from_slice(&bytes[..n]);
            self.consume(n);
            Ok(n)
        }
    }
    impl std::io::BufRead for FailingReader {
        fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
            self.fills += 1;
            if self.offset >= self.fail_after {
                return Err(std::io::Error::new(self.kind, "injected read failure"));
            }
            Ok(&self.data[self.offset..self.fail_after.min(self.data.len())])
        }
        fn consume(&mut self, n: usize) {
            self.offset += n;
        }
    }
    for fail_after in [0, 2] {
        for kind in [std::io::ErrorKind::Interrupted, std::io::ErrorKind::Other] {
            let mut reader = BoundedJsonlReader::new(FailingReader {
                data: b"{\"n\":1}\n",
                offset: 0,
                fail_after,
                fills: 0,
                kind,
            });
            assert_eq!(
                reader
                    .step(|_| panic!("incomplete line"))
                    .unwrap_err()
                    .kind(),
                kind
            );
            let fills = reader.reader.fills;
            assert!(reader.buf.is_empty());
            assert_eq!(reader.report, JsonlReadReport::default());
            for _ in 0..2 {
                assert_eq!(
                    reader
                        .step(|_| panic!("error must not replay"))
                        .unwrap_err()
                        .kind(),
                    kind
                );
                assert_eq!(
                    reader.reader.fills, fills,
                    "failed reader must not read suffix"
                );
            }
        }
    }
}

#[test]
fn bounded_traversal_and_watcher_keep_frozen_age_scope() {
    for hinted in [false, true] {
        let root = temp_dir("bounded-watcher-age-cutoff");
        let path = root.join("session.jsonl");
        fs::write(
        &path,
        "{\"type\":\"message_end\",\"message\":{\"model\":\"gpt-5.4\",\"timestamp\":1784707201000,\"usage\":{\"input\":1,\"output\":1}}}\n",
    )
    .expect("write watcher age-cutoff fixture");
        let future_boundary = (OffsetDateTime::now_utc() + time::Duration::days(365))
            .format(&Rfc3339)
            .expect("format future frozen boundary");
        let mut index = ScanIndex::default();

        let scan = scan_source_roots_with_limit_and_attribution(
            SnapshotSource::Pi,
            std::slice::from_ref(&root),
            &mut index,
            &future_boundary,
            1,
            1,
            None,
            None,
            if hinted {
                std::slice::from_ref(&path)
            } else {
                &[]
            },
            false,
        )
        .expect("scan out-of-scope watcher hint");

        assert!(scan.census_complete);
        assert_eq!(scan.discovered_file_count, 0);
        assert!(scan.snapshots.is_empty());
        assert!(index.files.is_empty());
        let _ = fs::remove_dir_all(root);
    }
}

#[test]
fn every_lossy_line_class_is_quarantined_or_terminally_disclosed() {
    {
        let session = "{\"type\":\"session\",\"session_id\":\"019e2700-1111-7000-9000-111111111111\",\"cwd\":\"/tmp/ottto\",\"timestamp\":\"2026-07-22T08:00:00Z\"}\n";
        let usage = "{\"type\":\"message_end\",\"message\":{\"provider\":\"openai\",\"model\":\"gpt-5.4\",\"api\":\"responses\",\"timestamp\":1784707201000,\"usage\":{\"input\":12,\"output\":4,\"cacheRead\":0,\"cacheWrite\":0}}}\n";
        let cases = ["invalid-utf8", "recognized-drop"];
        for case in cases {
            let root = temp_dir(case);
            let path = root.join("session.jsonl");
            let mut bytes = format!("{session}{usage}").into_bytes();
            match case {
                "invalid-utf8" => bytes.extend_from_slice(&[0xff, b'\n']),
                "recognized-drop" => bytes.extend_from_slice(
                    b"{\"type\":\"message_end\",\"message\":{\"usage\":{\"input\":\"invalid\"}}}\n",
                ),
                _ => unreachable!(),
            }
            fs::write(&path, bytes).expect("write lossy fixture");
            let mut index = ScanIndex::default();
            let scan = scan_source_roots_with_limit(
                SnapshotSource::Pi,
                std::slice::from_ref(&root),
                &mut index,
                "2026-07-22T08:02:00Z",
                BACKFILL_WINDOW_DAYS,
                MAX_BACKFILL_FILES_PER_SOURCE,
            )
            .expect("lossy file is isolated");
            match case {
                "invalid-utf8" => {
                    assert!(!scan.census_complete, "{case}");
                    assert_eq!(scan.snapshots.len(), 1, "{case}");
                    assert_eq!(
                        (
                            scan.snapshots[0].input_tokens,
                            scan.snapshots[0].output_tokens
                        ),
                        (12, 4)
                    );
                    assert_eq!(index.files.len(), 1, "{case}");
                    assert_eq!(scan.invalid_utf8_line_count, 1);
                }
                "recognized-drop" => {
                    // Discarded records do not withhold healthy siblings.
                    assert!(scan.census_complete, "{case}");
                    assert_eq!(scan.snapshots.len(), 1, "{case}");
                    assert_eq!(
                        (
                            scan.snapshots[0].input_tokens,
                            scan.snapshots[0].output_tokens
                        ),
                        (12, 4)
                    );
                    assert_eq!(index.files.len(), 1, "{case}");
                    assert_eq!(scan.recognized_usage_drop_count, 1);
                }
                _ => unreachable!(),
            }
            let _ = fs::remove_dir_all(root);
        }
    };
}

/// [format] Historical terminal dispositions retire with moved or deleted files.
#[test]
fn terminal_dispositions_are_pruned_when_their_file_moves_or_disappears() {
    {
        let source = SnapshotSource::ClaudeCode;
        let root = temp_dir("terminal-disposition-prune");
        let original = root.join("session-a.jsonl");
        let moved = root.join("session-b.jsonl");
        fs::write(&original, "{\"type\":\"assistant\",\"sessionId\":\"historical-loss\",\"timestamp\":\"2026-07-22T08:00:01Z\",\"message\":{\"id\":\"m1\",\"model\":\"fixture-model\",\"usage\":{\"input_tokens\":12,\"output_tokens\":4}}}\n").unwrap();

        let traverse = |index: &mut ScanIndex, at: &str| {
            let mut result = scan_source_roots_with_limit(
                source,
                std::slice::from_ref(&root),
                index,
                at,
                BACKFILL_WINDOW_DAYS,
                MAX_BACKFILL_FILES_PER_SOURCE,
            )
            .expect("traversal completes");
            assert!(result.census_complete);
            finalize_scan_after_policy(source, &mut result, index);
            result
        };

        let mut index = ScanIndex::default();
        let first = traverse(&mut index, "2026-07-22T08:02:00Z");
        assert_eq!(first.scanned_file_count, 1);
        assert_eq!(first.over_line_cap_count, 0);
        let key = local_index_key(&original);
        let historical: TerminalJsonlDisposition = serde_json::from_value(json!({
            "source_file_fingerprint": index.files[&key].source_file_fingerprint,
            "parser_generation": "bounded_jsonl_terminal:v1:max_line_bytes=16777216",
            "loss": {"over_line_cap_count":1,"recognized_usage_drop_count":1,"dropped_usage_record_count":1}
        })).unwrap();
        index
            .terminal_jsonl_dispositions
            .insert(key, historical.clone());
        assert_eq!(index.terminal_jsonl_dispositions.len(), 1);
        assert!(index
            .terminal_jsonl_dispositions
            .contains_key(&local_index_key(&original)));

        // Moved path: the same bytes are a new object. The new key is recorded
        // and the old key must NOT be carried forward beside it.
        fs::rename(&original, &moved).expect("rename terminal fixture");
        let after_move = traverse(&mut index, "2026-07-22T08:07:00Z");
        assert_eq!(
            after_move.scanned_file_count, 1,
            "moved object is read once"
        );
        assert_eq!(
            after_move.over_line_cap_count, 0,
            "a new path has no new size loss"
        );
        assert!(
            index.terminal_jsonl_dispositions.is_empty(),
            "renamed-away history is pruned"
        );
        let moved_key = local_index_key(&moved);
        index.terminal_jsonl_dispositions.insert(
            moved_key.clone(),
            TerminalJsonlDisposition {
                source_file_fingerprint: index.files[&moved_key].source_file_fingerprint.clone(),
                ..historical
            },
        );
        assert_eq!(index.files.len(), 1);

        // Deleted path: nothing indexed corresponds to the disposition at all.
        fs::remove_file(&moved).expect("remove terminal fixture");
        let after_delete = traverse(&mut index, "2026-07-22T08:12:00Z");
        assert_eq!(after_delete.scanned_file_count, 0);
        assert!(
            index.terminal_jsonl_dispositions.is_empty(),
            "a deleted file leaves no durable disposition behind"
        );
        assert!(index.files.is_empty());
        let _ = fs::remove_dir_all(root);
    };
}

#[test]
fn lossy_file_has_no_finalization_side_effects_while_healthy_sibling_progresses() {
    let root = temp_dir("scan-lossy-with-healthy-sibling");
    let valid_session = |session_id: &str| {
        format!(
            concat!(
                "{{\"type\":\"session\",\"session_id\":\"{}\",\"cwd\":\"/tmp/ottto\",\"timestamp\":\"2026-07-22T08:00:00Z\"}}\n",
                "{{\"type\":\"message_end\",\"message\":{{\"provider\":\"openai\",\"model\":\"gpt-5.4\",\"api\":\"responses\",\"timestamp\":1784707201000,\"usage\":{{\"input\":12,\"output\":4,\"cacheRead\":0,\"cacheWrite\":0}}}}}}\n"
            ),
            session_id
        )
    };
    fs::write(
        root.join("a-healthy.jsonl"),
        valid_session("019e2700-1111-7000-9000-111111111111"),
    )
    .expect("write healthy sibling");
    fs::write(
        root.join("b-lossy.jsonl"),
        format!(
            "{}this is not valid json\n",
            valid_session("019e2700-2222-7000-9000-222222222222")
        ),
    )
    .expect("write lossy sibling");

    let mut index = ScanIndex::default();
    let mut scan = scan_source_roots_with_limit(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-22T08:02:00Z",
        BACKFILL_WINDOW_DAYS,
        MAX_BACKFILL_FILES_PER_SOURCE,
    )
    .expect("lossy sibling is isolated");
    assert!(!scan.census_complete);
    assert_eq!(scan.snapshots.len(), 2);
    assert_eq!(index.files.len(), 2);
    assert_eq!(index.file_snapshot_fingerprints.len(), 0);

    finalize_scan_after_policy(SnapshotSource::Pi, &mut scan, &mut index);
    assert_eq!(scan.snapshots.len(), 2);
    assert_eq!(index.files.len(), 2);
    assert_eq!(index.file_snapshot_fingerprints.len(), 2);
    assert_eq!(index.snapshot_activity_at.len(), 2);
    assert!(scan
        .snapshots
        .iter()
        .all(|item| (item.input_tokens, item.output_tokens) == (12, 4)));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn codex_parser_extracts_current_jsonl_shape_without_prompts() {
    let item = parse_one_codex_jsonl(
        "codex",
        concat!(
            "{\"timestamp\":\"2026-05-06T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019dfb9a-1f58-7580-afe7-e8d4f969b0f7\"}}\n",
            "{\"timestamp\":\"2026-05-06T10:01:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"thread_name_updated\",\"thread_id\":\"019dfb9a-1f58-7580-afe7-e8d4f969b0f7\",\"thread_name\":\"Improve sessions UI\"}}\n",
            "{\"timestamp\":\"2026-05-06T10:02:00Z\",\"type\":\"turn_context\",\"payload\":{\"model\":\"gpt-5.5\",\"cwd\":\"/Users/example/work\"}}\n",
            "{\"timestamp\":\"2026-05-06T10:03:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"reasoning_effort\":\"high\",\"total_token_usage\":{\"input_tokens\":100,\"cached_input_tokens\":40,\"output_tokens\":25,\"reasoning_output_tokens\":7,\"request_count\":3},\"model_context_window\":258400},\"rate_limits\":{\"limit_id\":\"codex\"}}}\n"
        ),
        "2026-05-06T10:04:00Z",
        "file-fingerprint".to_string(),
    );

    assert_eq!(
        item.source_session_id,
        "019dfb9a-1f58-7580-afe7-e8d4f969b0f7"
    );
    assert_eq!(
        item.session_display_name.as_deref(),
        Some("Improve sessions UI")
    );
    assert_eq!(item.input_tokens, 100);
    assert_eq!(item.cache_read_tokens, 40);
    assert_eq!(item.output_tokens, 25);
    assert_eq!(item.reasoning_output_tokens, 7);
    assert_eq!(item.request_count, 3);
    assert_eq!(item.usage_buckets.len(), 1);
    let bucket = &item.usage_buckets[0];
    assert_eq!(bucket.bucket_start, "2026-05-06T10:00:00Z");
    assert_eq!(
        bucket.first_activity_at.as_deref(),
        Some("2026-05-06T10:03:00Z")
    );
    assert_eq!(
        bucket.last_activity_at.as_deref(),
        Some("2026-05-06T10:03:00Z")
    );
    assert_eq!(bucket.model_usage.len(), 1);
    assert_eq!(bucket.model_usage[0].request_count, 3);
    assert_eq!(item.model_usage[0].model, "gpt-5.5");
    // Per-turn reasoning effort tier rides on the model_usage row (item-level
    // aggregate and per-bucket row both carry it).
    assert_eq!(
        item.model_usage[0].reasoning_effort.as_deref(),
        Some("high")
    );
    assert_eq!(
        bucket.model_usage[0].reasoning_effort.as_deref(),
        Some("high")
    );
    assert_eq!(
        item.provenance.input_token_scope.as_deref(),
        Some("inclusive_cached")
    );
    assert!(item.workspace_hash.is_some());
}

#[test]
fn codex_parser_origin_wire_variants() {
    for (source, originator, role) in [
        ("vscode", Some("Codex Desktop"), Some("explorer")),
        ("exec", Some("codex_work_desktop"), None),
        ("cli", None, None),
    ] {
        let path = temp_file("codex-origin");
        let mut payload =
            json!({"id":"019dfb9a-origin-codex", "source":source, "thread_source":"user"});
        if let Some(value) = originator {
            payload["originator"] = json!(value);
        }
        if let Some(value) = role {
            payload["agent_role"] = json!(value);
        }
        fs::write(&path, [json!({"timestamp":"2026-07-21T10:00:00Z","type":"session_meta","payload":payload}), json!({"timestamp":"2026-07-21T10:03:00Z","type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":10,"output_tokens":5,"request_count":1},"model":"gpt-5.5"}}})].into_iter().map(|l|l.to_string()).collect::<Vec<_>>().join("\n")).unwrap();
        let item = parse_codex_jsonl_file(&path, "2026-07-21T10:04:00Z", "fp".into())
            .unwrap()
            .remove(0);
        let origin = item.origin.as_ref().unwrap();
        assert_eq!(origin.thread_source.as_deref(), Some("user"));
        assert_eq!(origin.source.as_deref(), Some(source));
        assert_eq!(origin.originator.as_deref(), originator);
        assert_eq!(origin.agent_role.as_deref(), role);
        assert_eq!(origin.source_subagent, None);
        assert_eq!(item.originator.as_deref(), originator);
        let wire = serde_json::to_value(&item).unwrap();
        assert_eq!(
            wire.get("originator"),
            originator.map(|value| json!(value)).as_ref()
        );
        if role.is_some() {
            assert!(item
                .attribution_facts
                .iter()
                .any(|f| f.field == "provider_surface" && f.value == "codex_desktop"));
            assert!(!item
                .attribution_facts
                .iter()
                .any(|f| f.value == "vscode" || f.field == "origin_kind"));
        }
        let _ = fs::remove_file(path);
    }
}

#[test]
fn codex_parser_emits_direct_scheduled_and_parent_subagent_facts() {
    let automation_path = temp_file("codex-automation-attribution");
    fs::write(
        &automation_path,
        concat!(
            "{\"timestamp\":\"2026-07-19T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"automation-session\",\"source\":\"app_server\",\"originator\":\"Codex Desktop\",\"thread_source\":\"automation\"}}\n",
            "{\"timestamp\":\"2026-07-19T10:01:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":10,\"output_tokens\":5,\"request_count\":1},\"model\":\"gpt-5.6-sol\"}}}\n"
        ),
    )
    .expect("write automation fixture");
    let mut automation = parse_codex_jsonl_file(
        &automation_path,
        "2026-07-19T10:04:00Z",
        "fp-automation".to_string(),
    )
    .expect("parse automation")
    .into_iter()
    .next()
    .expect("automation snapshot");
    assert!(automation
        .attribution_facts
        .iter()
        .any(|fact| { fact.field == "origin_kind" && fact.value == "provider_scheduled_task" }));
    assert!(automation
        .attribution_facts
        .iter()
        .any(|fact| { fact.field == "scheduler_kind" && fact.value == "codex_scheduled" }));
    apply_upload_policy(
        SnapshotSource::Codex,
        std::slice::from_mut(&mut automation),
        SnapshotUploadPolicy {
            session_attribution_enabled: true,
            ..SnapshotUploadPolicy::default()
        },
    );
    let automation_wire = serde_json::to_value(&automation).expect("serialize automation");
    assert!(automation_wire["attribution_facts"]
        .as_array()
        .is_some_and(|facts| facts.iter().any(|fact| {
            fact["field"] == "origin_kind" && fact["value"] == "provider_scheduled_task"
        })));
    let mut unattributed = automation.clone();
    let attributed_fingerprint = unattributed.snapshot_fingerprint.clone();
    apply_upload_policy(
        SnapshotSource::Codex,
        std::slice::from_mut(&mut unattributed),
        SnapshotUploadPolicy::default(),
    );
    let unattributed_wire = serde_json::to_value(&unattributed).expect("serialize empty facts");
    assert!(unattributed_wire.get("attribution_facts").is_none());
    assert_ne!(unattributed.snapshot_fingerprint, attributed_fingerprint);

    let subagent_path = temp_file("codex-subagent-attribution");
    fs::write(
        &subagent_path,
        concat!(
            "{\"timestamp\":\"2026-07-19T11:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"subagent-session\",\"source\":{\"subagent\":{\"thread_spawn\":{\"parent_thread_id\":\"parent-session\",\"depth\":1}}},\"thread_source\":\"subagent\"}}\n",
            "{\"timestamp\":\"2026-07-19T11:01:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":8,\"output_tokens\":4,\"request_count\":1},\"model\":\"gpt-5.6-sol\"}}}\n"
        ),
    )
    .expect("write subagent fixture");
    let mut subagent = parse_codex_jsonl_file(
        &subagent_path,
        "2026-07-19T11:04:00Z",
        "fp-subagent".to_string(),
    )
    .expect("parse subagent")
    .into_iter()
    .next()
    .expect("subagent snapshot");
    assert!(subagent
        .attribution_facts
        .iter()
        .any(|fact| fact.field == "origin_kind" && fact.value == "subagent"));
    assert!(subagent
        .attribution_facts
        .iter()
        .any(|fact| { fact.field == "parent_session_ref" && fact.value == "parent-session" }));
    apply_upload_policy(
        SnapshotSource::Codex,
        std::slice::from_mut(&mut subagent),
        SnapshotUploadPolicy {
            session_attribution_enabled: true,
            ..SnapshotUploadPolicy::default()
        },
    );
    let subagent_wire = serde_json::to_value(&subagent).expect("serialize subagent");
    assert!(subagent_wire["attribution_facts"]
        .as_array()
        .is_some_and(|facts| facts
            .iter()
            .any(|fact| { fact["field"] == "origin_kind" && fact["value"] == "subagent" })));
    assert!(
        subagent_wire
            .get("origin")
            .and_then(|origin| origin.get("parent_session_ref"))
            .is_none(),
        "dark parent metadata must not extend the v6 origin object"
    );

    let _ = fs::remove_file(automation_path);
    let _ = fs::remove_file(subagent_path);
}

#[test]
fn codex_parser_gates_bounded_template_labels_on_existing_title_consent() {
    let home = temp_dir("codex-attribution-groups");
    let schedule_dir = home.join(".codex/automations/schedule-landing");
    fs::create_dir_all(&schedule_dir).expect("schedule dir");
    let scheduled_prompt =
        "Inspect the landing queue, verify every required check, and report safe results.";
    fs::write(
        schedule_dir.join("automation.toml"),
        format!(
            "id = \"schedule-landing\"\nprompt = \"{scheduled_prompt}\"\nstatus = \"ACTIVE\"\n"
        ),
    )
    .expect("schedule definition");
    let encoded_key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([11_u8; 32]);
    let context = crate::session_attribution::SessionAttributionContext::from_activity_hint(
        SnapshotSource::Codex,
        &home,
        true,
        Some(&encoded_key),
        Some(crate::session_attribution::SESSION_ATTRIBUTION_HMAC_KEY_VERSION),
    )
    .expect("attribution context");
    let path = home.join("session.jsonl");
    fs::write(
        &path,
        format!(
            "{{\"timestamp\":\"2026-07-19T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{{\"id\":\"automation-group-session\",\"originator\":\"Codex Desktop\",\"thread_source\":\"automation\"}}}}\n\
                 {{\"timestamp\":\"2026-07-19T10:00:01Z\",\"type\":\"event_msg\",\"payload\":{{\"type\":\"user_message\",\"message\":\"An automation named Landing has fired. Its prompt is: {scheduled_prompt}\"}}}}\n\
                 {{\"timestamp\":\"2026-07-19T10:01:00Z\",\"type\":\"event_msg\",\"payload\":{{\"type\":\"token_count\",\"info\":{{\"total_token_usage\":{{\"input_tokens\":10,\"output_tokens\":5,\"request_count\":1}},\"model\":\"gpt-5.6-sol\"}}}}}}\n"
        ),
    )
    .expect("session");

    let mut item = parse_codex_jsonl_file_with_title_metadata_and_attribution(
        &path,
        "2026-07-19T10:04:00Z",
        "fp-attribution-groups".to_string(),
        &CodexTitleMetadata::default(),
        Some(&context),
    )
    .expect("parse")
    .into_iter()
    .next()
    .expect("snapshot");

    assert!(item
        .attribution_facts
        .iter()
        .any(|fact| fact.field == "template_group_id"));
    assert!(item
        .attribution_facts
        .iter()
        .any(|fact| fact.field == "schedule_definition_id"));
    let local_facts = serde_json::to_string(&item.attribution_facts).expect("local facts");
    assert!(local_facts.contains(scheduled_prompt));
    assert!(!local_facts.contains(path.to_string_lossy().as_ref()));

    let mut labels_disabled = item.clone();
    apply_upload_policy(
        SnapshotSource::Codex,
        std::slice::from_mut(&mut labels_disabled),
        SnapshotUploadPolicy {
            session_attribution_enabled: true,
            ..SnapshotUploadPolicy::default()
        },
    );
    let disabled_wire = serde_json::to_value(&labels_disabled).expect("disabled snapshot wire");
    let disabled_facts = serde_json::to_string(&disabled_wire["attribution_facts"])
        .expect("disabled wire attribution facts");
    assert!(disabled_wire["attribution_facts"].is_array());
    assert!(!disabled_facts.contains("display_label"));
    assert!(!disabled_facts.contains(scheduled_prompt));

    apply_upload_policy(
        SnapshotSource::Codex,
        std::slice::from_mut(&mut item),
        SnapshotUploadPolicy {
            session_attribution_enabled: true,
            session_attribution_labels_enabled: true,
            ..SnapshotUploadPolicy::default()
        },
    );
    let enabled_wire = serde_json::to_value(&item).expect("enabled snapshot wire");
    let enabled_facts = serde_json::to_string(&enabled_wire["attribution_facts"])
        .expect("enabled wire attribution facts");
    assert!(enabled_facts.contains(scheduled_prompt));
    assert!(enabled_facts.contains("prompt_prefix"));
    assert!(!enabled_facts.contains(path.to_string_lossy().as_ref()));

    let mut title_opted_out = item.clone();
    apply_upload_policy(
        SnapshotSource::Codex,
        std::slice::from_mut(&mut title_opted_out),
        SnapshotUploadPolicy {
            session_titles_enabled: false,
            session_attribution_enabled: true,
            session_attribution_labels_enabled: true,
            ..SnapshotUploadPolicy::default()
        },
    );
    let opted_out_wire = serde_json::to_string(&title_opted_out).expect("opted out wire");
    assert!(!opted_out_wire.contains("display_label"));
    assert!(!opted_out_wire.contains(scheduled_prompt));

    let _ = fs::remove_dir_all(home);
}

#[test]
fn codex_parser_uses_observed_usage_events_when_request_count_is_missing() {
    let item = parse_one_codex_jsonl(
        "codex-observed-activity",
        concat!(
            "{\"timestamp\":\"2026-05-06T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019dfb9a-2222-7580-afe7-e8d4f969b0f7\"}}\n",
            "{\"timestamp\":\"2026-05-06T10:03:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":100,\"cached_input_tokens\":40,\"output_tokens\":25},\"model_context_window\":258400}}}\n",
            "{\"timestamp\":\"2026-05-06T11:04:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":150,\"cached_input_tokens\":60,\"output_tokens\":35},\"model_context_window\":258400}}}\n"
        ),
        "2026-05-06T11:05:00Z",
        "file-fingerprint".to_string(),
    );

    assert_eq!(item.request_count, 2);
    assert_eq!(item.usage_buckets.len(), 2);
    assert_eq!(item.usage_buckets[0].bucket_start, "2026-05-06T10:00:00Z");
    assert_eq!(
        item.usage_buckets[0].first_activity_at.as_deref(),
        Some("2026-05-06T10:03:00Z")
    );
    assert_eq!(
        item.usage_buckets[0].last_activity_at.as_deref(),
        Some("2026-05-06T10:03:00Z")
    );
    assert_eq!(item.usage_buckets[0].model_usage[0].request_count, 1);
    assert_eq!(item.usage_buckets[1].bucket_start, "2026-05-06T11:00:00Z");
    assert_eq!(
        item.usage_buckets[1].first_activity_at.as_deref(),
        Some("2026-05-06T11:04:00Z")
    );
    assert_eq!(
        item.usage_buckets[1].last_activity_at.as_deref(),
        Some("2026-05-06T11:04:00Z")
    );
    assert_eq!(item.usage_buckets[1].model_usage[0].request_count, 1);
}

#[test]
fn claude_code_parser_derives_turn_duration_latency_per_session() {
    // Claude Code has no `task_complete` latency event, but every record
    // carries an ms-precision RFC3339 timestamp. A turn's wall-clock
    // duration is the gap from the preceding `type=user` record (real prompt
    // OR tool_result) to the assistant response's first content-block record.
    // The duration is measured once per API response, deduped exactly like
    // token usage, so the several content-block records of one response
    // contribute a single sample.
    let item = parse_one_claude_jsonl(
        "claude-turn-duration",
        concat!(
            // Real user prompt at T+0.
            "{\"timestamp\":\"2026-06-30T12:00:00.000Z\",\"type\":\"user\",\"sessionId\":\"claude-latency-1\",\"message\":{\"role\":\"user\",\"content\":\"do the thing\"}}\n",
            // Response 1 spans two content-block records (thinking + text),
            // both repeating msg_A/req_A + usage. First record lands at
            // T+2.000s -> turn 1 duration = 2000ms; the duplicate is deduped.
            "{\"timestamp\":\"2026-06-30T12:00:02.000Z\",\"type\":\"assistant\",\"sessionId\":\"claude-latency-1\",\"requestId\":\"req_A\",\"message\":{\"id\":\"msg_A\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":100,\"output_tokens\":20}}}\n",
            "{\"timestamp\":\"2026-06-30T12:00:02.750Z\",\"type\":\"assistant\",\"sessionId\":\"claude-latency-1\",\"requestId\":\"req_A\",\"message\":{\"id\":\"msg_A\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":100,\"output_tokens\":20}}}\n",
            // Tool result comes back as a `type=user` record at T+3.000s; it
            // becomes the input moment for the next response.
            "{\"timestamp\":\"2026-06-30T12:00:03.000Z\",\"type\":\"user\",\"sessionId\":\"claude-latency-1\",\"message\":{\"role\":\"user\",\"content\":[{\"type\":\"tool_result\",\"content\":[{\"type\":\"text\",\"text\":\"ok\"}]}]}}\n",
            // Response 2 lands at T+9.000s -> turn 2 duration measured from
            // the tool_result (not the original prompt) = 6000ms.
            "{\"timestamp\":\"2026-06-30T12:00:09.000Z\",\"type\":\"assistant\",\"sessionId\":\"claude-latency-1\",\"requestId\":\"req_B\",\"message\":{\"id\":\"msg_B\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":50,\"output_tokens\":10}}}\n"
        ),
        "2026-06-30T12:04:00Z",
    );

    // Session-level average across the two turns: (2000 + 6000) / 2 = 4000.
    assert_eq!(item.avg_duration_ms, Some(4000));
    // Slowest turn (the tail): max(2000, 6000) = 6000.
    assert_eq!(item.max_duration_ms, Some(6000));
    // TTFT is NOT derivable from Claude Code transcripts (no first-token
    // marker), so both TTFT aggregates stay absent.
    assert_eq!(item.avg_time_to_first_token_ms, None);
    assert_eq!(item.max_time_to_first_token_ms, None);
    // Latency measurement rides the same once-per-response gate as usage, so
    // the deduped tokens/request_count are unaffected: response 1 counts
    // once despite its two content-block records.
    assert_eq!(item.input_tokens, 150);
    assert_eq!(item.output_tokens, 30);
    assert_eq!(item.request_count, 2);
}

#[test]
fn codex_title_source_precedence() {
    let root = temp_dir("codex-title-precedence");
    let sessions = root.join("sessions");
    fs::create_dir_all(&sessions).unwrap();
    let db = Connection::open(root.join("state_5.sqlite")).unwrap();
    db.execute("CREATE TABLE threads (id TEXT PRIMARY KEY, title TEXT NOT NULL, tokens_used INTEGER NOT NULL DEFAULT 0, thread_source TEXT, first_user_message TEXT)", []).unwrap();
    let cases = [
        (
            "019e253c-1111-7000-9000-aaaaaaaaaaaa",
            true,
            "Transcript title wins",
            "transcript_title",
        ),
        (
            "019e253c-2222-7000-9000-bbbbbbbbbbbb",
            false,
            "Daily bug scan",
            "session_index",
        ),
        (
            "019e253c-3333-7000-9000-cccccccccccc",
            false,
            "Pricing Review Guarded Autopilot",
            "session_index",
        ),
    ];
    let mut sidecars = Vec::new();
    for (position, (id, transcript_title, title, _)) in cases.iter().enumerate() {
        let mut lines = vec![
            json!({"timestamp":"2026-05-14T10:00:00Z","type":"session_meta","payload":{"id":id}}),
        ];
        if *transcript_title {
            lines.push(json!({"timestamp":"2026-05-14T10:01:00Z","type":"event_msg","payload":{"type":"thread_name_updated","thread_name":title}}));
            lines.push(json!({"timestamp":"2026-05-14T10:02:00Z","type":"event_msg","payload":{"type":"user_message","message":"First prompt fallback should not win"}}));
        }
        lines.push(json!({"timestamp":"2026-05-14T10:03:00Z","type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":10*(position+1),"output_tokens":4+position},"model":"gpt-5.5"}}}));
        fs::write(
            sessions.join(format!("rollout-{id}.jsonl")),
            lines
                .into_iter()
                .map(|l| l.to_string())
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .unwrap();
        if position < 2 {
            sidecars.push(json!({"id":id,"thread_name":if *transcript_title {"Sidecar title loses"} else {title},"updated_at":1777777777}).to_string());
        } else {
            db.execute(
                "INSERT INTO threads (id,title) VALUES (?1,?2)",
                [*id, *title],
            )
            .unwrap();
        }
    }
    drop(db);
    fs::write(root.join("session_index.jsonl"), sidecars.join("\n")).unwrap();
    let scan = scan_source_roots(
        SnapshotSource::Codex,
        &[sessions],
        &mut ScanIndex::default(),
        "2026-05-14T10:04:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .unwrap();
    assert_eq!(scan.snapshots.len(), cases.len());
    for (id, _, title, source) in cases {
        let item = scan
            .snapshots
            .iter()
            .find(|item| item.source_session_id == id)
            .unwrap();
        assert_eq!(item.session_display_name.as_deref(), Some(title));
        assert_eq!(item.session_display_name_source.as_deref(), Some(source));
    }
    let _ = fs::remove_dir_all(root);
}

#[test]
fn malformed_codex_session_index_discards_partial_titles_without_blocking_usage() {
    let codex_dir = temp_dir("codex-session-index-partial");
    let sessions_dir = codex_dir.join("sessions");
    fs::create_dir_all(&sessions_dir).expect("create sessions dir");
    fs::write(
        sessions_dir.join(
            "rollout-2026-05-14T10-00-00-019e253c-2222-7000-9000-bbbbbbbbbbbb.jsonl",
        ),
        concat!(
            "{\"timestamp\":\"2026-05-14T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019e253c-2222-7000-9000-bbbbbbbbbbbb\"}}\n",
            "{\"timestamp\":\"2026-05-14T10:03:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":20,\"output_tokens\":5},\"model\":\"gpt-5.5\"}}}\n"
        ),
    )
    .expect("write usage fixture");
    fs::write(
        codex_dir.join("session_index.jsonl"),
        concat!(
            "{\"id\":\"019e253c-2222-7000-9000-bbbbbbbbbbbb\",\"thread_name\":\"Must not partially settle\"}\n",
            "{not valid json}\n"
        ),
    )
    .expect("write partial sidecar");

    let mut index = ScanIndex::default();
    index.activate_upload_context("next-context".to_string());
    let mut scan = scan_source_roots(
        SnapshotSource::Codex,
        &[sessions_dir],
        &mut index,
        "2026-05-14T10:04:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("malformed sidecar is quarantined without fencing usage");
    assert!(!scan.sidecar_census_complete);
    assert!(!scan.census_complete);
    let diagnostic = scan.local_codex_diagnostics.unwrap();
    assert_eq!(
        diagnostic.session_index.reason,
        crate::codex_scan_diagnostics::LoaderReason::IncompleteShape
    );
    assert_eq!(diagnostic.session_index.failed_roots, 1);
    assert!(
        diagnostic.gates.discovery_done
            && diagnostic.gates.traversal_healthy
            && diagnostic.gates.frozen_generation
    );
    assert!(diagnostic.gates.state_complete);
    assert!(!diagnostic.gates.sidecar_complete && !diagnostic.gates.census_complete);
    assert_eq!(scan.snapshots.len(), 1);
    assert_eq!(scan.snapshots[0].input_tokens, 20);
    assert_ne!(
        scan.snapshots[0].session_display_name.as_deref(),
        Some("Must not partially settle")
    );
    finalize_scan_after_policy(SnapshotSource::Codex, &mut scan, &mut index);
    assert!(
        index
            .files
            .keys()
            .all(|key| index.file_upload_context_requires_adoption(key)),
        "an incomplete census grants no upload-context proof"
    );
    let _ = fs::remove_dir_all(codex_dir);
}

#[test]
fn codex_state_sqlite_annotates_rollouts_and_never_emits_total_only_snapshots() {
    let codex_dir = temp_dir("codex-state-total-only");
    let sessions_dir = codex_dir.join("sessions");
    let archived_dir = codex_dir.join("archived_sessions");
    fs::create_dir_all(&sessions_dir).expect("create sessions dir");
    fs::create_dir_all(&archived_dir).expect("create archived dir");
    fs::write(
        sessions_dir.join(
            "rollout-2026-05-14T10-00-00-019e253c-7777-7000-9000-aaaaaaaaaaaa.jsonl",
        ),
        concat!(
            "{\"timestamp\":\"2026-05-14T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019e253c-7777-7000-9000-aaaaaaaaaaaa\"}}\n",
            "{\"timestamp\":\"2026-05-14T10:03:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":30,\"output_tokens\":6},\"model\":\"gpt-5.5\"}}}\n"
        ),
    )
    .expect("write fixture");
    let connection = Connection::open(codex_dir.join("state_5.sqlite")).expect("open sqlite");
    connection
        .execute(
            concat!(
                "CREATE TABLE threads (",
                "id TEXT PRIMARY KEY, title TEXT NOT NULL, tokens_used INTEGER NOT NULL, ",
                "archived INTEGER NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, ",
                "created_at_ms INTEGER, updated_at_ms INTEGER, model TEXT, ",
                "thread_source TEXT, first_user_message TEXT)",
            ),
            [],
        )
        .expect("create threads");
    connection
        .execute(
            concat!(
                "INSERT INTO threads (id, title, tokens_used, archived, created_at, updated_at, ",
                "created_at_ms, updated_at_ms, model) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            ),
            (
                "019e253c-7777-7000-9000-aaaaaaaaaaaa",
                "Matched JSONL",
                37_i64,
                0_i64,
                1_777_777_000_i64,
                1_777_777_100_i64,
                1_777_777_000_000_i64,
                1_777_777_100_000_i64,
                "gpt-5.5",
            ),
        )
        .expect("insert matched thread");
    connection
        .execute(
            concat!(
                "INSERT INTO threads (id, title, tokens_used, archived, created_at, updated_at, ",
                "created_at_ms, updated_at_ms, model) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            ),
            (
                "019e253c-8888-7000-9000-bbbbbbbbbbbb",
                "Archived State Only",
                1_234_i64,
                1_i64,
                1_777_777_200_i64,
                1_777_777_300_i64,
                1_777_777_200_000_i64,
                1_777_777_300_000_i64,
                "gpt-5.5",
            ),
        )
        .expect("insert state-only thread");
    drop(connection);

    let mut index = ScanIndex::default();
    let scan = scan_source_roots(
        SnapshotSource::Codex,
        &[sessions_dir, archived_dir],
        &mut index,
        "2026-05-14T10:04:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("scan");

    assert_eq!(scan.snapshots.len(), 1);
    let matched = scan
        .snapshots
        .iter()
        .find(|snapshot| snapshot.source_session_id == "019e253c-7777-7000-9000-aaaaaaaaaaaa")
        .expect("matched snapshot");
    assert_eq!(matched.input_tokens, 30);
    assert_eq!(matched.unattributed_total_tokens, 0);
    assert_eq!(matched.provenance.state_total_tokens, Some(37));
    assert_eq!(matched.provenance.state_archived, Some(false));

    assert!(
        scan.snapshots
            .iter()
            .all(
                |snapshot| snapshot.source_session_id != "019e253c-8888-7000-9000-bbbbbbbbbbbb"
                    && snapshot.provenance.collector != "codex_state_sqlite"
            ),
        "a state row without a rollout emits nothing"
    );
    let _ = fs::remove_dir_all(codex_dir);
}

// Standard Codex `threads` schema (no rollout_path column — coverage is
// derived from the rollout filename, not this column).
const CODEX_THREADS_DDL: &str = concat!(
    "CREATE TABLE threads (",
    "id TEXT PRIMARY KEY, title TEXT NOT NULL, tokens_used INTEGER NOT NULL, ",
    "archived INTEGER NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, ",
    "created_at_ms INTEGER, updated_at_ms INTEGER, model TEXT, ",
    "thread_source TEXT, first_user_message TEXT)",
);
const CODEX_THREADS_INSERT: &str = concat!(
    "INSERT INTO threads (id, title, tokens_used, archived, created_at, updated_at, ",
    "created_at_ms, updated_at_ms, model) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
);

#[test]
fn codex_state_only_skips_sessions_already_parsed_in_a_prior_run() {
    // Regression: the incremental scan skips a rollout file it parsed in an
    // earlier run, so the session is absent from the current run's parsed
    // set. The state-only fallback must NOT then re-emit an unattributed
    // "Other" total for it (its split snapshot already reached the backend);
    // coverage is judged against the persisted scan index (session ids of
    // files that produced a snapshot), not just this run.
    let codex_dir = temp_dir("codex-state-incremental");
    let sessions_dir = codex_dir.join("sessions");
    fs::create_dir_all(&sessions_dir).expect("create sessions dir");
    fs::write(
        sessions_dir.join(
            "rollout-2026-05-14T10-00-00-019e253c-9999-7000-9000-cccccccccccc.jsonl",
        ),
        concat!(
            "{\"timestamp\":\"2026-05-14T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019e253c-9999-7000-9000-cccccccccccc\"}}\n",
            "{\"timestamp\":\"2026-05-14T10:03:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":50,\"output_tokens\":9},\"model\":\"gpt-5.5\"}}}\n"
        ),
    )
    .expect("write fixture");
    let connection = Connection::open(codex_dir.join("state_5.sqlite")).expect("open sqlite");
    connection
        .execute(CODEX_THREADS_DDL, [])
        .expect("create threads");
    connection
        .execute(
            CODEX_THREADS_INSERT,
            (
                "019e253c-9999-7000-9000-cccccccccccc",
                "Parsed Then Skipped",
                59_i64,
                0_i64,
                1_777_777_000_i64,
                1_777_777_100_i64,
                1_777_777_000_000_i64,
                1_777_777_100_000_i64,
                "gpt-5.5",
            ),
        )
        .expect("insert thread");
    drop(connection);

    let roots = [sessions_dir];
    let mut index = ScanIndex::default();

    // First run: the rollout is parsed → split snapshot, no state-only total.
    let first = scan_source_roots(
        SnapshotSource::Codex,
        &roots,
        &mut index,
        "2026-05-14T10:04:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("first scan");
    assert_eq!(first.snapshots.len(), 1);
    assert_eq!(first.snapshots[0].input_tokens, 50);
    assert_eq!(first.snapshots[0].unattributed_total_tokens, 0);

    // Second run (same index): the unchanged rollout is skipped, so it is not
    // in this run's parsed set. With the fix, no state-only "Other" is emitted
    // because the session is covered by a prior run in the scan index.
    let second = scan_source_roots(
        SnapshotSource::Codex,
        &roots,
        &mut index,
        "2026-05-14T11:04:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("second scan");
    assert!(
        second
            .snapshots
            .iter()
            .all(|snapshot| snapshot.unattributed_total_tokens == 0),
        "incremental re-scan must not re-emit an unattributed Other for an already-parsed session",
    );
    assert!(second.snapshots.iter().all(|snapshot| snapshot
        .provenance
        .input_token_scope
        .as_deref()
        != Some("total_only")));

    let _ = fs::remove_dir_all(codex_dir);
}

/// [regress] A clean, complete traversal must not re-send bare state totals.
/// Positive control: this is the uncovered, nonzero archived row exercised
/// by `codex_state_sqlite_supplies_total_only_fallback_snapshots` before
/// retirement: that build emitted one state-only total. The zero-token
/// control emits only the live rollout; making the uncovered row nonzero
/// must leave those emitted bytes and money unchanged.
#[test]
fn clean_complete_codex_traversal_sends_no_state_only_totals() {
    use crate::snapshots::sampled_scan::transition_fixture::{money_oracle, scan_money};

    let codex_dir = temp_dir("codex-clean-no-state-totals");
    let sessions = codex_dir.join("sessions");
    let archived = codex_dir.join("archived_sessions");
    fs::create_dir_all(&sessions).unwrap();
    fs::create_dir_all(&archived).unwrap();
    let live = "019e253c-7777-7000-9000-aaaaaaaaaaaa";
    let uncovered = "019e253c-8888-7000-9000-bbbbbbbbbbbb";
    fs::write(
        sessions.join(format!("rollout-2026-05-14T10-00-00-{live}.jsonl")),
        format!(
            "{{\"timestamp\":\"2026-05-14T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{{\"id\":\"{live}\"}}}}\n{{\"timestamp\":\"2026-05-14T10:03:00Z\",\"type\":\"event_msg\",\"payload\":{{\"type\":\"token_count\",\"info\":{{\"total_token_usage\":{{\"input_tokens\":30,\"output_tokens\":6}},\"model\":\"gpt-5.5\"}}}}}}\n"
        ),
    )
    .unwrap();
    let state_path = codex_dir.join("state_5.sqlite");
    let state = Connection::open(&state_path).unwrap();
    state.execute(CODEX_THREADS_DDL, []).unwrap();
    for (id, title, tokens, archived) in [
        (live, "Matched JSONL", 37_i64, 0_i64),
        (uncovered, "Archived State Only", 0_i64, 1_i64),
    ] {
        state
            .execute(
                CODEX_THREADS_INSERT,
                (
                    id,
                    title,
                    tokens,
                    archived,
                    1_777_777_200_i64,
                    1_777_777_300_i64,
                    1_777_777_200_000_i64,
                    1_777_777_300_000_i64,
                    "gpt-5.5",
                ),
            )
            .unwrap();
    }
    drop(state);
    let roots = [sessions, archived];
    let scan = || {
        let mut index = ScanIndex::default();
        let result = scan_source_roots(
            SnapshotSource::Codex,
            &roots,
            &mut index,
            "2026-05-14T10:04:00Z",
            BACKFILL_WINDOW_DAYS,
        )
        .unwrap();
        assert!(result.census_complete);
        assert!(result.state_census_complete && result.sidecar_census_complete);
        let route = scan_money(SnapshotSource::Codex, &index, &result);
        assert!(
            route.snapshots.contains_key(live),
            "positive file-backed control"
        );
        assert!(!route.snapshots.contains_key(uncovered));
        for item in &result.snapshots {
            assert_ne!(item.provenance.collector, "codex_state_sqlite");
            assert_ne!(
                item.provenance.input_token_scope.as_deref(),
                Some("total_only")
            );
            assert_eq!(item.unattributed_total_tokens, 0);
        }
        route
    };
    let cold = scan();
    let state = Connection::open(&state_path).unwrap();
    assert_eq!(
        state
            .execute(
                "UPDATE threads SET tokens_used = 1234 WHERE id = ?1",
                [uncovered]
            )
            .unwrap(),
        1,
    );
    drop(state);
    let metadata = CodexTitleMetadata::load_from_roots(&roots);
    assert_eq!(metadata.state_threads[uncovered].tokens_used, 1_234);
    assert!(!roots
        .iter()
        .any(|root| root.join(format!("rollout-{uncovered}.jsonl")).exists()));
    let head = scan();
    assert_eq!(head.snapshots.len(), 1, "head sends zero state-only totals");
    money_oracle::assert_equivalent(&cold, &head);
    fs::remove_dir_all(codex_dir).unwrap();
}

/// [money] Positive control for the removed Codex state-only fallback: the
/// previous build emitted a `codex_state_sqlite` total-only item for each
/// state row below; head emits none. Run under two state-row titles, each
/// with a row that never had a rollout, a user-sourced row
/// (`thread_source = 'user'`), and a row whose rollout one scan emitted
/// before the file was deleted. The rows carry no account, so this asserts
/// no account placement and no accepted-body oracle.
#[test]
fn codex_state_rows_without_a_rollout_emit_nothing_under_either_title() {
    for title in ["title-a", "title-b"] {
        let codex_dir = temp_dir(&format!("codex-state-no-fallback-{title}"));
        let sessions_dir = codex_dir.join("sessions");
        fs::create_dir_all(&sessions_dir).expect("create sessions dir");
        let deleted = "019e253c-bbbb-7000-9000-ffffffffffff";
        let never = "019e253c-cccc-7000-9000-ffffffffffff";
        let user_sourced = "019e253c-dddd-7000-9000-ffffffffffff";
        let rollout = sessions_dir.join(format!("rollout-2026-05-14T10-00-00-{deleted}.jsonl"));
        fs::write(
            &rollout,
            format!(
                "{{\"timestamp\":\"2026-05-14T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{{\"id\":\"{deleted}\"}}}}\n{{\"timestamp\":\"2026-05-14T10:03:00Z\",\"type\":\"event_msg\",\"payload\":{{\"type\":\"token_count\",\"info\":{{\"total_token_usage\":{{\"input_tokens\":50,\"output_tokens\":9}},\"model\":\"gpt-5.5\"}}}}}}\n"
            ),
        )
        .expect("write rollout");
        let connection = Connection::open(codex_dir.join("state_5.sqlite")).expect("open sqlite");
        connection
            .execute(CODEX_THREADS_DDL, [])
            .expect("create threads");
        for (id, tokens) in [
            (deleted, 59_i64),
            (never, 1_234_i64),
            (user_sourced, 77_i64),
        ] {
            connection
                .execute(
                    CODEX_THREADS_INSERT,
                    (
                        id,
                        title,
                        tokens,
                        0_i64,
                        1_777_777_000_i64,
                        1_777_777_100_i64,
                        1_777_777_000_000_i64,
                        1_777_777_100_000_i64,
                        "gpt-5.5",
                    ),
                )
                .expect("insert thread");
        }
        connection
            .execute(
                "UPDATE threads SET thread_source = 'user' WHERE id = ?1",
                [user_sourced],
            )
            .expect("mark thread user-sourced");
        drop(connection);
        let no_state_total = |label: &str, scan: &SourceScanResult| {
            for snapshot in &scan.snapshots {
                assert_ne!(
                    snapshot.provenance.collector.as_str(),
                    "codex_state_sqlite",
                    "{title} {label}"
                );
                assert_ne!(
                    snapshot.provenance.input_token_scope.as_deref(),
                    Some("total_only"),
                    "{title} {label}"
                );
                assert!(
                    ![never, user_sourced].contains(&snapshot.source_session_id.as_str()),
                    "{title} {label}"
                );
            }
        };
        let mut index = ScanIndex::default();
        let first = scan_source_roots(
            SnapshotSource::Codex,
            std::slice::from_ref(&sessions_dir),
            &mut index,
            "2026-05-14T10:04:00Z",
            BACKFILL_WINDOW_DAYS,
        )
        .expect("scan file-backed session");
        assert!(first.census_complete);
        assert_eq!(
            first.snapshots.len(),
            1,
            "{title}: the file-backed body only"
        );
        assert_eq!(first.snapshots[0].source_session_id, deleted);
        no_state_total("first", &first);

        fs::remove_file(&rollout).expect("remove rollout while state row remains");
        let after = scan_source_roots(
            SnapshotSource::Codex,
            std::slice::from_ref(&sessions_dir),
            &mut index,
            "2026-05-14T10:05:00Z",
            BACKFILL_WINDOW_DAYS,
        )
        .expect("reconcile deletion");
        assert!(after.census_complete);
        assert!(index.files.is_empty());
        no_state_total("after deletion", &after);
        let _ = fs::remove_dir_all(codex_dir);
    }
}

/// [money] Positive control, held `.zst` case: the previous build emitted
/// a `codex_state_sqlite` total for a session whose only rollout is a
/// compressed archive the scan holds; head emits no state total for it.
#[test]
fn codex_held_compressed_rollout_never_emits_a_state_total() {
    let codex_dir = temp_dir("codex-state-held-zst");
    let sessions_dir = codex_dir.join("sessions");
    fs::create_dir_all(&sessions_dir).expect("create sessions dir");
    let session_id = "019e253c-eeee-7000-9000-ffffffffffff";
    let plain = format!(
        "{{\"timestamp\":\"2026-05-14T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{{\"id\":\"{session_id}\"}}}}\n{{\"timestamp\":\"2026-05-14T10:03:00Z\",\"type\":\"event_msg\",\"payload\":{{\"type\":\"token_count\",\"info\":{{\"total_token_usage\":{{\"input_tokens\":50,\"output_tokens\":9}},\"model\":\"gpt-5.5\"}}}}}}\n"
    );
    fs::write(
        sessions_dir.join(format!(
            "rollout-2026-05-14T10-00-00-{session_id}.jsonl.zst"
        )),
        zstd::stream::encode_all(plain.as_bytes(), 1).expect("compress rollout"),
    )
    .expect("write compressed rollout");
    let connection = Connection::open(codex_dir.join("state_5.sqlite")).expect("open sqlite");
    connection
        .execute(CODEX_THREADS_DDL, [])
        .expect("create threads");
    connection
        .execute(
            CODEX_THREADS_INSERT,
            (
                session_id,
                "Held Archive",
                59_i64,
                0_i64,
                1_777_777_000_i64,
                1_777_777_100_i64,
                1_777_777_000_000_i64,
                1_777_777_100_000_i64,
                "gpt-5.5",
            ),
        )
        .expect("insert thread");
    drop(connection);
    let mut index = ScanIndex::default();
    for at in ["2026-05-14T10:04:00Z", "2026-05-14T10:05:00Z"] {
        let scan = scan_source_roots(
            SnapshotSource::Codex,
            std::slice::from_ref(&sessions_dir),
            &mut index,
            at,
            BACKFILL_WINDOW_DAYS,
        )
        .expect("scan held archive");
        for snapshot in &scan.snapshots {
            assert_ne!(
                snapshot.provenance.collector.as_str(),
                "codex_state_sqlite",
                "{at}"
            );
            assert_ne!(
                snapshot.provenance.input_token_scope.as_deref(),
                Some("total_only"),
                "{at}"
            );
            assert_eq!(snapshot.unattributed_total_tokens, 0, "{at}");
        }
    }
    let _ = fs::remove_dir_all(codex_dir);
}

#[test]
fn codex_rollout_without_usage_stays_uncounted_without_a_state_total() {
    // A rollout that exists but yields zero usage rows (e.g. only
    // session_meta) is recorded in the scan index with no split snapshot.
    // Its state row's total is not sent in its place, even after the
    // state-backed total changes: such a rollout stays uncounted.
    let codex_dir = temp_dir("codex-state-empty-rollout");
    let sessions_dir = codex_dir.join("sessions");
    fs::create_dir_all(&sessions_dir).expect("create sessions dir");
    // session_meta only — no token_count event, so parsing yields no rows.
    fs::write(
        sessions_dir.join(
            "rollout-2026-05-14T10-00-00-019e253c-aaaa-7000-9000-eeeeeeeeeeee.jsonl",
        ),
        "{\"timestamp\":\"2026-05-14T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019e253c-aaaa-7000-9000-eeeeeeeeeeee\"}}\n",
    )
    .expect("write fixture");
    let connection = Connection::open(codex_dir.join("state_5.sqlite")).expect("open sqlite");
    connection
        .execute(CODEX_THREADS_DDL, [])
        .expect("create threads");
    connection
        .execute(
            CODEX_THREADS_INSERT,
            (
                "019e253c-aaaa-7000-9000-eeeeeeeeeeee",
                "Unparseable Rollout",
                4_321_i64,
                0_i64,
                1_777_777_000_i64,
                1_777_777_100_i64,
                1_777_777_000_000_i64,
                1_777_777_100_000_i64,
                "gpt-5.5",
            ),
        )
        .expect("insert thread");
    drop(connection);

    let roots = [sessions_dir];
    let mut index = ScanIndex::default();
    let session = "019e253c-aaaa-7000-9000-eeeeeeeeeeee";
    let first = scan_source_roots(
        SnapshotSource::Codex,
        &roots,
        &mut index,
        "2026-05-14T10:04:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("first scan");
    assert!(first.snapshots.is_empty(), "{:?}", first.snapshots);

    let connection = Connection::open(codex_dir.join("state_5.sqlite")).expect("reopen sqlite");
    connection
        .execute(
            concat!(
                "UPDATE threads SET tokens_used = ?1, updated_at = ?2, updated_at_ms = ?3 ",
                "WHERE id = ?4",
            ),
            (4_322_i64, 1_777_777_200_i64, 1_777_777_200_000_i64, session),
        )
        .expect("update semantic state");
    drop(connection);
    let changed = scan_source_roots(
        SnapshotSource::Codex,
        &roots,
        &mut index,
        "2026-05-14T12:04:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("changed scan");
    assert!(changed.snapshots.is_empty(), "{:?}", changed.snapshots);
    let _ = fs::remove_dir_all(codex_dir);
}

#[test]
fn scan_checkpoints_pi_zero_parsed_file_until_it_changes() {
    let root = temp_dir("pi-retry-zero-parsed");
    let path = root.join("session-019e2700-1111-7000-9000-111111111111.jsonl");
    fs::write(
        &path,
        "{\"type\":\"session\",\"session_id\":\"019e2700-1111-7000-9000-111111111111\",\"cwd\":\"/tmp/ottto\",\"timestamp\":\"2026-05-14T10:00:00Z\"}\n",
    )
    .expect("write empty usage fixture");

    let mut index = ScanIndex::default();
    let first = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-05-14T10:05:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("first scan");
    assert_eq!(first.snapshots.len(), 0);
    assert_eq!(first.scanned_file_count, 1);
    assert_eq!(first.scanned_session_count, 0);
    assert_eq!(first.zero_snapshot_usage_evidence_count, 0);

    let unchanged_empty = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-05-14T10:05:30Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("unchanged empty scan");
    assert_eq!(unchanged_empty.snapshots.len(), 0);
    assert_eq!(unchanged_empty.scanned_file_count, 0);
    assert_eq!(unchanged_empty.scanned_session_count, 0);
    assert_eq!(unchanged_empty.zero_snapshot_usage_evidence_count, 0);

    fs::write(
        &path,
        concat!(
            "{\"type\":\"session\",\"session_id\":\"019e2700-1111-7000-9000-111111111111\",\"cwd\":\"/tmp/ottto\",\"timestamp\":\"2026-05-14T10:00:00Z\"}\n",
            "{\"type\":\"message_end\",\"message\":{\"provider\":\"openai\",\"model\":\"gpt-5.4\",\"api\":\"responses\",\"timestamp\":1779234000000,\"usage\":{\"input\":12,\"output\":4,\"cacheRead\":0,\"cacheWrite\":0}}}\n"
        ),
    )
    .expect("write usage fixture");

    let second = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-05-14T10:06:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("second scan");
    assert_eq!(second.snapshots.len(), 1);
    assert_eq!(
        second.snapshots[0].source_session_id,
        "019e2700-1111-7000-9000-111111111111"
    );

    let third = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-05-14T10:07:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("third scan");
    assert_eq!(third.snapshots.len(), 0);

    let _ = fs::remove_dir_all(root);
}

#[test]
fn zero_snapshot_usage_evidence_stays_visible_across_bounded_retries() {
    let root = temp_dir("pi-zero-snapshot-usage-evidence");
    let path = root.join("session.jsonl");
    fs::write(
        &path,
        concat!(
            "{\"type\":\"session\",\"id\":\"fixture-session\",\"timestamp\":\"2026-07-22T08:00:00Z\"}\n",
            "{\"type\":\"assistant_v2\",\"message\":{\"billing\":{\"usage\":{\"input\":12,\"output\":4}}}}\n",
        ),
    )
    .expect("write schema-drift fixture");
    let mut index = ScanIndex::default();

    let first = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-22T08:02:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("first schema-drift scan");
    assert_eq!(first.scanned_file_count, 1);
    assert_eq!(first.scanned_session_count, 0);
    assert_eq!(first.zero_snapshot_usage_evidence_count, 1);

    let retry = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-22T08:03:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("bounded schema-drift retry");
    assert_eq!(retry.scanned_file_count, 1);
    assert_eq!(retry.scanned_session_count, 0);
    assert_eq!(retry.zero_snapshot_usage_evidence_count, 1);

    let _ = fs::remove_dir_all(root);
}

#[test]
fn authored_usage_shaped_content_does_not_hold_empty_transcript_red() {
    let root = temp_dir("pi-authored-usage-content");
    fs::write(
        root.join("session.jsonl"),
        concat!(
            "{\"type\":\"session\",\"id\":\"fixture-session\",\"timestamp\":\"2026-07-22T08:00:00Z\"}\n",
            "{\"type\":\"message\",\"message\":{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":\"example\"},{\"type\":\"tool_result\",\"content\":{\"usage\":{\"input_tokens\":12}}}]}}\n",
        ),
    )
    .expect("write authored-content fixture");
    let mut index = ScanIndex::default();

    let scan = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-22T08:02:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("scan authored-content fixture");

    assert!(scan.snapshots.is_empty());
    assert_eq!(scan.zero_snapshot_usage_evidence_count, 0);
    assert!(scan.census_complete);
    assert_eq!(scan.zero_snapshot_confirmed_count, 1);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn pi_parser_quarantines_hostile_partial_timestamps_until_corrected() {
    let root = temp_dir("pi-hostile-timestamps");
    let path = root.join("session.jsonl");
    fs::write(
        &path,
        concat!(
            "{\"type\":\"session\",\"id\":\"fixture-session\",\"timestamp\":\"2026-07-22T08:00:00Z\"}\n",
            "{\"type\":\"message_end\",\"message\":{\"responseId\":\"bad-max\",\"model\":\"gpt-5.4\",\"timestamp\":9223372036854775807,\"usage\":{\"input\":100,\"output\":10}}}\n",
            "{\"type\":\"message_end\",\"message\":{\"responseId\":\"bad-min\",\"model\":\"gpt-5.4\",\"timestamp\":-9223372036854775808,\"usage\":{\"input\":200,\"output\":20}}}\n",
            "{\"type\":\"message_end\",\"message\":{\"responseId\":\"bad-text\",\"model\":\"gpt-5.4\",\"timestamp\":\"not-a-time\",\"usage\":{\"input\":300,\"output\":30}}}\n",
            "{\"type\":\"message_end\",\"message\":{\"responseId\":\"healthy\",\"model\":\"gpt-5.4\",\"timestamp\":\"1784707201000\",\"usage\":{\"input\":12,\"output\":4}}}\n",
        ),
    )
    .expect("write hostile timestamp fixture");

    let mut index = ScanIndex::default();
    let scan = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-22T08:05:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("scan");
    assert_eq!(scan.snapshots.len(), 1);
    assert_eq!(
        (
            scan.snapshots[0].input_tokens,
            scan.snapshots[0].output_tokens
        ),
        (12, 4)
    );
    // The healthy sibling progresses; rejected records remain uncounted.
    assert!(scan.census_complete);
    assert_eq!(scan.dropped_usage_record_count, 3);
    assert_eq!(bounded_rfc3339_millis(i64::MIN), None);
    assert_eq!(bounded_rfc3339_millis(i64::MAX), None);

    let mixed_settled = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-22T08:05:30Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("settled mixed scan");
    // Committed siblings stay quiet; the stored disposition discloses loss.
    assert_eq!(mixed_settled.scanned_file_count, 0);
    assert_eq!(mixed_settled.dropped_usage_record_count, 3);

    fs::write(
        &path,
        concat!(
            "{\"type\":\"session\",\"id\":\"fixture-session\",\"timestamp\":\"2026-07-22T08:00:00Z\"}\n",
            "{\"type\":\"message_end\",\"message\":{\"responseId\":\"bad-only\",\"model\":\"gpt-5.4\",\"timestamp\":\"not-a-time\",\"usage\":{\"input\":300,\"output\":30}}}\n",
        ),
    )
    .expect("rewrite with nonzero usage behind a malformed timestamp");
    let regressed = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-22T08:06:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("scan malformed-only usage");
    assert!(regressed.snapshots.is_empty());
    assert_eq!(regressed.zero_snapshot_usage_evidence_count, 1);
    assert_eq!(regressed.dropped_usage_record_count, 1);
    assert_eq!(
        index
            .manifest(SnapshotSource::Pi, BACKFILL_WINDOW_DAYS)
            .entity_count,
        1,
        "the all-bad rewrite keeps the previously admitted sibling manifest"
    );

    let settled = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-22T08:07:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("settled malformed-usage checkpoint");
    // Re-read, not checkpointed: the residue is re-derived, not remembered.
    assert_eq!(settled.scanned_file_count, 1);
    assert_eq!(settled.zero_snapshot_usage_evidence_count, 1);
    assert_eq!(settled.dropped_usage_record_count, 1);

    fs::write(
        &path,
        concat!(
            "{\"type\":\"session\",\"id\":\"fixture-session\",\"timestamp\":\"2026-07-22T08:00:00Z\"}\n",
            "{\"type\":\"message_end\",\"message\":{\"responseId\":\"corrected\",\"model\":\"gpt-5.4\",\"timestamp\":\"1784707201000\",\"usage\":{\"input\":30,\"output\":3}}}\n",
        ),
    )
    .expect("correct malformed timestamp");
    let corrected = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-22T08:08:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("corrected scan");
    assert_eq!(corrected.snapshots.len(), 1);
    assert_eq!(corrected.zero_snapshot_usage_evidence_count, 0);
    assert_eq!(corrected.dropped_usage_record_count, 0);

    let _ = fs::remove_dir_all(root);
}

#[test]
fn pi_scan_reprocesses_v6_zero_parse_index_entries() {
    let root = temp_dir("pi-v6-index");
    let path = root.join("session-019e2700-2222-7000-9000-222222222222.jsonl");
    fs::write(
        &path,
        concat!(
            "{\"type\":\"session\",\"session_id\":\"019e2700-2222-7000-9000-222222222222\",\"cwd\":\"/tmp/ottto\",\"timestamp\":\"2026-05-14T10:00:00Z\"}\n",
            "{\"type\":\"message_end\",\"message\":{\"provider\":\"openai\",\"model\":\"gpt-5.4\",\"api\":\"responses\",\"timestamp\":1779235000000,\"usage\":{\"input\":22,\"output\":11,\"cacheRead\":1,\"cacheWrite\":0}}}\n"
        ),
    )
    .expect("write usage fixture");

    let metadata = fs::metadata(&path).expect("read metadata");
    let size_bytes = metadata.len();
    let modified_unix_seconds = metadata
        .modified()
        .expect("modification time")
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs();
    let v6_key = source_file_fingerprint(&path, size_bytes, modified_unix_seconds, "pi_jsonl:v6");
    let legacy_entry = ScanIndexEntry {
        codex_fragment: None,
        size_bytes,
        modified_unix_seconds,
        modified_unix_nanos: None,
        source_file_fingerprint: v6_key.clone(),
        last_snapshot_fingerprint: None,

        scan_identity_version: None,
        ..manifest_index_entry(None)
    };

    let mut index = ScanIndex {
        files: SharedMap::from([(path.to_string_lossy().to_string(), legacy_entry)]),
        ..ScanIndex::default()
    };

    let scan = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-05-14T10:06:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("scan");
    assert_eq!(scan.snapshots.len(), 1);
    assert_eq!(
        scan.snapshots[0].source_session_id,
        "019e2700-2222-7000-9000-222222222222"
    );

    let entry = index
        .files
        .get(&path.to_string_lossy().to_string())
        .expect("index entry");
    assert!(entry.last_snapshot_fingerprint.is_some());
    assert_ne!(entry.source_file_fingerprint, v6_key);
    assert_eq!(entry.source_file_fingerprint.len(), 64);
    assert!(entry
        .source_file_fingerprint
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(
        entry.scan_identity_version.as_deref(),
        Some(LOCAL_SCAN_INDEX_IDENTITY_VERSION)
    );

    let _ = fs::remove_dir_all(root);
}

#[test]
fn codex_first_prompt_fallback_is_filtered() {
    let path = temp_file("codex-first-prompt");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-05-14T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019e253c-4444-7000-9000-dddddddddddd\"}}\n",
            "{\"timestamp\":\"2026-05-14T10:01:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"user_message\",\"message\":\"Fix local telemetry upload\"}}\n",
            "{\"timestamp\":\"2026-05-14T10:03:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":40,\"output_tokens\":8},\"model\":\"gpt-5.5\"}}}\n"
        ),
    )
    .expect("write fixture");

    let item = parse_codex_jsonl_file(
        &path,
        "2026-05-14T10:04:00Z",
        "file-fingerprint".to_string(),
    )
    .expect("parse")
    .into_iter()
    .next()
    .expect("snapshot");
    assert_eq!(
        item.session_display_name.as_deref(),
        Some("Fix local telemetry upload")
    );
    assert_eq!(
        item.session_display_name_source.as_deref(),
        Some("first_prompt")
    );

    let noisy_path = temp_file("codex-noisy-first-prompt");
    fs::write(
        &noisy_path,
        concat!(
            "{\"timestamp\":\"2026-05-14T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019e253c-5555-7000-9000-eeeeeeeeeeee\"}}\n",
            "{\"timestamp\":\"2026-05-14T10:01:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"user_message\",\"message\":\"# AGENTS.md instructions for /repo\\n\\n<INSTRUCTIONS>Do not use this as a title</INSTRUCTIONS>\"}}\n",
            "{\"timestamp\":\"2026-05-14T10:02:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"user_message\",\"message\":\"Investigate the upload timeout\"}}\n",
            "{\"timestamp\":\"2026-05-14T10:03:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":40,\"output_tokens\":8},\"model\":\"gpt-5.5\"}}}\n"
        ),
    )
    .expect("write noisy fixture");

    let noisy_item = parse_codex_jsonl_file(
        &noisy_path,
        "2026-05-14T10:04:00Z",
        "file-fingerprint".to_string(),
    )
    .expect("parse")
    .into_iter()
    .next()
    .expect("snapshot");
    assert_eq!(
        noisy_item.session_display_name.as_deref(),
        Some("Investigate the upload timeout")
    );
    assert_eq!(
        noisy_item.session_display_name_source.as_deref(),
        Some("first_prompt")
    );

    let continuation_path = temp_file("codex-continuation-first-prompt");
    fs::write(
        &continuation_path,
        concat!(
            "{\"timestamp\":\"2026-07-29T08:39:04Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019fac62-0000-7000-8000-000000000001\"}}\n",
            "{\"timestamp\":\"2026-07-29T08:40:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"user_message\",\"message\":\"Continue the SAME Codex session and worktree.\"}}\n",
            "{\"timestamp\":\"2026-07-29T08:41:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":40,\"output_tokens\":8},\"model\":\"gpt-5.6\"}}}\n"
        ),
    )
    .expect("write continuation fixture");
    let continuation_item = parse_codex_jsonl_file(
        &continuation_path,
        "2026-07-29T08:42:00Z",
        "continuation-fingerprint".to_string(),
    )
    .expect("parse")
    .into_iter()
    .next()
    .expect("snapshot");
    assert_eq!(continuation_item.session_display_name, None);
    assert_eq!(continuation_item.session_display_name_source, None);

    let _ = fs::remove_file(path);
    let _ = fs::remove_file(noisy_path);
    let _ = fs::remove_file(continuation_path);
}

#[test]
fn codex_response_item_skips_separate_injected_content_elements() {
    let scaffold_message: Value = serde_json::from_str(concat!(
        "{\"type\":\"response_item\",\"payload\":{\"type\":\"message\",\"role\":\"user\",\"content\":[",
        "{\"type\":\"input_text\",\"text\":\"<recommended_plugins>Here is a deliberately long injected plugin catalog whose closing tag falls beyond the old title normalization boundary. Plugin one. Plugin two. Plugin three. Plugin four. Plugin five. Plugin six. Plugin seven. Plugin eight. Plugin nine. Plugin ten. Plugin eleven. Plugin twelve. Plugin thirteen. Plugin fourteen. Plugin fifteen.</recommended_plugins>\"},",
        "{\"type\":\"input_text\",\"text\":\"# AGENTS.md instructions for /repo\\n<INSTRUCTIONS>Shared setup that must not become prompt material.</INSTRUCTIONS>\"},",
        "{\"type\":\"input_text\",\"text\":\"<environment_context><cwd>/repo</cwd></environment_context>\"}]}}"
    ))
    .expect("parse scaffold message");
    assert_eq!(codex_first_user_prompt(&scaffold_message), None);

    let path = temp_file("codex-response-item-scaffolding");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-07-29T08:39:04Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019facf4-d985-7081-bb16-5c4af8e8d44b\"}}\n",
            "{\"timestamp\":\"2026-07-29T08:39:05Z\",\"type\":\"response_item\",\"payload\":{\"type\":\"message\",\"role\":\"user\",\"content\":[",
            "{\"type\":\"input_text\",\"text\":\"<recommended_plugins>Here is a deliberately long injected plugin catalog whose closing tag falls beyond the old title normalization boundary. Plugin one. Plugin two. Plugin three. Plugin four. Plugin five. Plugin six. Plugin seven. Plugin eight. Plugin nine. Plugin ten. Plugin eleven. Plugin twelve. Plugin thirteen. Plugin fourteen. Plugin fifteen.</recommended_plugins>\"},",
            "{\"type\":\"input_text\",\"text\":\"# AGENTS.md instructions for /repo\\n<INSTRUCTIONS>Shared setup that must not become prompt material.</INSTRUCTIONS>\"},",
            "{\"type\":\"input_text\",\"text\":\"<environment_context><cwd>/repo</cwd></environment_context>\"}]}}\n",
            "{\"timestamp\":\"2026-07-29T08:40:00Z\",\"type\":\"response_item\",\"payload\":{\"type\":\"message\",\"role\":\"user\",\"content\":[{\"type\":\"input_text\",\"text\":\"Continue Stage 3 from the verified checkpoint.\"}]}}\n",
            "{\"timestamp\":\"2026-07-29T08:41:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":40,\"output_tokens\":8},\"model\":\"gpt-5.6\"}}}\n"
        ),
    )
    .expect("write response-item fixture");

    let item = parse_codex_jsonl_file(
        &path,
        "2026-07-29T08:42:00Z",
        "response-item-fingerprint".to_string(),
    )
    .expect("parse")
    .into_iter()
    .next()
    .expect("snapshot");

    assert_eq!(
        item.session_display_name.as_deref(),
        Some("Continue Stage 3 from the verified checkpoint.")
    );
    assert_eq!(
        item.session_display_name_source.as_deref(),
        Some("first_prompt")
    );

    let _ = fs::remove_file(path);
}

#[test]
fn upload_policy_strips_titles_and_workspace_labels_before_upload() {
    let path = temp_file("codex-upload-policy");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-05-14T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019e253c-5555-7000-9000-eeeeeeeeeeef\"}}\n",
            "{\"timestamp\":\"2026-05-14T10:01:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"thread_name_updated\",\"thread_name\":\"Private task title\"}}\n",
            "{\"timestamp\":\"2026-05-14T10:03:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":40,\"output_tokens\":8},\"model\":\"gpt-5.5\"}}}\n"
        ),
    )
    .expect("write fixture");

    let mut item = parse_codex_jsonl_file(
        &path,
        "2026-05-14T10:04:00Z",
        "file-fingerprint".to_string(),
    )
    .expect("parse")
    .into_iter()
    .next()
    .expect("snapshot");
    item.workspace_display_label = Some("Checkout service".to_string());
    item.workspace_label_source = Some("user_approved".to_string());
    item.repository_label = Some("private-repository".to_string());
    item.repository_label_source = Some("git_root".to_string());
    let original_fingerprint = item.snapshot_fingerprint.clone();
    let mut snapshots = vec![item];

    apply_upload_policy(
        SnapshotSource::Codex,
        &mut snapshots,
        SnapshotUploadPolicy {
            session_titles_enabled: false,
            workspace_labels_enabled: false,
            session_artifacts_enabled: false,
            session_attribution_enabled: false,
            session_attribution_labels_enabled: false,
        },
    );

    let stripped = &snapshots[0];
    assert_eq!(stripped.session_display_name, None);
    assert_eq!(stripped.session_display_name_source, None);
    assert_eq!(stripped.workspace_display_label, None);
    assert_eq!(stripped.workspace_label_source, None);
    assert_eq!(stripped.repository_label, None);
    assert_eq!(stripped.repository_label_source, None);
    assert_ne!(stripped.snapshot_fingerprint, original_fingerprint);
    let serialized = serde_json::to_string(stripped).expect("serialize");
    assert!(!serialized.contains("Private task title"));
    assert!(!serialized.contains("Checkout service"));
    assert!(!serialized.contains("private-repository"));

    let _ = fs::remove_file(path);
}

#[test]
fn codex_snapshot_derives_repository_identity_without_uploading_raw_cwd() {
    let repository = temp_dir("codex-repository-identity");
    let status = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repository)
        .status()
        .expect("run git init");
    assert!(status.success());
    let path = repository.join("session.jsonl");
    let session_meta = serde_json::json!({
        "timestamp": "2026-05-14T10:00:00Z",
        "type": "session_meta",
        "payload": {
            "id": "019e253c-5555-7000-9000-eeeeeeeeeeea",
            "cwd": repository.to_string_lossy(),
        }
    });
    let usage = serde_json::json!({
        "timestamp": "2026-05-14T10:03:00Z",
        "type": "event_msg",
        "payload": {
            "type": "token_count",
            "info": {
                "total_token_usage": {"input_tokens": 40, "output_tokens": 8},
                "model": "gpt-5.5"
            }
        }
    });
    fs::write(&path, format!("{session_meta}\n{usage}\n")).expect("write fixture");

    let item = parse_codex_jsonl_file(
        &path,
        "2026-05-14T10:04:00Z",
        "file-fingerprint".to_string(),
    )
    .expect("parse")
    .into_iter()
    .next()
    .expect("snapshot");
    assert_eq!(item.repository_hash.as_ref().map(String::len), Some(64));
    assert_eq!(
        item.repository_label.as_deref(),
        repository.file_name().and_then(|value| value.to_str())
    );
    assert_eq!(
        item.repository_identity_source.as_deref(),
        Some("git_common_dir")
    );
    assert_eq!(item.workspace_kind.as_deref(), Some("repository_root"));
    let serialized = serde_json::to_string(&item).expect("serialize");
    assert!(!serialized.contains(repository.to_string_lossy().as_ref()));

    let _ = fs::remove_dir_all(repository);
}

#[test]
fn extract_session_artifacts_canonicalizes_and_rejects_unclean() {
    for (text, expected) in [
        (concat!("Created PR: https://github.com/ottto-ai/repo/pull/42\n", "MR https://gitlab.com/group/sub/proj/-/merge_requests/7 and https://bitbucket.org/team/repo/pull-requests/3\n", "Issue: https://github.com/ottto-ai/repo/issues/9.\n", "[main a1b2c3d] commit message\n"), vec![("pull_request", "https://github.com/ottto-ai/repo/pull/42"), ("pull_request", "https://gitlab.com/group/sub/proj/-/merge_requests/7"), ("pull_request", "https://bitbucket.org/team/repo/pull-requests/3"), ("issue", "https://github.com/ottto-ai/repo/issues/9"), ("commit", "a1b2c3d")]),
        ("https://github.com/o/r/pull/42/files https://github.com/o/r/pull/7?w=1", vec![("pull_request", "https://github.com/o/r/pull/42"), ("pull_request", "https://github.com/o/r/pull/7")]),
        ("https://user:pass@github.com/o/r/pull/1", vec![]),
        ("https://github.com/o/%2Fusers%2Fron/pull/1", vec![]),
        ("ftp://github.com/o/r/pull/1", vec![]),
        ("https://github.com/o/r/tree/main", vec![]),
        ("[INFO 1234567] starting", vec![]),
    ] {
        let actual: BTreeSet<_> = extract_session_artifacts(text).into_iter().map(|a| (a.kind, a.value)).collect();
        let expected: BTreeSet<_> = expected.into_iter().map(|(kind, value)| (kind.to_string(), value.to_string())).collect();
        assert_eq!(actual, expected, "{text}");
    }
}

#[test]
fn parse_artifact_url_requires_a_repository_prefix_before_the_marker() {
    // Cases mirror the server contract: backend agent_session_snapshots.py _ISSUE_PATH_RE/_PR_PATH_RE.
    for (path, expected) in [
        (
            "/owner/repo/issues/9",
            Some(("issue", "/owner/repo/issues/9")),
        ),
        (
            "/owner/repo/pull/42",
            Some(("pull_request", "/owner/repo/pull/42")),
        ),
        (
            "/team/repo/pull-requests/3",
            Some(("pull_request", "/team/repo/pull-requests/3")),
        ),
        (
            "/group/sub/proj/-/merge_requests/7",
            Some(("pull_request", "/group/sub/proj/-/merge_requests/7")),
        ),
        (
            "/group/proj/-/issues/7",
            Some(("issue", "/group/proj/-/issues/7")),
        ),
        (
            "/owner/repo/pull/42/files",
            Some(("pull_request", "/owner/repo/pull/42")),
        ),
        ("/issues/12345", None),
        ("/pull/5", None),
        ("/pull-requests/3", None),
        ("/-/merge_requests/7", None),
        ("//issues/1", None),
        ("/owner/repo/issues/abc", None),
        ("/owner/repo/pull/\u{0661}", None),
    ] {
        let actual =
            parse_artifact_url(&format!("https://example.com{path}")).map(|a| (a.kind, a.value));
        let expected =
            expected.map(|(kind, value)| (kind.to_string(), format!("https://example.com{value}")));
        assert_eq!(actual, expected, "{path}");
    }
}

#[test]
fn parse_artifact_url_drops_every_backend_path_fragment() {
    // One row per entry of the backend's `_ARTIFACT_FORBIDDEN_FRAGMENTS`: a
    // single such value refuses the whole snapshot item with HTTP 422.
    for (fragment, url) in [
        ("/users/", "https://github.com/users/repo/pull/1"),
        ("\\users\\", "https://github.com/o\\users\\x/pull/1"),
        ("/home/", "https://github.com/home/repo/issues/2"),
        ("\\home\\", "https://github.com/o\\home\\x/issues/2"),
        (".codex", "https://github.com/o/r.codex/pull/3"),
        (".claude", "https://code.claude.com/o/r/issues/4"),
        (
            "workspace_path",
            "https://github.com/o/workspace_path/pull/5",
        ),
        (
            "transcript_path",
            "https://github.com/o/transcript_path/issues/6",
        ),
    ] {
        assert!(
            crate::session_attribution::backend_rejects_as_path(url),
            "{fragment}"
        );
        assert_eq!(parse_artifact_url(url), None, "{fragment}");
        assert!(extract_session_artifacts(url).is_empty(), "{fragment}");
    }
    // The match is case-insensitive, like the backend's.
    assert_eq!(
        parse_artifact_url("https://github.com/O/R.Claude/pull/7"),
        None
    );
    // Near misses stay, and a dropped URL never drops its clean neighbours.
    let kept: Vec<_> = extract_session_artifacts(
        "https://github.com/o/r.codex/pull/3 https://github.com/anthropics/claude-code/issues/8 https://github.com/o/codex/pull/9",
    )
    .into_iter()
    .map(|artifact| artifact.value)
    .collect();
    assert_eq!(
        kept,
        [
            "https://github.com/anthropics/claude-code/issues/8",
            "https://github.com/o/codex/pull/9",
        ]
    );
    assert!(!kept
        .iter()
        .any(|value| crate::session_attribution::backend_rejects_as_path(value)));
}

#[test]
fn saved_artifacts_pass_only_the_receivers_url_and_sha_checks() {
    // One row per receiver check that refuses the whole item (backend
    // agent_session_snapshots.py `SessionArtifact._validate_value`), plus
    // the kept shapes. A saved value is re-checked before upload.
    let link = |kind: &str, value: &str| SessionArtifact {
        kind: kind.into(),
        value: value.into(),
    };
    for (shape, artifact, accepted) in [
        (
            "pull request",
            link("pull_request", "https://github.com/o/r/pull/42"),
            true,
        ),
        (
            "merge request",
            link("pull_request", "https://gitlab.com/g/p/-/merge_requests/7"),
            true,
        ),
        (
            "issue",
            link("issue", "https://github.com/o/r/issues/9"),
            true,
        ),
        (
            "host with port",
            link("issue", "https://git.example.com:8443/o/r/issues/9"),
            true,
        ),
        ("commit", link("commit", "a1b2c3d"), true),
        ("40-hex commit", link("commit", &"0".repeat(40)), true),
        (
            "credentials",
            link("pull_request", "https://user:pass@github.com/o/r/pull/1"),
            false,
        ),
        (
            "user only",
            link("pull_request", "https://user@github.com/o/r/pull/1"),
            false,
        ),
        (
            "scheme",
            link("pull_request", "ftp://github.com/o/r/pull/1"),
            false,
        ),
        (
            "no scheme",
            link("pull_request", "github.com/o/r/pull/1"),
            false,
        ),
        (
            "no host",
            link("pull_request", "https:///o/r/pull/1"),
            false,
        ),
        (
            "invalid host",
            link("pull_request", "https://git_hub.com/o/r/pull/1"),
            false,
        ),
        (
            "invalid port",
            link("pull_request", "https://github.com:x/o/r/pull/1"),
            false,
        ),
        (
            "percent-encoding",
            link("pull_request", "https://github.com/o/%2Fusers%2Fx/pull/1"),
            false,
        ),
        (
            "path fragment",
            link("pull_request", "https://github.com/o/r.claude/pull/1"),
            false,
        ),
        (
            "not canonical",
            link("pull_request", "https://github.com/o/r/pull/1/files"),
            false,
        ),
        (
            "wrong kind for the path",
            link("pull_request", "https://github.com/o/r/issues/9"),
            false,
        ),
        (
            "unknown kind",
            link("tag", "https://github.com/o/r/pull/1"),
            false,
        ),
        ("short commit", link("commit", "a1b2c3"), false),
        ("long commit", link("commit", &"a".repeat(41)), false),
        ("uppercase commit", link("commit", "A1B2C3D"), false),
        ("non-hex commit", link("commit", "a1b2c3g"), false),
        ("padded commit", link("commit", " a1b2c3d"), false),
    ] {
        assert_eq!(session_artifact_accepted(&artifact), accepted, "{shape}");
    }
}

#[test]
fn claude_code_artifact_scrape_skipped_when_disabled_and_runs_when_enabled() {
    // Transcript whose tool_result carries a clean PR URL — exactly what the
    // per-line scraper collects when the feature is on.
    let fixture = concat!(
        "{\"timestamp\":\"2026-05-29T00:00:00Z\",\"sessionId\":\"artifact-scan-session\",\"summary\":\"Artifact scan session\"}\n",
        "{\"timestamp\":\"2026-05-29T00:01:00Z\",\"sessionId\":\"artifact-scan-session\",\"message\":{\"id\":\"msg_01artifact\",\"model\":\"claude-opus-4-7\",\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}}\n",
        "{\"timestamp\":\"2026-05-29T00:02:00Z\",\"sessionId\":\"artifact-scan-session\",\"message\":{\"role\":\"user\",\"content\":[{\"type\":\"tool_result\",\"content\":[{\"type\":\"text\",\"text\":\"Opened https://github.com/ottto-ai/repo/pull/42\"}]}]}}\n",
    );

    // Local collection never depends on a toggle: the PR URL is scraped
    // into session_artifacts; `apply_upload_policy` decides what is sent.
    let enabled_path = temp_file("claude-artifacts-enabled");
    fs::write(&enabled_path, fixture).expect("write fixture");
    let enabled = parse_claude_code_jsonl_file(
        &enabled_path,
        "2026-05-29T00:05:00Z",
        "artifacts-enabled-fingerprint".to_string(),
    )
    .expect("parse")
    .into_iter()
    .next()
    .expect("snapshot");
    assert_eq!(
        enabled.session_artifacts,
        vec![SessionArtifact {
            kind: "pull_request".to_string(),
            value: "https://github.com/ottto-ai/repo/pull/42".to_string(),
        }],
        "scrape must run when artifacts are enabled"
    );
    let _ = fs::remove_file(&enabled_path);
}

#[test]
fn apply_upload_policy_strips_artifacts_when_disabled() {
    let item = sample_session_artifact_item();
    let original_fingerprint = item.snapshot_fingerprint.clone();
    let mut disabled = vec![item.clone()];
    apply_upload_policy(
        SnapshotSource::ClaudeCode,
        &mut disabled,
        SnapshotUploadPolicy {
            session_titles_enabled: true,
            workspace_labels_enabled: true,
            session_artifacts_enabled: false,
            session_attribution_enabled: false,
            session_attribution_labels_enabled: false,
        },
    );
    assert!(disabled[0].session_artifacts.is_empty());
    assert_ne!(disabled[0].snapshot_fingerprint, original_fingerprint);

    let mut enabled = vec![item.clone()];
    apply_upload_policy(
        SnapshotSource::ClaudeCode,
        &mut enabled,
        SnapshotUploadPolicy {
            session_titles_enabled: true,
            workspace_labels_enabled: true,
            session_artifacts_enabled: true,
            session_attribution_enabled: false,
            session_attribution_labels_enabled: false,
        },
    );
    assert_eq!(enabled[0].session_artifacts.len(), 1);
    assert_eq!(enabled[0].snapshot_fingerprint, original_fingerprint);
}

pub(super) fn sample_session_artifact_item() -> SnapshotItem {
    let mut item = SnapshotItem {
        evidence_basis: None,
        request_evidence: Vec::new(),
        request_identity_refusals: 0,
        claude_org_markers: None,
        claude_account_withheld_reason: None,
        claude_account_display: None,
        source_session_id: "artifact-session".to_string(),
        snapshot_fingerprint: String::new(),
        status: "final".to_string(),
        input_tokens: 1,
        output_tokens: 1,
        cache_read_tokens: 0,
        cache_creation_5m_tokens: 0,
        cache_creation_1h_tokens: 0,
        reasoning_output_tokens: 0,
        unattributed_total_tokens: 0,
        request_count: 1,
        usage_accounting_contract: None,
        removed_request_count: None,
        removed_usage: None,
        telemetry_owned_complete: None,
        resolver_conflict_count: None,
        claude_money: None,
        session_account_evidence: None,
        claude_usage_request_ids: BTreeSet::new(),
        claude_usage_occurrences: BTreeMap::new(),
        request_contributions: Box::new([]),
        cache_observations: None,
        cache_pause_counts: None,
        claude_subagent_builtin: None,
        cache_observations_state: None,
        cache_base_head_etag: None,
        cache_conflict_answer: None,
        cache_requests: Vec::new(),
        cache_requests_complete: true,
        avg_duration_ms: None,
        avg_time_to_first_token_ms: None,
        max_duration_ms: None,
        max_time_to_first_token_ms: None,
        peak_context_fill_tokens: None,
        first_turn_context_tokens: None,
        last_turn_context_tokens: None,
        context_request_count: None,
        claude_counted_request_candidates: None,
        first_turn_context_window_tokens: None,
        peak_context_fill_window_tokens: None,
        last_turn_context_window_tokens: None,
        compaction_count: None,
        compaction_timestamps: Vec::new(),
        compaction_events: Vec::new(),
        first_own_request_at: None,
        local_context_points: Vec::new(),
        compaction_total_pre_tokens: None,
        compaction_total_post_tokens: None,
        compaction_total_cumulative_dropped_tokens: None,
        compaction_total_duration_ms: None,
        context_curve: None,
        claude_context_curve_boundaries: Vec::new(),
        claude_context_curve_identity_complete: false,
        claude_context_curve_request_index_complete: false,
        claude_context_curve_owned_start_proven: false,
        claude_file_birth: Default::default(),
        claude_file_birth_verdict: None,
        activity_summary: None,
        tool_usage: None,
        tool_usage_truncated: false,
        session_start: None,
        model_usage: Vec::new(),
        usage_buckets: Vec::new(),
        cost: None,
        session_display_name: None,
        session_display_name_source: None,
        source_started_at: None,
        source_ended_at: None,
        source_last_activity_at: None,
        collected_at: "2026-05-29T00:00:00Z".to_string(),
        workspace_hash: None,
        workspace_display_label: None,
        workspace_label_source: None,
        repository_hash: None,
        repository_label: None,
        repository_label_source: None,
        repository_identity_source: None,
        workspace_kind: None,
        source_file_fingerprint: None,
        session_artifacts: vec![SessionArtifact {
            kind: "pull_request".to_string(),
            value: "https://github.com/o/r/pull/1".to_string(),
        }],
        provenance: SnapshotProvenance {
            collector: "claude_code_jsonl".to_string(),
            source_file_count: 1,
            input_token_scope: Some("uncached".to_string()),
            state_total_tokens: None,
            state_archived: None,
        },
        origin: None,
        originator: None,
        attribution_facts: Vec::new(),
    };
    item.snapshot_fingerprint = snapshot_fingerprint(SnapshotSource::ClaudeCode, &item);
    item
}

#[test]
fn usage_accounting_contract_is_conditionally_serialized_and_hashed() {
    let mut item = sample_session_artifact_item();
    let legacy_wire = serde_json::to_value(&item).expect("serialize legacy item");
    assert!(legacy_wire.get("usage_accounting_contract").is_none());
    let legacy_hash = snapshot_semantic_component_hashes(SnapshotSource::ClaudeCode, &item)
        ["usage_accounting"]
        .clone();

    item.usage_accounting_contract = Some("session_exclusive_reported_usage:v1".to_string());
    let exclusive_wire = serde_json::to_value(&item).expect("serialize exclusive item");
    assert_eq!(
        exclusive_wire
            .get("usage_accounting_contract")
            .and_then(Value::as_str),
        Some("session_exclusive_reported_usage:v1")
    );
    let exclusive_hash = snapshot_semantic_component_hashes(SnapshotSource::ClaudeCode, &item)
        ["usage_accounting"]
        .clone();
    assert_ne!(exclusive_hash, legacy_hash);
}

#[test]
fn semantic_fingerprint_excludes_observation_and_parser_metadata() {
    let mut item = sample_session_artifact_item();
    let origin = SnapshotOrigin {
        thread_source: Some("automation".to_string()),
        ..Default::default()
    };
    item.origin = Some(origin.clone());
    item.attribution_facts = crate::session_attribution::direct_provider_facts(
        SnapshotSource::Codex,
        Some(&origin),
        &item.source_session_id,
        "2026-07-22T08:00:00Z",
        "codex_jsonl:v22",
    );
    let baseline = snapshot_fingerprint(SnapshotSource::Codex, &item);

    let mut later_observation = item.clone();
    later_observation.collected_at = "2026-07-22T09:00:00Z".to_string();
    later_observation.source_file_fingerprint = Some("different-local-file-fp".to_string());
    later_observation.provenance.collector = "codex_jsonl:v23-build".to_string();
    for fact in &mut later_observation.attribution_facts {
        fact.evidence.observed_at = "2026-07-22T09:00:00Z".to_string();
        fact.evidence.source_version = "codex_jsonl:v23".to_string();
        fact.evidence.evidence_ref = "sha256:lineage-only-change".to_string();
    }
    assert_eq!(
        snapshot_fingerprint(SnapshotSource::Codex, &later_observation),
        baseline
    );
}

#[test]
fn semantic_fingerprint_tracks_real_usage_lifecycle_and_latency_changes() {
    let item = sample_session_artifact_item();
    let baseline = snapshot_fingerprint(SnapshotSource::ClaudeCode, &item);

    let mut usage = item.clone();
    usage.input_tokens += 1;
    assert_ne!(
        snapshot_fingerprint(SnapshotSource::ClaudeCode, &usage),
        baseline
    );

    let mut lifecycle = item.clone();
    lifecycle.status = "active".to_string();
    assert_ne!(
        snapshot_fingerprint(SnapshotSource::ClaudeCode, &lifecycle),
        baseline
    );

    let mut latency = item;
    latency.max_duration_ms = Some(42);
    assert_ne!(
        snapshot_fingerprint(SnapshotSource::ClaudeCode, &latency),
        baseline
    );
}

#[test]
fn semantic_fingerprint_tracks_selector_evidence_source() {
    let item = parse_one_codex_jsonl(
        "selector-evidence-semantic",
        concat!(
            "{\"timestamp\":\"2026-07-22T08:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019e253c-6666-7000-9000-eeeeeeeeeeee\"}}\n",
            "{\"timestamp\":\"2026-07-22T08:01:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"service_tier\":\"fast\",\"total_token_usage\":{\"input_tokens\":10,\"output_tokens\":2},\"model\":\"gpt-5.5\"}}}\n"
        ),
        "2026-07-22T08:02:00Z",
        "file-fp".to_string(),
    );
    let baseline = snapshot_fingerprint(SnapshotSource::Codex, &item);
    let mut changed_source = item;
    changed_source.model_usage[0].selector_sources.insert(
        "service_tier".to_string(),
        "different_evidence_source".to_string(),
    );
    changed_source.usage_buckets[0].model_usage[0]
        .selector_sources
        .insert(
            "service_tier".to_string(),
            "different_evidence_source".to_string(),
        );
    assert_ne!(
        snapshot_fingerprint(SnapshotSource::Codex, &changed_source),
        baseline
    );
}

#[test]
fn codex_title_changes_affect_only_that_sessions_sidecar_identity() {
    let path = temp_file("codex-title-fingerprint");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-05-14T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019e253c-6666-7000-9000-ffffffffffff\"}}\n",
            "{\"timestamp\":\"2026-05-14T10:03:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":50,\"output_tokens\":9},\"model\":\"gpt-5.5\"}}}\n"
        ),
    )
    .expect("write fixture");
    let mut first = CodexTitleMetadata::default();
    insert_codex_sidecar_title(
        &mut first.titles,
        "019e253c-6666-7000-9000-ffffffffffff".to_string(),
        Some("First title".to_string()),
        "session_index",
        true,
    );
    let mut second = CodexTitleMetadata::default();
    insert_codex_sidecar_title(
        &mut second.titles,
        "019e253c-6666-7000-9000-ffffffffffff".to_string(),
        Some("Second title".to_string()),
        "session_index",
        true,
    );

    let first_item = parse_codex_jsonl_file_with_title_metadata(
        &path,
        "2026-05-14T10:04:00Z",
        "file-fingerprint".to_string(),
        &first,
    )
    .expect("parse first")
    .into_iter()
    .next()
    .expect("first snapshot");
    let second_item = parse_codex_jsonl_file_with_title_metadata(
        &path,
        "2026-05-14T10:04:00Z",
        "file-fingerprint".to_string(),
        &second,
    )
    .expect("parse second")
    .into_iter()
    .next()
    .expect("second snapshot");
    assert_ne!(
        first_item.snapshot_fingerprint,
        second_item.snapshot_fingerprint
    );

    insert_codex_sidecar_title(
        &mut first.titles,
        "unrelated-session".to_string(),
        Some("Unrelated title".to_string()),
        "session_index",
        true,
    );
    insert_codex_sidecar_title(
        &mut second.titles,
        "unrelated-session".to_string(),
        Some("Unrelated title".to_string()),
        "session_index",
        true,
    );
    assert_ne!(
        first.session_sidecar_fingerprint("019e253c-6666-7000-9000-ffffffffffff"),
        second.session_sidecar_fingerprint("019e253c-6666-7000-9000-ffffffffffff")
    );
    assert_eq!(
        first.session_sidecar_fingerprint("unrelated-session"),
        second.session_sidecar_fingerprint("unrelated-session")
    );

    let _ = fs::remove_file(path);
}

#[test]
fn codex_parser_ignores_function_call_names_as_titles() {
    let item = parse_one_codex_jsonl(
        "codex-tool-name",
        concat!(
            "{\"timestamp\":\"2026-05-14T09:19:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019e2523-aa35-7b62-a712-00c2a0fea2ff\"}}\n",
            "{\"timestamp\":\"2026-05-14T09:20:00Z\",\"type\":\"response_item\",\"payload\":{\"type\":\"function_call\",\"name\":\"exec_command\",\"call_id\":\"call-1\",\"arguments\":\"{}\"}}\n",
            "{\"timestamp\":\"2026-05-14T09:21:00Z\",\"type\":\"response_item\",\"payload\":{\"type\":\"function_call\",\"name\":\"write_stdin\",\"call_id\":\"call-2\",\"arguments\":\"{}\"}}\n",
            "{\"timestamp\":\"2026-05-14T09:22:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":100,\"cached_input_tokens\":40,\"output_tokens\":25,\"request_count\":3},\"model\":\"gpt-5.5\"}}}\n"
        ),
        "2026-05-14T09:23:00Z",
        "file-fingerprint".to_string(),
    );

    assert_eq!(item.session_display_name, None);
    assert_eq!(item.session_display_name_source, None);
    assert_eq!(item.input_tokens, 100);
    assert_eq!(item.model_usage[0].model, "gpt-5.5");
}

#[test]
fn codex_parser_splits_cumulative_usage_by_selector() {
    let item = parse_one_codex_jsonl(
        "codex-selector-split",
        concat!(
            "{\"timestamp\":\"2026-05-19T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019e2700-cafe-7000-9000-111111111111\"}}\n",
            "{\"timestamp\":\"2026-05-19T10:01:00Z\",\"type\":\"turn_context\",\"payload\":{\"model\":\"gpt-5.5\"}}\n",
            "{\"timestamp\":\"2026-05-19T10:02:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"service_tier\":\"standard\",\"total_token_usage\":{\"input_tokens\":100,\"output_tokens\":30,\"request_count\":1},\"model\":\"gpt-5.5\"}}}\n",
            "{\"timestamp\":\"2026-05-19T10:03:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"service_tier\":\"fast\",\"total_token_usage\":{\"input_tokens\":300,\"output_tokens\":90,\"request_count\":2},\"model\":\"gpt-5.5\"}}}\n"
        ),
        "2026-05-19T10:04:00Z",
        "file-fingerprint".to_string(),
    );

    assert_eq!(item.input_tokens, 300);
    assert_eq!(item.output_tokens, 90);
    assert_eq!(item.request_count, 2);
    assert_eq!(item.usage_buckets.len(), 1);
    let bucket = &item.usage_buckets[0];
    assert_eq!(bucket.bucket_start, "2026-05-19T10:00:00Z");
    assert_eq!(
        bucket.first_activity_at.as_deref(),
        Some("2026-05-19T10:02:00Z")
    );
    assert_eq!(
        bucket.last_activity_at.as_deref(),
        Some("2026-05-19T10:03:00Z")
    );
    // Two distinct service_tier rows aggregate within the same hour.
    let bucket_request_count: u64 = bucket.model_usage.iter().map(|r| r.request_count).sum();
    assert_eq!(bucket_request_count, 2);
    assert_eq!(item.model_usage.len(), 2);
    let standard = item
        .model_usage
        .iter()
        .find(|row| {
            row.selector_context.get("service_tier").map(String::as_str) == Some("standard")
        })
        .expect("standard row");
    let fast = item
        .model_usage
        .iter()
        .find(|row| row.selector_context.get("service_tier").map(String::as_str) == Some("fast"))
        .expect("fast row");
    assert_eq!(standard.input_tokens, 100);
    assert_eq!(standard.output_tokens, 30);
    assert_eq!(fast.input_tokens, 200);
    assert_eq!(fast.output_tokens, 60);
}

#[test]
fn codex_parser_reads_nested_selector_aliases_and_captures_reasoning_effort() {
    let item = parse_one_codex_jsonl(
        "codex-selector-aliases",
        concat!(
            "{\"timestamp\":\"2026-05-19T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019e2700-cafe-7000-9000-444444444444\"}}\n",
            "{\"timestamp\":\"2026-05-19T10:01:00Z\",\"type\":\"turn_context\",\"payload\":{\"model\":\"gpt-5.5\"}}\n",
            "{\"timestamp\":\"2026-05-19T10:02:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"actual_service_tier\":\"priority\",\"reasoning_effort\":\"high\",\"selector_context\":{\"batchMode\":true,\"dataResidency\":\"US\",\"cache_write_ttl_seconds\":3600},\"total_token_usage\":{\"input_tokens\":100,\"output_tokens\":30,\"request_count\":1},\"model\":\"gpt-5.5\"}}}\n"
        ),
        "2026-05-19T10:04:00Z",
        "file-fingerprint".to_string(),
    );

    let selector = &item.model_usage[0].selector_context;
    assert_eq!(
        selector.get("service_tier").map(String::as_str),
        Some("priority")
    );
    assert_eq!(selector.get("batch_mode").map(String::as_str), Some("true"));
    assert_eq!(selector.get("region_mode").map(String::as_str), Some("us"));
    assert_eq!(selector.get("cache_ttl").map(String::as_str), Some("3600"));
    assert_eq!(selector.get("mode"), None);
    assert_eq!(
        item.model_usage[0]
            .selector_sources
            .get("service_tier")
            .map(String::as_str),
        Some("payload.info.actual_service_tier")
    );
    // The per-turn reasoning_effort co-located with total_token_usage is now
    // captured onto the usage row (previously dropped).
    assert_eq!(
        item.model_usage[0].reasoning_effort.as_deref(),
        Some("high")
    );
}

#[test]
fn codex_parser_reasoning_effort_sources_round_trip() {
    for (body, effort) in [
(concat!(
            "{\"timestamp\":\"2026-05-20T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019e2700-cafe-7000-9000-555555555555\"}}\n",
            "{\"timestamp\":\"2026-05-20T10:01:00Z\",\"type\":\"turn_context\",\"payload\":{\"model\":\"gpt-5.5\"}}\n",
            "{\"timestamp\":\"2026-05-20T10:02:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"reasoning_effort\":\"max\",\"total_token_usage\":{\"input_tokens\":50,\"output_tokens\":12,\"request_count\":1},\"model\":\"gpt-5.5\"}}}\n"
        ), "max"),
(concat!(
            "{\"timestamp\":\"2026-05-21T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019e2700-cafe-7000-9000-666666666666\"}}\n",
            "{\"timestamp\":\"2026-05-21T10:01:00Z\",\"type\":\"turn_context\",\"payload\":{\"model\":\"gpt-5.5\",\"collaboration_mode\":{\"settings\":{\"reasoning_effort\":\"low\"}}}}\n",
            "{\"timestamp\":\"2026-05-21T10:02:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":40,\"output_tokens\":8,\"request_count\":1},\"model\":\"gpt-5.5\"}}}\n"
        ), "low")
    ] {
        let path = temp_file("codex-effort");
        fs::write(&path, body).expect("fixture");
        let item = parse_codex_jsonl_file(&path, "2026-05-21T10:04:00Z", "fp".into()).expect("parse").remove(0);
        assert_eq!(item.model_usage[0].reasoning_effort.as_deref(), Some(effort));
        assert_eq!(serde_json::to_value(&item.model_usage[0]).unwrap()["reasoning_effort"], json!(effort));
        let _ = fs::remove_file(path);
    }
}

#[test]
fn codex_mixed_effort_in_one_hour_keeps_distinct_rows() {
    let item = parse_one_codex_jsonl(
        "codex-mixed-effort",
        concat!(
            "{\"timestamp\":\"2026-05-20T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"codex-mixed-effort\",\"model\":\"gpt-5.5\"}}\n",
            "{\"timestamp\":\"2026-05-20T10:01:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"reasoning_effort\":\"high\",\"total_token_usage\":{\"input_tokens\":100,\"output_tokens\":20,\"request_count\":1},\"model\":\"gpt-5.5\"}}}\n",
            "{\"timestamp\":\"2026-05-20T10:02:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"reasoning_effort\":\"low\",\"total_token_usage\":{\"input_tokens\":160,\"output_tokens\":32,\"request_count\":2},\"model\":\"gpt-5.5\"}}}\n"
        ),
        "2026-05-20T10:04:00Z",
        "fp".to_string(),
    );

    assert_eq!(item.model_usage.len(), 2);
    assert!(item
        .model_usage
        .iter()
        .any(|row| row.reasoning_effort.as_deref() == Some("high") && row.input_tokens == 100));
    assert!(item
        .model_usage
        .iter()
        .any(|row| row.reasoning_effort.as_deref() == Some("low") && row.input_tokens == 60));
    validate_snapshot_item(0, &item).expect("mixed effort validates");
}

#[test]
fn codex_parser_does_not_apply_mutable_config_defaults_to_history() {
    let root = temp_dir("codex-config-selector");
    let codex_dir = root.join(".codex");
    let sessions_dir = codex_dir.join("sessions");
    fs::create_dir_all(&sessions_dir).expect("create sessions");
    fs::write(
        codex_dir.join("config.toml"),
        "service_tier = \"fast\"\n[features]\nfast_mode = true\n",
    )
    .expect("write config");
    let path = sessions_dir.join("session.jsonl");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-05-19T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019e2700-cafe-7000-9000-222222222222\"}}\n",
            "{\"timestamp\":\"2026-05-19T10:01:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":10,\"output_tokens\":4,\"request_count\":1},\"model\":\"gpt-5.5\"}}}\n"
        ),
    )
    .expect("write fixture");
    let metadata = CodexTitleMetadata::load_from_roots(std::slice::from_ref(&sessions_dir));

    let item = parse_codex_jsonl_file_with_title_metadata(
        &path,
        "2026-05-19T10:04:00Z",
        "file-fingerprint".to_string(),
        &metadata,
    )
    .expect("parse")
    .into_iter()
    .next()
    .expect("snapshot");

    let selector = &item.model_usage[0].selector_context;
    assert!(selector.is_empty());
    assert!(item.model_usage[0].selector_sources.is_empty());

    let _ = fs::remove_dir_all(root);
}

#[test]
fn codex_config_defaults_capture_service_tier_model_and_selectors() {
    for (raw, tier, fast) in [
        ("model = \"gpt-5.5\"\nservice_tier = \"default\"\nmodel_reasoning_effort = \"high\"\nfast_default_opt_out = true\n[features]\nfast_mode = true\n", Some("default"), Some(false)),
        ("service_tier = \"priority\"\n", Some("priority"), Some(true)),
        ("personality = \"pragmatic\"\n", None, None),
        ("model = \"gpt-5.5\"\n", None, None),
        ("model = \"gpt-5.5\"\n[features]\nfast_mode = false\n", None, Some(false)),
        ("model = \"gpt-5.5\"\n[features]\nfast_mode = true\n", None, Some(true)),
    ] {
        let Some(defaults) = parse_codex_config_defaults(raw) else {
            assert_eq!(raw, "personality = \"pragmatic\"\n");
            continue;
        };
        assert_eq!(defaults.service_tier.as_deref(), tier);
        assert_eq!(defaults.display_fast_mode(), fast);
        if tier == Some("default") {
            assert_eq!(defaults.model.as_deref(), Some("gpt-5.5"));
            assert_eq!(defaults.reasoning_effort.as_deref(), Some("high"));
            assert_eq!(defaults.fast_mode, Some(true));
            assert!(defaults.fast_default_opt_out);
            assert_eq!(defaults.selector_context.get("service_tier").map(String::as_str), Some("standard"));
            assert_eq!(defaults.selector_sources.get("service_tier").map(String::as_str), Some("codex.config.service_tier"));
        }
        if raw == "model = \"gpt-5.5\"\n" { assert!(!defaults.selector_context.contains_key("mode")); }
    }
}

/// Build the ordered Claude Code settings chain for a fake home directory.
fn claude_settings_chain(claude_dir: &Path, managed: &Path) -> Vec<(String, PathBuf)> {
    vec![
        (
            "claude_code.settings".to_string(),
            claude_dir.join("settings.json"),
        ),
        (
            "claude_code.settings_local".to_string(),
            claude_dir.join("settings.local.json"),
        ),
        (
            "claude_code.managed_settings".to_string(),
            managed.to_path_buf(),
        ),
    ]
}

fn load_claude_defaults(paths: &[(String, PathBuf)]) -> ClaudeConfigDefaultsOutcome {
    let scopes: Vec<ClaudeSettingsScope<'_>> = paths
        .iter()
        .map(|(label, path)| ClaudeSettingsScope {
            label: label.as_str(),
            path: path.as_path(),
        })
        .collect();
    load_claude_settings_defaults(&scopes)
}

#[test]
fn claude_settings_defaults_prefer_local_then_managed_scope() {
    let root = temp_dir("claude-settings-precedence");
    let claude_dir = root.join(".claude");
    fs::create_dir_all(&claude_dir).expect("create .claude");
    fs::write(
        claude_dir.join("settings.json"),
        "{\"model\": \"claude-haiku-4-5\", \"effortLevel\": \"low\", \"fastMode\": true, \"permissions\": {\"defaultMode\": \"acceptEdits\"}}\n",
    )
    .expect("write user settings");
    fs::write(
        claude_dir.join("settings.local.json"),
        "{\"model\": \"claude-sonnet-4-5\", \"effortLevel\": \"medium\", \"permissions\": {\"defaultMode\": \"plan\"}}\n",
    )
    .expect("write local settings");
    let managed = root.join("managed-settings.json");
    fs::write(
        &managed,
        "{\"model\": \"claude-opus-4-7\", \"effortLevel\": \"xhigh\", \"sandbox\": {\"enabled\": true, \"autoAllowBashIfSandboxed\": false}}\n",
    )
    .expect("write managed settings");

    let paths = claude_settings_chain(&claude_dir, &managed);
    let ClaudeConfigDefaultsOutcome::Configured(defaults) = load_claude_defaults(&paths) else {
        panic!("expected configured Claude defaults");
    };
    // Managed settings win outright for the keys they set.
    assert_eq!(defaults.model.as_deref(), Some("claude-opus-4-7"));
    assert_eq!(
        defaults.selector_sources.get("model").map(String::as_str),
        Some("claude_code.managed_settings.model")
    );
    assert_eq!(defaults.reasoning_effort.as_deref(), Some("xhigh"));
    assert_eq!(
        defaults
            .selector_sources
            .get("reasoning_effort")
            .map(String::as_str),
        Some("claude_code.managed_settings.effortLevel")
    );
    // Local settings win over user settings for a key managed does not set.
    assert_eq!(defaults.approval_policy.as_deref(), Some("plan"));
    assert_eq!(
        defaults
            .selector_sources
            .get("approval_policy")
            .map(String::as_str),
        Some("claude_code.settings_local.permissions.defaultMode")
    );
    // A key only the lowest scope sets still survives.
    assert_eq!(defaults.fast_mode_enabled, Some(true));
    assert_eq!(
        defaults
            .selector_sources
            .get("fast_mode_enabled")
            .map(String::as_str),
        Some("claude_code.settings.fastMode")
    );
    assert_eq!(
        defaults.sandbox_mode.as_deref(),
        Some("regular_permissions")
    );

    let _ = fs::remove_dir_all(root);
}

/// Effort and its `selector_sources` key, or `None` when not reported.
fn claude_effort_with_source(paths: &[(String, PathBuf)]) -> Option<(String, String)> {
    let ClaudeConfigDefaultsOutcome::Configured(defaults) = load_claude_defaults(paths) else {
        panic!("expected configured Claude defaults");
    };
    let source = defaults.selector_sources.get("reasoning_effort").cloned();
    assert_eq!(
        defaults.selector_context.get("reasoning_effort"),
        defaults.reasoning_effort.as_ref()
    );
    defaults.reasoning_effort.zip(source)
}

/// Current Claude Code saves `/effort` under `modelSettings.<model>` and
/// leaves the top-level `effortLevel` stale. The saved model's entry wins,
/// matched on Claude Code's canonical key.
#[test]
fn claude_settings_defaults_read_model_settings_effort_for_saved_model() {
    let root = temp_dir("claude-settings-model-effort");
    let claude_dir = root.join(".claude");
    fs::create_dir_all(&claude_dir).expect("create .claude");
    let paths = claude_settings_chain(&claude_dir, &root.join("managed-settings.json"));
    for model in [
        "claude-opus-5-5",
        "claude-opus-5-5-20261001",
        "claude-opus-5-5[1m]",
        "us.anthropic.claude-opus-5-5-20261001-v1:0",
    ] {
        fs::write(
            claude_dir.join("settings.json"),
            format!(
                "{{\"model\": \"{model}\", \"effortLevel\": \"low\", \"modelSettings\": {{\"claude-opus-5\": {{\"effortLevel\": \"high\"}}, \"claude-opus-5-5\": {{\"effortLevel\": \"medium\"}}}}}}\n"
            ),
        )
        .expect("write settings");
        assert_eq!(
            claude_effort_with_source(&paths),
            Some((
                "medium".to_string(),
                "claude_code.settings.modelSettings.claude-opus-5-5.effortLevel".to_string()
            )),
            "model {model}"
        );
    }

    // A saved older model with no entry of its own falls back to the legacy
    // key; a current model does not, as in Claude Code.
    for (model, expected) in [
        ("claude-sonnet-5", Some("low")),
        ("claude-sonnet-5-5", None),
    ] {
        fs::write(
            claude_dir.join("settings.json"),
            format!(
                "{{\"model\": \"{model}\", \"effortLevel\": \"low\", \"modelSettings\": {{\"claude-opus-5-5\": {{\"effortLevel\": \"medium\"}}}}}}\n"
            ),
        )
        .expect("rewrite settings");
        assert_eq!(
            claude_effort_with_source(&paths),
            expected.map(|effort| (
                effort.to_string(),
                "claude_code.settings.effortLevel".to_string()
            )),
            "model {model}"
        );
    }

    let _ = fs::remove_dir_all(root);
}

/// `/autocompact` saves a per-model window under `modelSettings`; the
/// top-level `autoCompactWindow` covers every other model. Both resolve like
/// effort: the highest file that answers wins.
#[test]
fn claude_settings_defaults_read_auto_compact_window_and_switch() {
    let root = temp_dir("claude-settings-auto-compact");
    let claude_dir = root.join(".claude");
    fs::create_dir_all(&claude_dir).expect("create .claude");
    let managed = root.join("managed-settings.json");
    let paths = claude_settings_chain(&claude_dir, &managed);
    let configured = |paths: &[(String, PathBuf)]| {
        let ClaudeConfigDefaultsOutcome::Configured(defaults) = load_claude_defaults(paths) else {
            panic!("expected configured Claude defaults");
        };
        defaults
    };

    // No auto-compact key: nothing is reported, so the app's default applies.
    fs::write(
        claude_dir.join("settings.json"),
        "{\"model\": \"claude-opus-5-5\"}\n",
    )
    .expect("write settings");
    let defaults = configured(&paths);
    assert_eq!(defaults.auto_compact_tokens, None);
    assert!(defaults.auto_compact_tokens_by_model.is_empty());
    assert_eq!(defaults.auto_compact_enabled, None);
    assert!(!defaults
        .selector_sources
        .keys()
        .any(|key| key.starts_with("auto_compact")));

    // A canonical key beats its alias spelling; `"auto"` and windows Claude
    // Code rejects (under 100K, not a number) report nothing for the model.
    fs::write(
        claude_dir.join("settings.json"),
        "{\"autoCompactWindow\": 300000, \"autoCompactEnabled\": false, \"modelSettings\": {\"claude-opus-5-5-20261001\": {\"autoCompactWindow\": 500000}, \"claude-opus-5-5\": {\"autoCompactWindow\": 400000}, \"claude-sonnet-5-5\": {\"autoCompactWindow\": \"auto\"}, \"claude-haiku-5-5\": {\"autoCompactWindow\": 50000}, \"claude-fable-5-2\": {\"autoCompactWindow\": \"big\"}}}\n",
    )
    .expect("write user settings");
    fs::write(
        claude_dir.join("settings.local.json"),
        "{\"modelSettings\": {\"claude-sonnet-5\": {\"autoCompactWindow\": 600000}}}\n",
    )
    .expect("write local settings");
    let defaults = configured(&paths);
    assert_eq!(defaults.auto_compact_tokens, Some(300_000));
    assert_eq!(
        defaults
            .selector_context
            .get("auto_compact_tokens")
            .map(String::as_str),
        Some("300000")
    );
    assert_eq!(
        defaults
            .selector_sources
            .get("auto_compact_tokens")
            .map(String::as_str),
        Some("claude_code.settings.autoCompactWindow")
    );
    assert_eq!(
        defaults.auto_compact_tokens_by_model,
        BTreeMap::from([
            ("claude-opus-5-5".to_string(), 400_000),
            ("claude-sonnet-5".to_string(), 600_000),
        ])
    );
    assert_eq!(
        defaults
            .selector_sources
            .get("auto_compact_tokens_by_model")
            .map(String::as_str),
        Some("claude_code.settings.modelSettings,claude_code.settings_local.modelSettings")
    );
    assert_eq!(defaults.auto_compact_enabled, Some(false));
    assert_eq!(
        defaults
            .selector_sources
            .get("auto_compact_enabled")
            .map(String::as_str),
        Some("claude_code.settings.autoCompactEnabled")
    );

    // A higher file's top-level window replaces every lower per-model window.
    fs::write(
        &managed,
        "{\"autoCompactWindow\": 200000, \"autoCompactEnabled\": true}\n",
    )
    .expect("write managed settings");
    let defaults = configured(&paths);
    assert_eq!(defaults.auto_compact_tokens, Some(200_000));
    assert_eq!(
        defaults
            .selector_sources
            .get("auto_compact_tokens")
            .map(String::as_str),
        Some("claude_code.managed_settings.autoCompactWindow")
    );
    assert_eq!(
        defaults.auto_compact_tokens_by_model,
        BTreeMap::from([
            ("claude-opus-5-5".to_string(), 200_000),
            ("claude-sonnet-5".to_string(), 200_000),
            ("claude-sonnet-5-5".to_string(), 200_000),
        ])
    );
    assert_eq!(
        defaults
            .selector_sources
            .get("auto_compact_tokens_by_model")
            .map(String::as_str),
        Some("claude_code.managed_settings.autoCompactWindow")
    );
    assert_eq!(defaults.auto_compact_enabled, Some(true));

    // A higher file's `"auto"` beats a lower file's number for that model, so
    // the model is left out rather than reported with the lower number.
    fs::remove_file(&managed).expect("remove managed settings");
    fs::write(
        claude_dir.join("settings.json"),
        "{\"modelSettings\": {\"claude-opus-5-5\": {\"autoCompactWindow\": 400000}, \"claude-sonnet-5\": {\"autoCompactWindow\": 300000}}}\n",
    )
    .expect("rewrite user settings");
    fs::write(
        claude_dir.join("settings.local.json"),
        "{\"modelSettings\": {\"claude-opus-5-5\": {\"autoCompactWindow\": \"auto\"}}}\n",
    )
    .expect("rewrite local settings");
    let defaults = configured(&paths);
    assert_eq!(defaults.auto_compact_tokens, None);
    assert_eq!(
        defaults.auto_compact_tokens_by_model,
        BTreeMap::from([("claude-sonnet-5".to_string(), 300_000)])
    );
    assert_eq!(
        defaults
            .selector_sources
            .get("auto_compact_tokens_by_model")
            .map(String::as_str),
        Some("claude_code.settings.modelSettings")
    );

    let _ = fs::remove_dir_all(root);
}

#[test]
fn codex_config_defaults_read_auto_compact_limit_and_context_window() {
    let defaults = parse_codex_config_defaults(
        "model_auto_compact_token_limit = 200000\nmodel_context_window = 272000\n",
    )
    .expect("configured Codex defaults");
    assert_eq!(defaults.auto_compact_tokens, Some(200_000));
    for (field, value, source) in [
        (
            "auto_compact_tokens",
            "200000",
            "codex.config.model_auto_compact_token_limit",
        ),
        (
            "model_context_window",
            "272000",
            "codex.config.model_context_window",
        ),
    ] {
        assert_eq!(
            defaults.selector_context.get(field).map(String::as_str),
            Some(value)
        );
        assert_eq!(
            defaults.selector_sources.get(field).map(String::as_str),
            Some(source)
        );
    }

    // Non-positive or non-integer limits read as unset, and a profile value is
    // not read: only the top level is in scope.
    for raw in [
        "model = \"gpt-5.5\"\nmodel_auto_compact_token_limit = 0\n",
        "model = \"gpt-5.5\"\nmodel_auto_compact_token_limit = -1\n",
        "model = \"gpt-5.5\"\nmodel_auto_compact_token_limit = \"200000\"\n",
        "model = \"gpt-5.5\"\nprofile = \"deep\"\n[profiles.deep]\nmodel_auto_compact_token_limit = 100000\n",
    ] {
        let defaults = parse_codex_config_defaults(raw).expect("configured Codex defaults");
        assert_eq!(defaults.auto_compact_tokens, None, "{raw}");
        assert!(!defaults.selector_context.contains_key("auto_compact_tokens"));
    }
}

#[test]
fn claude_settings_defaults_never_emit_paths_secrets_or_bypass_permissions() {
    let root = temp_dir("claude-settings-redaction");
    let claude_dir = root.join(".claude");
    fs::create_dir_all(&claude_dir).expect("create .claude");
    fs::write(
        claude_dir.join("settings.json"),
        concat!(
            "{\n",
            "  \"model\": \"claude-opus-4-7\",\n",
            "  \"apiKeyHelper\": \"/Users/someone/bin/print-key.sh\",\n",
            "  \"env\": {\"ANTHROPIC_API_KEY\": \"sk-ant-secret-value\",\n",
            "            \"OTEL_EXPORTER_OTLP_HEADERS\": \"Authorization=Bearer otsi_secret\"},\n",
            "  \"statusLine\": {\"type\": \"command\", \"command\": \"/Users/someone/.claude/statusline.sh\"},\n",
            "  \"permissions\": {\n",
            "    \"defaultMode\": \"bypassPermissions\",\n",
            "    \"allow\": [\"Read(~/.zshrc)\", \"Bash(aws s3 *)\"],\n",
            "    \"deny\": [\"Read(./.env)\"]\n",
            "  },\n",
            "  \"sandbox\": {\n",
            "    \"enabled\": true,\n",
            "    \"filesystem\": {\"allowWrite\": [\"/Users/someone/.kube\"]},\n",
            "    \"credentials\": {\"envVars\": [{\"name\": \"GH_TOKEN\", \"mode\": \"deny\"}],\n",
            "                     \"files\": [{\"path\": \"~/.aws/credentials\", \"mode\": \"deny\"}]}\n",
            "  }\n",
            "}\n"
        ),
    )
    .expect("write settings");

    let paths = claude_settings_chain(&claude_dir, &root.join("managed-settings.json"));
    let ClaudeConfigDefaultsOutcome::Configured(defaults) = load_claude_defaults(&paths) else {
        panic!("expected configured Claude defaults");
    };
    // Only the four mapped keys are read; the sandbox contributes its mode
    // and nothing from filesystem/credentials. Fast is the unset default.
    assert_eq!(defaults.model.as_deref(), Some("claude-opus-4-7"));
    assert_eq!(defaults.sandbox_mode.as_deref(), Some("auto_allow"));
    // `bypassPermissions` is a local safety posture, never uploaded.
    assert_eq!(defaults.approval_policy, None);
    assert!(!defaults.selector_context.contains_key("approval_policy"));
    assert_eq!(
        defaults.selector_context.keys().collect::<Vec<_>>(),
        vec!["fast_mode_enabled", "model", "sandbox_mode"]
    );

    let leaked = defaults
        .selector_context
        .values()
        .chain(defaults.selector_sources.values())
        .find(|value| {
            let lowered = value.to_ascii_lowercase();
            lowered.contains('/')
                || lowered.contains("sk-")
                || lowered.contains("bearer")
                || lowered.contains("token")
                || lowered.contains("credential")
                || lowered.contains("bypass")
        });
    assert_eq!(leaked, None, "no path or secret text may ride along");

    let _ = fs::remove_dir_all(root);
}

#[test]
fn claude_transcript_effort_is_read_without_any_otlp_sidecar() {
    // The whole point: no effort index is threaded in, and the tiers still
    // land, because current Claude Code stamps them on the record itself.
    let path = temp_file("claude-transcript-effort");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-08-04T10:00:00Z\",\"sessionId\":\"transcript-effort-1\",\"summary\":\"t\"}\n",
            "{\"timestamp\":\"2026-08-04T10:01:00Z\",\"sessionId\":\"transcript-effort-1\",\"type\":\"assistant\",\"effort\":\"xhigh\",\"requestId\":\"req_A\",\"message\":{\"id\":\"msg_A\",\"model\":\"claude-opus-5\",\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}}\n",
            "{\"timestamp\":\"2026-08-04T10:02:00Z\",\"sessionId\":\"transcript-effort-1\",\"type\":\"assistant\",\"effort\":\"low\",\"requestId\":\"req_B\",\"message\":{\"id\":\"msg_B\",\"model\":\"claude-opus-5\",\"usage\":{\"input_tokens\":20,\"output_tokens\":7}}}\n",
            "{\"timestamp\":\"2026-08-04T13:01:00Z\",\"sessionId\":\"transcript-effort-1\",\"type\":\"assistant\",\"effort\":\"hyper\",\"message\":{\"id\":\"msg_C\",\"model\":\"claude-opus-5\",\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}}\n"
        ),
    )
    .expect("write fixture");

    let item = parse_claude_code_jsonl_file(&path, "2026-08-04T10:04:00Z", "fp".to_string())
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot");

    let mut split: Vec<(Option<String>, u64)> = item
        .model_usage
        .iter()
        .map(|row| (row.reasoning_effort.clone(), row.input_tokens))
        .collect();
    split.sort();
    assert_eq!(
        split,
        vec![
            (None, 10),
            (Some("low".to_string()), 20),
            (Some("xhigh".to_string()), 10)
        ]
    );
    let _ = fs::remove_file(&path);
}

#[test]
fn claude_local_otel_does_not_supply_missing_transcript_effort() {
    // Parse-stage native hours: gate on, e2::finish_page emits the hours.

    let path = temp_file("claude-local-otel-effort-unknown");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-07-11T10:00:00Z\",\"sessionId\":\"claude-effort-1\",\"summary\":\"t\"}\n",
            "{\"timestamp\":\"2026-07-11T10:01:00Z\",\"sessionId\":\"claude-effort-1\",\"message\":{\"model\":\"claude-opus-4-7\",\"usage\":{\"input_tokens\":30,\"output_tokens\":12}}}\n"
        ),
    )
    .expect("write fixture");
    let mut items = crate::snapshots::e2_pipeline_scan_fixture::parse_ordinary(
        &path,
        "2026-07-11T10:04:00Z",
        "fp".to_string(),
    )
    .expect("parse");
    let evidence = BTreeMap::from([(
        "claude-effort-1".to_string(),
        vec![crate::claude_local_otel::ClaudeLocalOtelEvidence {
            fingerprint: "one".to_string(),
            session_id: "claude-effort-1".into(),
            observed_at: "2026-07-11T10:01:00Z".to_string(),
            model: "claude-opus-4-7".into(),
            effort: "high".into(),
            input_tokens: 30,
            output_tokens: 12,
            request_count: 1,
            account_identity_checked: true,
            account_identifier_hash: Some("hash-account-exact".into()),
            ..Default::default()
        }],
    )]);

    apply_claude_effort_evidence(&mut items, &evidence);

    assert_eq!(items[0].input_tokens, 30);
    assert_eq!(items[0].output_tokens, 12);
    assert_eq!(items[0].request_count, 1);
    assert_eq!(items[0].model_usage.len(), 1);
    assert_eq!(items[0].usage_buckets[0].model_usage.len(), 1);
    assert!(items[0]
        .model_usage
        .iter()
        .chain(items[0].usage_buckets[0].model_usage.iter())
        .all(|row| row.reasoning_effort.is_none()));
    assert!(items[0]
        .model_usage
        .iter()
        .chain(items[0].usage_buckets[0].model_usage.iter())
        .all(|row| row.account_identifier_hash.as_deref() == Some("hash-account-exact")));
    validate_snapshot_item(0, &items[0]).expect("account-only enrichment remains byte-exact");
    let _ = fs::remove_file(path);
}

#[test]
fn claude_local_otel_does_not_split_unknown_cache_creation() {
    // Parse-stage native hours: gate on, e2::finish_page emits the hours.

    let path = temp_file("claude-effort-cache-ttl");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-07-12T15:07:58.000Z\",\"sessionId\":\"claude-effort-cache-1\",\"summary\":\"t\"}\n",
            "{\"timestamp\":\"2026-07-12T15:07:58.785Z\",\"sessionId\":\"claude-effort-cache-1\",\"message\":{\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":2,\"output_tokens\":9,\"cache_creation_input_tokens\":2014,\"cache_creation\":{\"ephemeral_1h_input_tokens\":2014,\"ephemeral_5m_input_tokens\":0}}}}\n"
        ),
    )
    .expect("write fixture");
    let mut items = crate::snapshots::e2_pipeline_scan_fixture::parse_ordinary(
        &path,
        "2026-07-12T15:08:00Z",
        "fp".to_string(),
    )
    .expect("parse");
    let evidence = BTreeMap::from([(
        "claude-effort-cache-1".to_string(),
        vec![crate::claude_local_otel::ClaudeLocalOtelEvidence {
            fingerprint: "legacy-v0.1.77".to_string(),
            session_id: "claude-effort-cache-1".into(),
            observed_at: "2026-07-12T15:07:58.852Z".to_string(),
            model: "claude-opus-4-8".into(),
            effort: "low".into(),
            input_tokens: 2,
            output_tokens: 9,
            // v0.1.77 stored Claude's aggregate cache_creation_tokens in
            // the 5m field even when the transcript proved they were 1h.
            cache_creation_5m_tokens: 2014,
            request_count: 1,
            ..Default::default()
        }],
    )]);

    apply_claude_effort_evidence(&mut items, &evidence);

    let rows = &items[0].usage_buckets[0].model_usage;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].reasoning_effort, None);
    assert_eq!(rows[0].input_tokens, 2);
    assert_eq!(rows[0].output_tokens, 9);
    assert_eq!(rows[0].request_count, 1);
    assert_eq!(rows[0].cache_creation_5m_tokens, 0);
    assert_eq!(rows[0].cache_creation_1h_tokens, 2014);
    validate_snapshot_item(0, &items[0]).expect("unchanged snapshot remains byte-exact");

    let mut scoped_items = crate::snapshots::e2_pipeline_scan_fixture::parse_ordinary(
        &path,
        "2026-07-12T15:08:00Z",
        "fp".to_string(),
    )
    .expect("parse scoped fixture");
    let scoped_evidence = BTreeMap::from([(
        "claude-effort-cache-1".to_string(),
        vec![crate::claude_local_otel::ClaudeLocalOtelEvidence {
            fingerprint: "explicit-1h".to_string(),
            session_id: "claude-effort-cache-1".into(),
            observed_at: "2026-07-12T15:07:58.852Z".to_string(),
            model: "claude-opus-4-8".into(),
            effort: "low".into(),
            input_tokens: 2,
            output_tokens: 9,
            cache_creation_1h_tokens: 2014,
            request_count: 1,
            ..Default::default()
        }],
    )]);
    apply_claude_effort_evidence(&mut scoped_items, &scoped_evidence);
    let scoped_rows = &scoped_items[0].usage_buckets[0].model_usage;
    assert_eq!(scoped_rows.len(), 1);
    assert_eq!(scoped_rows[0].reasoning_effort, None);
    assert_eq!(scoped_rows[0].cache_creation_1h_tokens, 2014);
    validate_snapshot_item(0, &scoped_items[0])
        .expect("explicit sidecar TTL remains ignored and byte-exact");
    let _ = fs::remove_file(path);
}

#[test]
fn claude_local_otel_account_hash_stamps_unique_and_clears_conflict() {
    let path = temp_file("claude-account-evidence");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-07-31T10:00:00Z\",\"sessionId\":\"claude-account-1\",\"summary\":\"t\"}\n",
            "{\"timestamp\":\"2026-07-31T10:01:00Z\",\"sessionId\":\"claude-account-1\",\"message\":{\"model\":\"claude-opus-5\",\"usage\":{\"input_tokens\":2,\"output_tokens\":1}}}\n"
        ),
    )
    .expect("write fixture");
    let mut items = parse_claude_code_jsonl_file(&path, "2026-07-31T10:02:00Z", "fp".to_string())
        .expect("parse");
    let account_a = "a".repeat(64);
    let account_b = "b".repeat(64);
    let unique = BTreeMap::from([(
        "claude-account-1".to_string(),
        vec![crate::claude_local_otel::ClaudeLocalOtelEvidence {
            session_id: "claude-account-1".into(),
            model: "unmatched-model".into(),
            effort: "high".into(),
            input_tokens: 2,
            output_tokens: 1,
            request_count: 1,
            account_identity_checked: true,
            account_identifier_hash: Some(account_a.clone().into()),
            ..Default::default()
        }],
    )]);

    apply_claude_effort_evidence(&mut items, &unique);

    assert!(items[0]
        .model_usage
        .iter()
        .chain(
            items[0]
                .usage_buckets
                .iter()
                .flat_map(|bucket| bucket.model_usage.iter())
        )
        .all(|row| row.account_identifier_hash.as_deref() == Some(account_a.as_str())));
    let unique_fingerprint = items[0].snapshot_fingerprint.clone();

    let conflicting = BTreeMap::from([(
        "claude-account-1".to_string(),
        vec![
            crate::claude_local_otel::ClaudeLocalOtelEvidence {
                account_identity_checked: true,
                account_identifier_hash: Some(account_a.into()),
                ..Default::default()
            },
            crate::claude_local_otel::ClaudeLocalOtelEvidence {
                account_identity_checked: true,
                account_identifier_hash: Some(account_b.into()),
                ..Default::default()
            },
        ],
    )]);
    apply_claude_effort_evidence(&mut items, &conflicting);

    assert!(items[0]
        .model_usage
        .iter()
        .chain(
            items[0]
                .usage_buckets
                .iter()
                .flat_map(|bucket| bucket.model_usage.iter())
        )
        .all(|row| row.account_identifier_hash.is_none()));
    assert_ne!(items[0].snapshot_fingerprint, unique_fingerprint);

    let partially_identified = BTreeMap::from([(
        "claude-account-1".to_string(),
        vec![
            crate::claude_local_otel::ClaudeLocalOtelEvidence {
                account_identity_checked: true,
                account_identifier_hash: Some("a".repeat(64).into()),
                ..Default::default()
            },
            crate::claude_local_otel::ClaudeLocalOtelEvidence {
                account_identity_checked: true,
                ..Default::default()
            },
        ],
    )]);
    apply_claude_effort_evidence(&mut items, &unique);
    apply_claude_effort_evidence(&mut items, &partially_identified);
    assert!(items[0]
        .model_usage
        .iter()
        .chain(
            items[0]
                .usage_buckets
                .iter()
                .flat_map(|bucket| bucket.model_usage.iter())
        )
        .all(|row| row.account_identifier_hash.is_none()));

    apply_claude_effort_evidence(&mut items, &unique);
    let unidentified = BTreeMap::from([(
        "claude-account-1".to_string(),
        vec![crate::claude_local_otel::ClaudeLocalOtelEvidence {
            account_identity_checked: true,
            ..Default::default()
        }],
    )]);
    apply_claude_effort_evidence(&mut items, &unidentified);
    assert!(items[0]
        .model_usage
        .iter()
        .chain(
            items[0]
                .usage_buckets
                .iter()
                .flat_map(|bucket| bucket.model_usage.iter())
        )
        .all(|row| row.account_identifier_hash.is_none()));

    let mixed_legacy_and_current = BTreeMap::from([(
        "claude-account-1".to_string(),
        vec![
            crate::claude_local_otel::ClaudeLocalOtelEvidence::default(),
            crate::claude_local_otel::ClaudeLocalOtelEvidence {
                account_identity_checked: true,
                account_identifier_hash: Some("a".repeat(64).into()),
                ..Default::default()
            },
        ],
    )]);
    apply_claude_effort_evidence(&mut items, &mixed_legacy_and_current);
    assert!(items[0]
        .model_usage
        .iter()
        .chain(
            items[0]
                .usage_buckets
                .iter()
                .flat_map(|bucket| bucket.model_usage.iter())
        )
        .all(|row| row.account_identifier_hash.is_none()));

    let incomplete_current = BTreeMap::from([(
        "claude-account-1".to_string(),
        vec![crate::claude_local_otel::ClaudeLocalOtelEvidence {
            account_identity_checked: true,
            account_identifier_hash: Some("a".repeat(64).into()),
            request_count: 1,
            ..Default::default()
        }],
    )]);
    apply_claude_effort_evidence(&mut items, &incomplete_current);
    assert!(items[0]
        .model_usage
        .iter()
        .chain(
            items[0]
                .usage_buckets
                .iter()
                .flat_map(|bucket| bucket.model_usage.iter())
        )
        .all(|row| row.account_identifier_hash.is_none()));
    let _ = fs::remove_file(path);
}

#[test]
fn claude_account_hash_uses_exact_request_ids_when_auxiliary_requests_share_session() {
    let path = temp_file("claude-account-request-id-coverage");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-08-06T00:00:00Z\",\"type\":\"assistant\",\"sessionId\":\"claude-request-id-1\",\"requestId\":\"req_usage_1\",\"message\":{\"id\":\"msg_1\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":10,\"output_tokens\":2}}}\n",
            "{\"timestamp\":\"2026-08-06T00:01:00Z\",\"type\":\"assistant\",\"sessionId\":\"claude-request-id-1\",\"requestId\":\"req_usage_2\",\"message\":{\"id\":\"msg_2\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":20,\"output_tokens\":3}}}\n"
        ),
    )
    .expect("write fixture");
    let parsed = parse_claude_code_jsonl_file(&path, "2026-08-06T00:02:00Z", "fp".to_string())
        .expect("parse");
    assert_eq!(
        parsed[0].claude_usage_request_ids,
        BTreeSet::from(["req_usage_1".to_string(), "req_usage_2".to_string()])
    );
    assert!(serde_json::to_value(&parsed[0])
        .expect("serialize snapshot")
        .get("claude_usage_request_ids")
        .is_none());
    let account_hash = "a".repeat(64);
    let row = |request_id: &str, input_tokens, output_tokens| {
        crate::claude_local_otel::ClaudeLocalOtelEvidence {
            fingerprint: request_id.to_string(),
            session_id: "claude-request-id-1".into(),
            request_id: request_id.to_string(),
            model: "claude-opus-4-8".into(),
            input_tokens,
            output_tokens,
            request_count: 1,
            account_identity_checked: true,
            account_identifier_hash: Some(account_hash.clone().into()),
            ..Default::default()
        }
    };
    let with_prompt_suggestion = BTreeMap::from([(
        "claude-request-id-1".to_string(),
        vec![
            row("req_usage_1", 10, 2),
            row("req_usage_2", 20, 3),
            // Claude Code prompt suggestions use the same root session id
            // but are absent from the billed usage transcript. Their
            // totals intentionally make aggregate coverage impossible.
            row("req_prompt_suggestion", 50_000, 1_000),
        ],
    )]);
    let mut items = parsed.clone();
    apply_claude_effort_evidence(&mut items, &with_prompt_suggestion);
    assert!(items[0]
        .model_usage
        .iter()
        .all(|row| row.account_identifier_hash.as_deref() == Some(account_hash.as_str())));
    assert_eq!(items[0].claude_account_withheld_reason, None);

    // Negative control: one missing billed request must remain unknown even
    // though the sidecar's other rows all name one account. If the new
    // request-id coverage were decorative/always-true, this would fail.
    let incomplete = BTreeMap::from([(
        "claude-request-id-1".to_string(),
        vec![
            row("req_usage_1", 10, 2),
            row("req_prompt_suggestion", 50_000, 1_000),
        ],
    )]);
    let mut incomplete_items = parsed.clone();
    apply_claude_effort_evidence(&mut incomplete_items, &incomplete);
    assert!(incomplete_items[0]
        .model_usage
        .iter()
        .all(|row| row.account_identifier_hash.is_none()));
    assert_eq!(
        incomplete_items[0].claude_account_withheld_reason,
        Some(CLAUDE_ACCOUNT_WITHHELD_INCOMPLETE_REQUEST_EVIDENCE)
    );
    assert!(serde_json::to_value(&incomplete_items[0])
        .expect("serialize snapshot")
        .get("claude_account_withheld_reason")
        .is_none());

    let mut conflicting_rows = with_prompt_suggestion["claude-request-id-1"].clone();
    conflicting_rows[2].account_identifier_hash = Some("b".repeat(64).into());
    let conflicting = BTreeMap::from([("claude-request-id-1".to_string(), conflicting_rows)]);
    let mut conflicting_items = parsed.clone();
    apply_claude_effort_evidence(&mut conflicting_items, &conflicting);
    assert!(conflicting_items[0]
        .model_usage
        .iter()
        .all(|row| row.account_identifier_hash.is_none()));
    // The second account is only on an auxiliary request outside this
    // entity's billed request ids: withheld, but not "multiple accounts".
    assert_eq!(conflicting_items[0].claude_account_withheld_reason, None);

    let mut owned_mix_rows = with_prompt_suggestion["claude-request-id-1"].clone();
    owned_mix_rows[1].account_identifier_hash = Some("b".repeat(64).into());
    let owned_mix = BTreeMap::from([("claude-request-id-1".to_string(), owned_mix_rows)]);
    let mut owned_mix_items = parsed;
    apply_claude_effort_evidence(&mut owned_mix_items, &owned_mix);
    assert!(owned_mix_items[0]
        .model_usage
        .iter()
        .all(|row| row.account_identifier_hash.is_none()));
    assert_eq!(
        owned_mix_items[0].claude_account_withheld_reason,
        Some(CLAUDE_ACCOUNT_WITHHELD_MULTIPLE_ACCOUNTS)
    );
    let _ = fs::remove_file(path);
}

fn claude_account_family_fixture(ordinary_money: bool) -> (PathBuf, String, Vec<SnapshotItem>) {
    let root = crate::test_scratch::private_dir("claude-account-family");
    let parent = "1338a80a-f36e-4cbc-a5bb-50fc66430ba5".to_string();
    let parent_path = root.join(format!("{parent}.jsonl"));
    fs::write(
        &parent_path,
        concat!(
            "{\"timestamp\":\"2026-08-02T07:00:00Z\",\"type\":\"assistant\",\"sessionId\":\"1338a80a-f36e-4cbc-a5bb-50fc66430ba5\",\"requestId\":\"req_1\",\"message\":{\"model\":\"claude-haiku-4-5\",\"usage\":{\"input_tokens\":10,\"output_tokens\":10}}}\n",
            "{\"timestamp\":\"2026-08-02T07:00:01Z\",\"type\":\"assistant\",\"sessionId\":\"1338a80a-f36e-4cbc-a5bb-50fc66430ba5\",\"requestId\":\"req_2\",\"message\":{\"model\":\"claude-haiku-4-5\",\"usage\":{\"input_tokens\":10,\"output_tokens\":10}}}\n",
            "{\"timestamp\":\"2026-08-02T07:00:02Z\",\"type\":\"assistant\",\"sessionId\":\"1338a80a-f36e-4cbc-a5bb-50fc66430ba5\",\"requestId\":\"req_3\",\"message\":{\"model\":\"claude-haiku-4-5\",\"usage\":{\"input_tokens\":10,\"output_tokens\":10}}}\n",
            "{\"timestamp\":\"2026-08-02T07:00:03Z\",\"type\":\"assistant\",\"sessionId\":\"1338a80a-f36e-4cbc-a5bb-50fc66430ba5\",\"requestId\":\"req_4\",\"message\":{\"model\":\"claude-haiku-4-5\",\"usage\":{\"input_tokens\":10,\"output_tokens\":10}}}\n"
        ),
    )
    .expect("write parent fixture");
    let child_dir = root.join(&parent).join("subagents");
    fs::create_dir_all(&child_dir).expect("create child dir");
    let child_path = child_dir.join("agent-a4d1585d310070d0f.jsonl");
    fs::write(
        &child_path,
        "{\"timestamp\":\"2026-08-02T07:00:04Z\",\"type\":\"assistant\",\"sessionId\":\"1338a80a-f36e-4cbc-a5bb-50fc66430ba5\",\"agentId\":\"a4d1585d310070d0f\",\"isSidechain\":true,\"requestId\":\"req_5\",\"message\":{\"model\":\"claude-haiku-4-5\",\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n",
    )
    .expect("write child fixture");
    let parse = if ordinary_money {
        crate::snapshots::e2_pipeline_scan_fixture::parse_ordinary
    } else {
        parse_claude_code_jsonl_file
    };
    let mut items = parse(
        &parent_path,
        "2026-08-02T07:01:00Z",
        "parent-fp".to_string(),
    )
    .expect("parse parent");
    items.extend(
        parse(&child_path, "2026-08-02T07:01:00Z", "child-fp".to_string()).expect("parse child"),
    );
    assert_eq!(items.iter().map(|item| item.request_count).sum::<u64>(), 5);
    assert!(items[1]
        .attribution_facts
        .iter()
        .any(|fact| { fact.field == "parent_session_ref" && fact.value == parent }));
    (root, parent, items)
}

fn claude_account_family_evidence(
    parent: &str,
    hashes: &[String],
) -> BTreeMap<String, Vec<crate::claude_local_otel::ClaudeLocalOtelEvidence>> {
    let rows = hashes
        .iter()
        .enumerate()
        .map(
            |(index, hash)| crate::claude_local_otel::ClaudeLocalOtelEvidence {
                fingerprint: format!("family-{index}"),
                session_id: parent.into(),
                request_id: format!("req_{}", index + 1),
                observed_at: format!("2026-08-02T07:00:0{index}Z"),
                model: "claude-haiku-4-5".into(),
                // Deliberately differ from transcript token accounting. The
                // family fallback is proven by one checked row per request.
                output_tokens: 11,
                request_count: 1,
                account_identity_checked: true,
                account_identifier_hash: Some(hash.clone().into()),
                ..Default::default()
            },
        )
        .collect();
    BTreeMap::from([(parent.to_string(), rows)])
}

pub(super) fn complete_api_row(
    parent: &str,
    request_id: &str,
    sequence: u64,
    input_tokens: u64,
    output_tokens: u64,
    cache_creation_tokens: u64,
) -> crate::claude_local_otel::ClaudeLocalOtelEvidence {
    let mut row = crate::claude_local_otel::ClaudeLocalOtelEvidence {
        capture_revision: "claude_api_request:v2".into(),
        session_id: parent.into(),
        request_id: request_id.to_string(),
        client_request_id: format!("client-{request_id}"),
        observed_at: format!("2026-08-02T07:00:{sequence:02}Z"),
        model: "claude-haiku-4-5".into(),
        effort: "high".into(),
        query_source: "user".into(),
        speed: "fast".into(),
        cost_usd_micros: Some(100),
        event_sequence: Some(sequence),
        app_version: "2.1.226".into(),
        input_tokens,
        output_tokens,
        cache_creation_tokens,
        request_count: 1,
        account_identity_checked: true,
        account_identifier_hash: Some("a".repeat(64).into()),
        ..Default::default()
    };
    let bytes = serde_json::to_vec(&row).expect("serialize API evidence");
    row.fingerprint = format!("sha256:{:x}", Sha256::digest(bytes));
    row
}

pub(super) fn complete_trace_row(
    parent: &str,
    request_id: &str,
    agent_id: &str,
) -> crate::claude_local_otel::ClaudeTraceOwnershipEvidence {
    let mut row = crate::claude_local_otel::ClaudeTraceOwnershipEvidence {
        capture_revision: "claude_llm_request_ownership:v1".into(),
        session_id: parent.into(),
        request_id: request_id.to_string(),
        client_request_id: format!("client-{request_id}"),
        agent_id: agent_id.to_string(),
        observed_at: "2026-08-02T07:00:30Z".to_string(),
        ..Default::default()
    };
    let bytes = serde_json::to_vec(&row).expect("serialize trace evidence");
    row.fingerprint = format!("sha256:{:x}", Sha256::digest(bytes));
    row
}

fn cache_split_fixture() -> (PathBuf, String, Vec<SnapshotItem>) {
    let root = temp_dir("claude-cache-split");
    let parent = "1338a80a-f36e-4cbc-a5bb-50fc66430ba5".to_string();
    let path = root.join(format!("{parent}.jsonl"));
    let record = json!({
        "timestamp": "2026-08-02T07:00:01Z", "type": "assistant",
        "sessionId": parent, "requestId": "req_cache_split",
        "message": {"id": "msg_cache_split", "model": "claude-haiku-4-5",
            "usage": {"input_tokens": 10, "output_tokens": 10,
                "cache_creation_input_tokens": 2014,
                "cache_creation": {"ephemeral_5m_input_tokens": 2014,
                    "ephemeral_1h_input_tokens": 0}}}
    });
    fs::write(&path, format!("{record}\n")).unwrap();
    let items =
        parse_claude_code_jsonl_file(&path, "2026-08-02T07:01:00Z", "cache-split-fp".to_string())
            .unwrap();
    assert_eq!(items.len(), 1);
    (root, parent, items)
}

fn cache_split_api_row(
    parent: &str,
    split: bool,
) -> crate::claude_local_otel::ClaudeLocalOtelEvidence {
    let mut row = complete_api_row(parent, "req_cache_split", 1, 10, 10, 2014);
    if split {
        row.cache_creation_5m_tokens = 2014;
        row.app_version = "2.1.300".into();
    }
    row.fingerprint.clear();
    row.fingerprint = format!(
        "sha256:{:x}",
        Sha256::digest(serde_json::to_vec(&row).unwrap())
    );
    row
}

#[test]
fn claude_cache_split_rebuild_telemetry_only_does_not_double_count() {
    let (root, parent, items) = cache_split_fixture();
    for split in [false, true] {
        let mut item = items[0].clone();
        let owned = cache_split_api_row(&parent, false);
        let mut auxiliary = cache_split_api_row(&parent, split);
        auxiliary.request_id = "req_auxiliary".to_string();
        assert!(rebuild_claude_reported_usage(
            &mut item,
            &[owned, auxiliary],
            &BTreeSet::new(),
            None
        ));
        assert_eq!(
            item.cache_creation_5m_tokens,
            if split { 4028 } else { 2014 }
        );
        assert_eq!(item.cache_creation_1h_tokens, 0);
        assert_eq!(item.unattributed_total_tokens, if split { 0 } else { 2014 });
        assert_eq!(item.request_count, 2);
        validate_snapshot_item(0, &item).unwrap();
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn claude_cache_split_inconsistent_row_fails_closed() {
    let (root, parent, items) = cache_split_fixture();
    let mut row = cache_split_api_row(&parent, true);
    row.cache_creation_tokens = 1000;
    // Make the old additive result equal the transcript to catch silent
    // acceptance of inconsistent telemetry at every decision boundary.
    row.cache_creation_5m_tokens = 1014;
    let occurrence = ClaudeTranscriptUsageOccurrenceWitness::from(
        items[0]
            .claude_usage_occurrences
            .get("req_cache_split")
            .unwrap(),
    );
    let rejections_before = claude_api_cache_creation_rejection_count();
    assert!(!claude_api_matches_transcript_occurrence(&row, &occurrence));
    assert_eq!(
        claude_api_cache_creation_rejection_count(),
        rejections_before + 1
    );
    assert!(!claude_account_evidence_covers_snapshot(&items[0], &[&row]));
    let mut item = items[0].clone();
    let before = serde_json::to_vec(&item).unwrap();
    assert!(!rebuild_claude_reported_usage(
        &mut item,
        &[row.clone()],
        &BTreeSet::new(),
        None
    ));
    assert_eq!(serde_json::to_vec(&item).unwrap(), before);
    row.request_id = "req_auxiliary".to_string();
    assert!(!rebuild_claude_reported_usage(
        &mut item,
        &[cache_split_api_row(&parent, false), row],
        &BTreeSet::new(),
        None
    ));
    assert_eq!(serde_json::to_vec(&item).unwrap(), before);
    fs::remove_dir_all(root).unwrap();
}

/// One request, executor 10 in / 10 out, with or without a 3-input advisor
/// iteration on another model, parsed from disk.
fn advisor_rebuild_fixture(advisor: bool) -> (PathBuf, String, SnapshotItem) {
    let root = temp_dir("claude-advisor-rebuild");
    let parent = "2448b91b-f36e-4cbc-a5bb-50fc66430ba6".to_string();
    let path = root.join(format!("{parent}.jsonl"));
    let mut usage = json!({"input_tokens": 10, "output_tokens": 10});
    if advisor {
        usage["iterations"] = json!([
            {"type": "message", "input_tokens": 10, "output_tokens": 10},
            {"type": "advisor_message", "model": "claude-opus-4-8",
                "input_tokens": 3, "output_tokens": 0}
        ]);
    }
    let record = json!({
        "timestamp": "2026-08-02T07:00:01Z", "type": "assistant",
        "sessionId": parent, "requestId": "req_advisor_rebuild",
        "message": {"id": "msg_advisor_rebuild", "model": "claude-haiku-4-5",
            "usage": usage}
    });
    fs::write(&path, format!("{record}\n")).unwrap();
    let mut items = parse_claude_code_jsonl_file(
        &path,
        "2026-08-02T07:01:00Z",
        "advisor-rebuild-fp".to_string(),
    )
    .unwrap();
    assert_eq!(items.len(), 1);
    (root, parent, items.remove(0))
}

/// [money] The older reported-usage rebuild. A reported cost is the whole
/// request's, so with an advisor iteration the rebuilt row carries 13 input,
/// 1 request and the reported 7 micros. With no reported cost the rebuild
/// refuses and the transcript rows (the advisor part under its own model)
/// stay byte-identical. An executor-only request with no cost still rebuilds.
#[test]
fn claude_advisor_reported_rebuild_takes_the_whole_request() {
    for (advisor, cost) in [(true, Some(7)), (true, None), (false, None)] {
        let (root, parent, mut item) = advisor_rebuild_fixture(advisor);
        let mut row = complete_api_row(&parent, "req_advisor_rebuild", 1, 10, 10, 0);
        row.cost_usd_micros = cost;
        row.fingerprint.clear();
        row.fingerprint = format!(
            "sha256:{:x}",
            Sha256::digest(serde_json::to_vec(&row).unwrap())
        );
        let before = serde_json::to_vec(&item).unwrap();
        let rebuilt = rebuild_claude_reported_usage(&mut item, &[row], &BTreeSet::new(), None);
        if advisor && cost.is_none() {
            assert!(!rebuilt);
            assert_eq!(serde_json::to_vec(&item).unwrap(), before);
            assert!(item
                .model_usage
                .iter()
                .any(|usage| usage.model == "claude-opus-4-8" && usage.input_tokens == 3));
        } else {
            assert!(rebuilt, "advisor={advisor}");
            let input = 10 + 3 * u64::from(advisor);
            assert_eq!((item.input_tokens, item.request_count), (input, 1));
            assert_eq!(item.model_usage.len(), 1);
            assert_eq!(item.model_usage[0].input_tokens, input);
            if cost.is_some() {
                let usd: f64 = item
                    .cost
                    .as_ref()
                    .and_then(|cost| cost.total_cost_usd.as_deref())
                    .unwrap()
                    .parse()
                    .unwrap();
                assert_eq!((usd * 1_000_000.0).round() as u64, 7);
            }
            validate_snapshot_item(0, &item).unwrap();
        }
        fs::remove_dir_all(root).unwrap();
    }
}

/// [money] The stored family witness an older build left, seeded from the
/// executor-only prefix of one request; a later cold parse finds the same
/// request with a 3-input advisor iteration. The witness fingerprints the
/// executor counters and the request set, so it still matches. Priced, the
/// v1 rebuild takes the whole request: 13 input, 1 request, 7 micros.
/// Costless, the rebuild refuses and the native money rows stay
/// byte-identical. The prefix reaches v1 in both arms (control).
#[test]
fn claude_advisor_stored_witness_rebuild_takes_the_whole_request_or_refuses() {
    const V1: &str = "session_exclusive_reported_usage:v1";
    const REQUEST: &str = "req_advisor_witness";
    for cost in [Some(7), None] {
        let dir = temp_dir("claude-advisor-witness");
        let root = "3558c02c-f36e-4cbc-a5bb-50fc66430ba7".to_string();
        let path = dir.join(format!("{root}.jsonl"));
        let write = |advisor: bool| {
            let mut usage = json!({"input_tokens": 10, "output_tokens": 10});
            if advisor {
                usage["iterations"] = json!([
                    {"type": "message", "input_tokens": 10, "output_tokens": 10},
                    {"type": "advisor_message", "model": "claude-opus-4-8",
                        "input_tokens": 3, "output_tokens": 0}
                ]);
            }
            let record = json!({
                "timestamp": "2026-08-02T07:00:01Z", "type": "assistant",
                "sessionId": root, "requestId": REQUEST,
                "message": {"id": "msg_advisor_witness", "model": "claude-haiku-4-5",
                    "usage": usage}
            });
            fs::write(&path, format!("{record}\n")).unwrap();
        };
        let parse = || {
            crate::snapshots::e2_pipeline_scan_fixture::parse_ordinary(
                &path,
                "2026-08-02T07:01:00Z",
                "advisor-witness".into(),
            )
            .unwrap()
            .remove(0)
        };
        let mut row = complete_api_row(&root, REQUEST, 1, 10, 10, 0);
        row.cost_usd_micros = cost;
        row.fingerprint.clear();
        row.fingerprint = format!(
            "sha256:{:x}",
            Sha256::digest(serde_json::to_vec(&row).unwrap())
        );
        let api = crate::claude_local_otel::ClaudeLocalOtelLoadReport {
            evidence: BTreeMap::from([(root.clone(), vec![row])]),
            ..Default::default()
        };
        let trace = crate::claude_local_otel::ClaudeTraceOwnershipLoadReport {
            evidence: BTreeMap::from([(
                root.clone(),
                vec![complete_trace_row(&root, REQUEST, "")],
            )]),
            ..Default::default()
        };
        write(false);
        let prefix = parse();
        assert!(prefix.claude_money.is_none(), "ordinary money");
        let mut index = ScanIndex::default();
        index
            .files
            .insert(local_index_key(&path), manifest_index_entry(None));
        assert!(index.install_stored_claude_family_witness_for_test(
            &root,
            [&prefix],
            &api,
            &trace
        ));
        let mut control = vec![prefix];
        apply_claude_reported_usage_with_index(&mut control, &api, &trace, &mut index.clone());
        assert_eq!(
            control[0].usage_accounting_contract.as_deref(),
            Some(V1),
            "cost={cost:?}: the prefix reaches v1"
        );
        assert_eq!((control[0].input_tokens, control[0].request_count), (10, 1));
        write(true);
        let advised = parse();
        assert!(advised
            .model_usage
            .iter()
            .any(|usage| usage.model == "claude-opus-4-8" && usage.input_tokens == 3));
        let native = |item: &SnapshotItem| {
            serde_json::to_value((
                &item.model_usage,
                &item.usage_buckets,
                item.input_tokens,
                item.request_count,
                &item.cost,
            ))
            .unwrap()
        };
        let before = native(&advised);
        let mut page = vec![advised];
        apply_claude_reported_usage_with_index(&mut page, &api, &trace, &mut index);
        if cost.is_some() {
            assert_eq!(page[0].usage_accounting_contract.as_deref(), Some(V1));
            assert_eq!((page[0].input_tokens, page[0].request_count), (13, 1));
            let usd: f64 = page[0]
                .cost
                .as_ref()
                .and_then(|cost| cost.total_cost_usd.as_deref())
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!((usd * 1_000_000.0).round() as u64, 7);
        } else {
            assert_ne!(page[0].usage_accounting_contract.as_deref(), Some(V1));
            assert_eq!(native(&page[0]), before, "native money rows unchanged");
        }
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn claude_invalid_family_can_hide_copy_from_provider_owned_session() {
    // Legacy reported-usage body/authority assertions; `e2` emits request-owned grains.

    let (root, parent, mut items) = claude_account_family_fixture(true);
    let hidden_copy_id = "2338a80a-f36e-4cbc-a5bb-50fc66430ba5";
    let hidden_copy_path = root.join(format!("{hidden_copy_id}.jsonl"));
    fs::write(
        &hidden_copy_path,
        format!(
            "{{\"timestamp\":\"2026-08-02T07:00:05Z\",\"type\":\"assistant\",\"sessionId\":\"{hidden_copy_id}\",\"requestId\":\"req_5\",\"message\":{{\"model\":\"claude-haiku-4-5\",\"usage\":{{\"input_tokens\":10,\"output_tokens\":1}}}}}}\n"
        ),
    )
    .expect("write hidden-copy fixture");
    let mut hidden_copy = crate::snapshots::e2_pipeline_scan_fixture::parse_ordinary(
        &hidden_copy_path,
        "2026-08-02T07:01:00Z",
        "hidden-copy-fp".to_string(),
    )
    .expect("parse hidden-copy family")
    .remove(0);
    assert_eq!(hidden_copy.claude_usage_request_ids.len(), 1);
    assert!(hidden_copy.claude_usage_request_ids.contains("req_5"));

    // Model a copy that keeps the copied req_5's request identity but no
    // occurrence. The file birth rule still keeps the provider-owned
    // child's own scalars and withholds the copy's.
    hidden_copy.claude_usage_occurrences.clear();
    items.push(hidden_copy);

    let child_agent = "a4d1585d310070d0f";
    let mut api_rows = (1..=4)
        .map(|index| complete_api_row(&parent, &format!("req_{index}"), index, 10, 10, 0))
        .collect::<Vec<_>>();
    api_rows.push(complete_api_row(&parent, "req_5", 5, 10, 1, 0));
    let mut trace_rows = (1..=4)
        .map(|index| complete_trace_row(&parent, &format!("req_{index}"), ""))
        .collect::<Vec<_>>();
    trace_rows.push(complete_trace_row(&parent, "req_5", child_agent));
    let api_report = crate::claude_local_otel::ClaudeLocalOtelLoadReport {
        evidence: BTreeMap::from([(parent.clone(), api_rows)]),
        health: Default::default(),
    };
    let trace_report = crate::claude_local_otel::ClaudeTraceOwnershipLoadReport {
        evidence: BTreeMap::from([(parent.clone(), trace_rows)]),
        ..Default::default()
    };
    let mut index =
        crate::snapshots::e2_pipeline_scan_fixture::ordinary_index(ScanIndex::default());
    index.files.insert(
        local_index_key(&root.join(format!("{parent}.jsonl"))),
        manifest_index_entry(None),
    );
    index.files.insert(
        local_index_key(
            &root
                .join(&parent)
                .join("subagents")
                .join(format!("agent-{child_agent}.jsonl")),
        ),
        manifest_index_entry(None),
    );
    index.files.insert(
        local_index_key(&hidden_copy_path),
        manifest_index_entry(None),
    );
    // A subagent file is exempt from the birth rule and keeps its own
    // full session-start split.
    let expected_child_start = items[1].session_start.clone();

    let disposition =
        apply_claude_reported_usage_with_index(&mut items, &api_report, &trace_report, &mut index);

    let child = &items[1];
    assert_eq!(
        child.claude_file_birth_verdict(),
        Some(ClaudeFileBirthVerdict::Admitted)
    );
    // The hidden family is the copier: telemetry assigns req_5 to the
    // child's own root, so the file birth rule keeps the child's scalars.
    assert_eq!(
        disposition.posture_admission(&child.source_session_id),
        Some("file_birth_rule")
    );
    assert_eq!(
        (
            child.first_turn_context_tokens,
            child.peak_context_fill_tokens,
            child.last_turn_context_tokens,
            child.compaction_count,
        ),
        (Some(10), Some(10), Some(10), Some(0))
    );
    assert_eq!(child.session_start, expected_child_start);
    // The Admitted child ships its own request's cache rows; the invalid
    // family census is no longer read for them.
    assert!(child
        .cache_observations
        .as_ref()
        .is_some_and(|cache| cache.coverage == "complete" && cache.operations.is_empty()));
    let hidden_copy = &items[2];
    assert_eq!(hidden_copy.usage_accounting_contract, None);
    // Every record predates the copy's file birth: nothing is its own.
    assert_eq!(
        disposition.posture_admission(hidden_copy_id),
        Some("withheld_all_copied")
    );
    assert_eq!(
        (
            hidden_copy.first_turn_context_tokens,
            hidden_copy.peak_context_fill_tokens,
            hidden_copy.last_turn_context_tokens,
            hidden_copy.compaction_count,
        ),
        (None, None, None, None)
    );

    let _ = fs::remove_dir_all(root);
}

fn d1_subagent_account_specimen(
    item: &mut SnapshotItem,
    api: &[crate::claude_local_otel::ClaudeLocalOtelEvidence],
    trace: &[crate::claude_local_otel::ClaudeTraceOwnershipEvidence],
) -> bool {
    let root = claude_snapshot_family_root(item);
    let api_report = crate::claude_local_otel::ClaudeLocalOtelLoadReport {
        evidence: BTreeMap::from([(root.clone(), api.to_vec())]),
        ..Default::default()
    };
    let trace_report = crate::claude_local_otel::ClaudeTraceOwnershipLoadReport {
        evidence: BTreeMap::from([(root, trace.to_vec())]),
        ..Default::default()
    };
    claude_request_accounts::apply(std::slice::from_mut(item), &api_report, &trace_report).coverage
        == [claude_request_accounts::Coverage::Complete]
}

#[test]
fn claude_subagent_coverage_lifecycle_and_shapes() {
    // Legacy session-account wire shape; `e2` emits request-owned account partitions.

    let (dir, root, items) = claude_account_family_fixture(true);
    // Positive request evidence needs no parent transcript or family census.
    fs::remove_file(dir.join(format!("{root}.jsonl"))).unwrap();
    let mut child = items[1].clone();
    let api = vec![complete_api_row(&root, "req_5", 5, 10, 1, 0)];
    let trace = vec![complete_trace_row(&root, "req_5", "a4d1585d310070d0f")];
    assert!(d1_subagent_account_specimen(&mut child, &api, &trace));
    let accepted = serde_json::to_value(&child).unwrap();
    assert!(d1_subagent_account_specimen(&mut child, &api, &trace));
    assert_eq!(
        serde_json::to_value(&child).unwrap(),
        accepted,
        "identical proof is an exact no-op"
    );
    // Losing coverage withdraws the qualifier without erasing any proved row.
    let known = exact_session_account_hash(&child).unwrap().to_string();
    assert!(!d1_subagent_account_specimen(&mut child, &[], &[]));
    assert_eq!(child.provenance.collector, claude_request_accounts::UNKNOWN);
    assert_ne!(
        child.snapshot_fingerprint,
        accepted["snapshot_fingerprint"].as_str().unwrap(),
        "proof withdrawal cannot be suppressed as a semantic no-op"
    );
    assert_eq!(
        exact_session_account_hash(&child).as_deref(),
        Some(known.as_str())
    );
    assert!(d1_subagent_account_specimen(&mut child, &api, &trace));
    assert_eq!(
        serde_json::to_value(&child).unwrap(),
        accepted,
        "later proof restores the exact body"
    );

    let path = dir.join(&root).join("subagents/agent-nested.jsonl");
    fs::write(&path, format!("{{\"timestamp\":\"2026-08-02T07:00:04Z\",\"type\":\"assistant\",\"sessionId\":\"{root}\",\"agentId\":\"nested\",\"parentAgentId\":\"a4d1585d310070d0f\",\"isSidechain\":true,\"requestId\":\"req_nested\",\"message\":{{\"model\":\"claude-haiku-4-5\",\"usage\":{{\"input_tokens\":10,\"output_tokens\":1}}}}}}\n")).unwrap();
    fs::write(
        path.with_extension("meta.json"),
        r#"{"agentType":"Explore","spawnDepth":2,"parentAgentId":"a4d1585d310070d0f"}"#,
    )
    .unwrap();
    let mut nested = crate::snapshots::e2_pipeline_scan_fixture::parse_ordinary(
        &path,
        "2026-08-02T07:01:00Z",
        "d".repeat(64),
    )
    .unwrap()
    .remove(0);
    assert!(nested
        .attribution_facts
        .iter()
        .any(|fact| fact.field == "parent_session_ref" && fact.value != root));
    let nested_api = vec![complete_api_row(&root, "req_nested", 6, 10, 1, 0)];
    let nested_trace = vec![complete_trace_row(&root, "req_nested", "nested")];
    assert!(d1_subagent_account_specimen(
        &mut nested,
        &nested_api,
        &nested_trace
    ));

    for disposition in ["missing", "conflict", "complete"] {
        let mut item = items[1].clone();
        item.session_account_evidence = Some(SessionAccountEvidence {
            provider: "anthropic",
            account_identifier_hash: (disposition == "complete").then(|| "b".repeat(64)),
            provider_workspace_hash: (disposition == "complete").then(|| "c".repeat(64)),
            identity_hash_scheme: "provider-sha256:v1",
            evidence_source: "claude_desktop_original:v1",
            identity_disposition: Some(disposition),
            source_created_at: Some("2026-08-02T06:00:00Z".into()),
        });
        let original = item.session_account_evidence.clone();
        assert!(d1_subagent_account_specimen(&mut item, &api, &trace));
        assert_eq!(
            item.session_account_evidence, original,
            "request proof never rewrites creator evidence"
        );
    }
    // Already evaluated legacy/home hashes alone never qualify.
    let mut legacy = items[1].clone();
    set_session_account_hash(&mut legacy, Some(&known));
    assert!(!d1_subagent_account_specimen(&mut legacy, &[], &[]));
    assert_eq!(
        exact_session_account_hash(&legacy).as_deref(),
        Some(known.as_str())
    );
    let mut unknown_root = items[0].clone();
    let original = serde_json::to_value(&unknown_root).unwrap();
    assert_eq!(
        claude_request_accounts::apply(
            std::slice::from_mut(&mut unknown_root),
            &Default::default(),
            &Default::default()
        )
        .coverage,
        [claude_request_accounts::Coverage::MissingRequests]
    );
    assert_eq!(
        unknown_root.provenance.collector,
        claude_request_accounts::UNKNOWN
    );
    for field in [
        "request_count",
        "model_usage",
        "usage_buckets",
        "cost",
        "session_account_evidence",
    ] {
        assert_eq!(
            serde_json::to_value(&unknown_root).unwrap()[field],
            original[field]
        );
    }

    // Own-request qualification inside a mixed-account root: the parent's
    // requests and an auxiliary row carry other logins, yet only the
    // child's own request decides its account. The legacy effort fold
    // stamps nothing and binds no family witness.
    {
        let child = items[1].clone();
        let make_api = |request: &str, seq: u64, account: &str| {
            let mut row = complete_api_row(&root, request, seq, 10, 1, 0);
            row.account_identifier_hash = Some(account.into());
            row.fingerprint.clear();
            row.fingerprint = format!(
                "sha256:{:x}",
                Sha256::digest(serde_json::to_vec(&row).unwrap())
            );
            row
        };
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let c = "c".repeat(64);
        let api = vec![
            make_api("req_1", 1, &a),
            make_api("req_2", 2, &a),
            make_api("req_3", 3, &a),
            make_api("req_4", 4, &a),
            make_api("req_5", 5, &b),
            make_api("aux", 6, &c),
        ];
        let trace = vec![complete_trace_row(&root, "req_5", "a4d1585d310070d0f")];
        let evidence = BTreeMap::from([(root.clone(), api.clone())]);
        let mut current = vec![child.clone()];
        let index =
            crate::snapshots::e2_pipeline_scan_fixture::ordinary_index(ScanIndex::default());
        apply_claude_effort_evidence_with_index(&mut current, &evidence, &index);
        assert!(current[0]
            .model_usage
            .iter()
            .all(|r| r.account_identifier_hash.is_none()));
        let mut before = child.clone();
        before.source_file_fingerprint = Some("c".repeat(64));
        for row in before.model_usage.iter_mut().chain(
            before
                .usage_buckets
                .iter_mut()
                .flat_map(|b| b.model_usage.iter_mut()),
        ) {
            row.cost_usd = Some("2.00".into());
        }
        before.cost = Some(SnapshotCost {
            total_cost_usd: Some("2.00".into()),
            input_cost_usd: None,
            output_cost_usd: None,
            cache_read_cost_usd: None,
            cache_creation_cost_usd: None,
            evidence_source: "synthetic_reported".into(),
        });
        before.session_account_evidence = Some(SessionAccountEvidence {
            provider: "anthropic",
            account_identifier_hash: None,
            provider_workspace_hash: None,
            identity_hash_scheme: "provider-sha256:v1",
            evidence_source: "claude_desktop_original:v1",
            identity_disposition: Some("missing"),
            source_created_at: None,
        });
        before.snapshot_fingerprint = snapshot_fingerprint(SnapshotSource::ClaudeCode, &before);
        let before_wire = serde_json::to_value(&before).unwrap();
        let mut after = before.clone();

        assert!(d1_subagent_account_specimen(&mut after, &api, &trace));
        assert!(after
            .model_usage
            .iter()
            .chain(
                after
                    .usage_buckets
                    .iter()
                    .flat_map(|b| b.model_usage.iter())
            )
            .all(|r| r.account_identifier_hash.as_deref() == Some(b.as_str())));
        let mut comparison = after.clone();
        set_session_account_hash(&mut comparison, None);
        comparison.snapshot_fingerprint = before.snapshot_fingerprint.clone();
        comparison.provenance.collector = before.provenance.collector.clone();
        assert_eq!(
            serde_json::to_value(&comparison).unwrap(),
            before_wire,
            "identity-only specimen preserves every other field"
        );
        assert!(after.usage_accounting_contract.is_none());
        assert_eq!(
            after.session_account_evidence,
            before.session_account_evidence
        );
        for name in [
            "missing_api",
            "unchecked",
            "missing_hash",
            "duplicate_api",
            "conflicting_api",
            "wrong_api_root",
            "invalid_fingerprint",
            "missing_trace",
            "wrong_trace_owner",
            "trace_client_mismatch",
            "known_account_conflict",
            "cloud_destination",
            "request_count_mismatch",
            "malformed_account",
        ] {
            let mut candidate = before.clone();
            let mut rows = api.clone();
            let mut witnesses = trace.clone();
            match name {
                "missing_api" => {
                    rows.retain(|r| r.request_id != "req_5");
                }
                "unchecked" => rows[4].account_identity_checked = false,
                "missing_hash" => rows[4].account_identifier_hash = None,
                "duplicate_api" => rows.push(rows[4].clone()),
                "conflicting_api" => rows.push(make_api("req_5", 5, &c)),
                "wrong_api_root" => rows[4].session_id = "foreign-root".into(),
                "invalid_fingerprint" => rows[4].fingerprint = "bad".into(),
                "missing_trace" => witnesses.clear(),
                "wrong_trace_owner" => {
                    witnesses[0] = complete_trace_row(&root, "req_5", "different-child")
                }
                "trace_client_mismatch" => witnesses[0].client_request_id = "other-client".into(),
                "known_account_conflict" => set_session_account_hash(&mut candidate, Some(&a)),
                "cloud_destination" => {
                    candidate.usage_buckets[0].model_usage[0].gateway_provider =
                        Some("vertex".into())
                }
                "request_count_mismatch" => candidate.request_count = 2,
                "malformed_account" => rows[4].account_identifier_hash = Some("ABC".into()),
                _ => unreachable!(),
            }
            if name != "invalid_fingerprint" {
                for row in &mut rows {
                    row.fingerprint.clear();
                    row.fingerprint = format!(
                        "sha256:{:x}",
                        Sha256::digest(serde_json::to_vec(&row).unwrap())
                    );
                }
            }
            for witness in &mut witnesses {
                witness.fingerprint.clear();
                witness.fingerprint = format!(
                    "sha256:{:x}",
                    Sha256::digest(serde_json::to_vec(&witness).unwrap())
                );
            }
            let exact = serde_json::to_value(&candidate).unwrap();
            assert!(
                !d1_subagent_account_specimen(&mut candidate, &rows, &witnesses),
                "{name}"
            );
            assert_eq!(
                candidate.provenance.collector,
                claude_request_accounts::UNKNOWN
            );
            candidate.provenance.collector = before.provenance.collector.clone();
            candidate.snapshot_fingerprint = before.snapshot_fingerprint.clone();
            assert_eq!(
                serde_json::to_value(&candidate).unwrap(),
                exact,
                "{name} must not erase facts"
            );
        }
        let mut unknown = after;
        assert!(!d1_subagent_account_specimen(&mut unknown, &[], &[]));
    }

    // Several own requests: typed request identity with a missing
    // organization neither invents nor vetoes an account; mixed or
    // contradictory typed observations refuse; unreadable evidence fails
    // closed without touching the body.
    {
        let path = dir
            .join(&root)
            .join("subagents/agent-a4d1585d310070d0f.jsonl");
        let first = String::from_utf8(fs::read(&path).unwrap()).unwrap();
        fs::write(&path, format!("{first}{}", first.replace("req_5", "req_6"))).unwrap();
        let child = crate::snapshots::e2_pipeline_scan_fixture::parse_ordinary(
            &path,
            "2026-08-02T07:01:00Z",
            "d".repeat(64),
        )
        .unwrap()
        .remove(0);
        assert_eq!(child.request_count, 2);
        let mut api = vec![
            complete_api_row(&root, "req_5", 5, 10, 1, 0),
            complete_api_row(&root, "req_6", 6, 10, 1, 0),
        ];
        let trace = vec![
            complete_trace_row(&root, "req_5", "a4d1585d310070d0f"),
            complete_trace_row(&root, "req_6", "a4d1585d310070d0f"),
        ];
        api[0].request_identity = Some(std::sync::Arc::new(serde_json::from_value(json!({
            "identity_hash_scheme":"provider-sha256:v1",
            "account":{"origin":"resource_and_log_record","disposition":"complete","resource_hash":"a".repeat(64),"log_record_hash":"a".repeat(64)},
            "organization":{"origin":"missing","disposition":"missing"},"disposition":"missing"
        })).unwrap()));
        let rehash = |row: &mut crate::claude_local_otel::ClaudeLocalOtelEvidence| {
            row.fingerprint.clear();
            row.fingerprint = format!(
                "sha256:{:x}",
                Sha256::digest(serde_json::to_vec(row).unwrap())
            );
        };
        rehash(&mut api[0]);
        assert!(
            d1_subagent_account_specimen(&mut child.clone(), &api, &trace),
            "missing request organization does not invent or veto an account"
        );
        let mut mixed = api.clone();
        mixed[1].account_identifier_hash = Some("b".repeat(64).into());
        rehash(&mut mixed[1]);
        assert!(!d1_subagent_account_specimen(
            &mut child.clone(),
            &mixed,
            &trace
        ));
        std::sync::Arc::make_mut(api[0].request_identity.as_mut().unwrap())
            .account
            .resource_hash = Some("b".repeat(64));
        rehash(&mut api[0]);
        assert!(
            !d1_subagent_account_specimen(&mut child.clone(), &api, &trace),
            "contradictory typed observations cannot qualify"
        );
        let mut imported = items[1].clone();
        let before = imported.clone();
        let mut report = crate::claude_local_otel::ClaudeLocalOtelLoadReport::default();
        report.health.unreadable_lines = 1;
        assert_eq!(
            claude_request_accounts::apply(
                std::slice::from_mut(&mut imported),
                &report,
                &Default::default()
            )
            .coverage,
            [claude_request_accounts::Coverage::UnreadableEvidence]
        );
        assert_eq!(
            imported.provenance.collector,
            claude_request_accounts::UNKNOWN
        );
        imported.provenance.collector = before.provenance.collector.clone();
        imported.snapshot_fingerprint = before.snapshot_fingerprint.clone();
        assert_eq!(
            serde_json::to_value(&imported).unwrap(),
            serde_json::to_value(&before).unwrap()
        );
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn claude_fresh_reparse_retains_binding_refusal_until_exact_proof_returns() {
    // Legacy session-account wire shape; `e2` emits request-owned account partitions.

    let (dir, root, items) = claude_account_family_fixture(true);
    let child_path = dir
        .join(&root)
        .join("subagents/agent-a4d1585d310070d0f.jsonl");
    let parse = || {
        crate::snapshots::e2_pipeline_scan_fixture::parse_ordinary(
            &child_path,
            "2026-08-02T07:01:00Z",
            "d".repeat(64),
        )
        .unwrap()
        .remove(0)
    };
    let api = vec![complete_api_row(&root, "req_5", 5, 10, 1, 0)];
    let trace = vec![complete_trace_row(&root, "req_5", "a4d1585d310070d0f")];
    let mut proved = items[1].clone();
    assert!(d1_subagent_account_specimen(&mut proved, &api, &trace));
    let mut index =
        crate::snapshots::e2_pipeline_scan_fixture::ordinary_index(ScanIndex::default());
    assert!(index
        .bind_session_accounts(
            SnapshotSource::ClaudeCode,
            "machine-a",
            std::slice::from_mut(&mut proved),
            &[]
        )
        .is_empty());
    let index_path = dir.join("account-index.json");
    index.save_fixture(&index_path).unwrap();
    let mut restarted = ScanIndex::load(&index_path).unwrap();
    restarted = crate::snapshots::e2_pipeline_scan_fixture::ordinary_index(restarted);
    let before_bindings = restarted.session_account_bindings.clone();
    let mut fresh = parse();
    assert!(!d1_subagent_account_specimen(&mut fresh, &[], &[]));
    assert!(exact_session_account_hash(&fresh).is_none());
    assert_eq!(fresh.input_tokens, proved.input_tokens);
    assert_eq!(fresh.output_tokens, proved.output_tokens);
    let deferred = restarted.bind_session_accounts(
        SnapshotSource::ClaudeCode,
        "machine-a",
        std::slice::from_mut(&mut fresh),
        &[],
    );
    assert_eq!(deferred, BTreeSet::from([proved.source_session_id.clone()]));
    assert_eq!(restarted.session_account_bindings, before_bindings);
    let mut authority = ClaudeUsageAuthorityDisposition::default();
    authority.defer_sessions(deferred);
    let mut uploadable = vec![fresh.clone()];
    authority.retain_uploadable(&mut uploadable);
    assert!(
        uploadable.is_empty(),
        "unproved fresh usage cannot inherit a cached account"
    );
    let mut import_index =
        crate::snapshots::e2_pipeline_scan_fixture::ordinary_index(ScanIndex::default());
    assert!(
        import_index
            .bind_session_accounts(
                SnapshotSource::ClaudeCode,
                "fresh-machine",
                std::slice::from_mut(&mut fresh),
                &[]
            )
            .is_empty(),
        "fresh-user unknown import has no retained-owner refusal"
    );
    let mut recovered = parse();
    assert!(d1_subagent_account_specimen(&mut recovered, &api, &trace));
    assert!(restarted
        .bind_session_accounts(
            SnapshotSource::ClaudeCode,
            "machine-a",
            std::slice::from_mut(&mut recovered),
            &[]
        )
        .is_empty());
    assert_eq!(restarted.session_account_bindings, before_bindings);
    if let Some(out) = std::env::var_os("OTTTO_D1_TEST_OUTPUT_DIR") {
        fs::write(PathBuf::from(out).join("native-fresh-reparse-boundary.json"), serde_json::to_vec_pretty(&json!({"fresh_unknown_with_prior_owner":"deferred_without_restamping_or_loss","restart_preserves_owner":true,"fresh_user_unknown_import":"not_deferred","later_exact_proof":"binding_guard_releases","root_wide_clear":false})).unwrap()).unwrap();
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn claude_subagent_transcript_ingests_as_its_own_sidechain_session() {
    // Claude Code writes Task-tool subagents to
    // `<projectDir>/<parentSessionId>/subagents/agent-<agentId>.jsonl`, and
    // every line is stamped with the PARENT `sessionId`. The parser must
    // re-key the snapshot to a distinct `<parent>_agent-<agentId>` id so it
    // stands up as its own `isSidechain=true` (ai_agent) session instead of
    // collapsing into the human parent session.
    let root = temp_dir("claude-subagent");
    let parent_session = "52c34dcb-44e4-428f-8def-979dd43b7259";
    let subagents_dir = root.join(parent_session).join("subagents");
    fs::create_dir_all(&subagents_dir).expect("create subagents dir");
    let path = subagents_dir.join("agent-a35bc3648272bc00c.jsonl");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-06-29T01:16:00.000Z\",\"type\":\"user\",\"sessionId\":\"52c34dcb-44e4-428f-8def-979dd43b7259\",\"agentId\":\"a35bc3648272bc00c\",\"isSidechain\":true,\"message\":{\"role\":\"user\",\"content\":\"map the recipe\"}}\n",
            "{\"timestamp\":\"2026-06-29T01:16:04.000Z\",\"type\":\"assistant\",\"sessionId\":\"52c34dcb-44e4-428f-8def-979dd43b7259\",\"agentId\":\"a35bc3648272bc00c\",\"isSidechain\":true,\"requestId\":\"req_S\",\"message\":{\"id\":\"msg_S\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":40,\"output_tokens\":12}}}\n"
        ),
    )
    .expect("write fixture");

    let item = parse_claude_code_jsonl_file(&path, "2026-06-29T01:20:00Z", "fp".to_string())
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot");

    // Distinct from the parent, and URL-path-safe (no `/`): the backend uses
    // `source_session_id` verbatim as its `Session.session_id`, which rides
    // in `/sessions/{session_id}/...` routes.
    assert_eq!(
        item.source_session_id,
        "52c34dcb-44e4-428f-8def-979dd43b7259_agent-a35bc3648272bc00c"
    );
    assert_ne!(item.source_session_id, parent_session);
    assert!(!item.source_session_id.contains('/'));
    // isSidechain=true rides through -> backend classifies this as ai_agent.
    assert_eq!(
        item.origin.expect("origin forwarded").is_sidechain,
        Some(true)
    );
    // The subagent's own tokens, counted once under this new session (they do
    // not appear in the parent transcript, so nothing is double-counted).
    assert_eq!(item.input_tokens, 40);
    assert_eq!(item.output_tokens, 12);
    assert_eq!(item.usage_accounting_contract, None);

    let _ = fs::remove_dir_all(root);
}

#[test]
fn claude_top_level_transcript_keeps_raw_session_id() {
    // The human-started top-level transcript lives at `<sessionId>.jsonl`,
    // NOT under a `subagents/` directory. Even when it carries an inline
    // sidechain line (older Claude versions inlined them), its
    // `source_session_id` must stay the raw `sessionId` so the parent session
    // is never re-keyed away from where its prior snapshots landed.
    let root = temp_dir("claude-top-level");
    let path = root.join("claude-top-1.jsonl");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-06-29T01:00:00Z\",\"type\":\"user\",\"sessionId\":\"claude-top-1\",\"isSidechain\":false,\"message\":{\"role\":\"user\",\"content\":\"hi\"}}\n",
            "{\"timestamp\":\"2026-06-29T01:00:02Z\",\"type\":\"assistant\",\"sessionId\":\"claude-top-1\",\"isSidechain\":true,\"requestId\":\"req_T\",\"message\":{\"id\":\"msg_T\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":9,\"output_tokens\":4}}}\n"
        ),
    )
    .expect("write fixture");

    let item = parse_claude_code_jsonl_file(&path, "2026-06-29T01:04:00Z", "fp".to_string())
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot");

    assert_eq!(item.source_session_id, "claude-top-1");

    let _ = fs::remove_dir_all(root);
}

#[test]
fn claude_subagent_source_session_id_discriminates_by_subagents_ancestor() {
    // Helper contract (v20): a transcript is a subagent transcript when ANY
    // ancestor directory is `subagents`, and the parent session id comes
    // from the PATH -- the directory whose child is `subagents` -- never
    // from the in-file `sessionId`.

    // Layout 2, Task tool: immediate parent is `subagents`. The v13 id
    // scheme is preserved byte-for-byte so ids already minted for these
    // files keep resolving to the same backend session.
    let task_agent = Path::new("/p/proj/PARENT/subagents/agent-abc123.jsonl");
    assert_eq!(
        claude_subagent_source_session_id(task_agent).as_deref(),
        Some("PARENT_agent-abc123")
    );

    // Layout 3, Workflow tool: two directories deeper. This is the case v19
    // returned None for, which is what let workflow agents overwrite their
    // human parent session.
    let workflow_agent =
        Path::new("/p/proj/PARENT/subagents/workflows/wf_ffe2de5a-c85/agent-abc123.jsonl");
    assert_eq!(
        claude_subagent_source_session_id(workflow_agent).as_deref(),
        Some("PARENT_agent-abc123")
    );
    let identity = claude_subagent_identity(workflow_agent).expect("workflow identity");
    assert_eq!(identity.root_session_id, "PARENT");
    assert_eq!(identity.workflow_ref.as_deref(), Some("wf_ffe2de5a-c85"));
    assert_eq!(identity.agent_ref(), Some("abc123"));

    // Layout 4, the Workflow journal, resolves as a subagent path (so the
    // exclusion below can key off it) but is never emitted.
    let journal = Path::new("/p/proj/PARENT/subagents/workflows/wf_ffe2de5a-c85/journal.jsonl");
    assert_eq!(
        claude_subagent_source_session_id(journal).as_deref(),
        Some("PARENT_journal")
    );
    assert!(claude_transcript_excluded_from_snapshots(journal));

    // Arbitrarily deep nesting still resolves to the session directory that
    // owns the `subagents` tree, not to an intermediate directory.
    let deep = Path::new("/p/proj/PARENT/subagents/workflows/wf_a/inner/deeper/agent-z9.jsonl");
    assert_eq!(
        claude_subagent_source_session_id(deep).as_deref(),
        Some("PARENT_agent-z9")
    );
    assert_eq!(
        claude_subagent_identity(deep)
            .expect("deep identity")
            .workflow_ref
            .as_deref(),
        Some("wf_a")
    );

    // Layout 1, top-level transcript -> None (raw in-file id kept).
    let top = Path::new("/p/proj/PARENT.jsonl");
    assert_eq!(claude_subagent_source_session_id(top), None);
    assert!(!claude_transcript_excluded_from_snapshots(top));

    // A nested but non-`subagents` sibling dir -> None. `workflows/` under
    // the SESSION directory holds wf_*.json manifests, not transcripts.
    let other = Path::new("/p/proj/PARENT/workflows/wf.jsonl");
    assert_eq!(claude_subagent_source_session_id(other), None);
    // A `journal.jsonl` outside any `subagents` tree is an ordinary file and
    // must not be swept up by the exclusion.
    let unrelated_journal = Path::new("/p/proj/PARENT/journal.jsonl");
    assert!(!claude_transcript_excluded_from_snapshots(
        unrelated_journal
    ));

    // `subagents` with no owning session directory above it cannot name a
    // parent, so it is not treated as a subagent transcript.
    let orphan = Path::new("subagents/agent-abc123.jsonl");
    assert_eq!(claude_subagent_source_session_id(orphan), None);
}

#[test]
fn claude_workflow_subagent_rekeys_off_its_parent_and_carries_tree_facts() {
    // The live bug: a Workflow-tool agent transcript nested under
    // `subagents/workflows/<wfId>/` carries the PARENT's sessionId on every
    // line, so before v20 it uploaded a snapshot claiming to BE the parent
    // human session and overwrote it under last-writer-wins promotion.
    let root = temp_dir("claude-workflow-subagent");
    let parent_session = "1338a80a-f36e-4cbc-a5bb-50fc66430ba5";
    let workflow_dir = root
        .join(parent_session)
        .join("subagents")
        .join("workflows")
        .join("wf_ffe2de5a-c85");
    fs::create_dir_all(&workflow_dir).expect("create workflow dir");
    let path = workflow_dir.join("agent-a4d1585d310070d0f.jsonl");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-07-24T09:00:00.000Z\",\"type\":\"user\",\"sessionId\":\"1338a80a-f36e-4cbc-a5bb-50fc66430ba5\",\"agentId\":\"a4d1585d310070d0f\",\"isSidechain\":true,\"entrypoint\":\"cli\",\"message\":{\"role\":\"user\",\"content\":\"research\"}}\n",
            "{\"timestamp\":\"2026-07-24T09:00:09.000Z\",\"type\":\"assistant\",\"sessionId\":\"1338a80a-f36e-4cbc-a5bb-50fc66430ba5\",\"agentId\":\"a4d1585d310070d0f\",\"isSidechain\":true,\"requestId\":\"req_W\",\"message\":{\"id\":\"msg_W\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":120,\"output_tokens\":30}}}\n"
        ),
    )
    .expect("write fixture");
    fs::write(
        workflow_dir.join("agent-a4d1585d310070d0f.meta.json"),
        "{\"agentType\":\"workflow-subagent\",\"spawnDepth\":1,\"model\":\"opus\"}",
    )
    .expect("write sidecar");

    let item = parse_claude_code_jsonl_file(&path, "2026-07-24T09:10:00Z", "fp".to_string())
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot");

    assert_eq!(
        item.source_session_id,
        "1338a80a-f36e-4cbc-a5bb-50fc66430ba5_agent-a4d1585d310070d0f"
    );
    assert_ne!(item.source_session_id, parent_session);
    assert!(!item.source_session_id.contains('/'));
    // The subagent's own tokens, counted once under its own session.
    assert_eq!(item.input_tokens, 120);
    assert_eq!(item.output_tokens, 30);
    assert_eq!(item.usage_accounting_contract, None);

    let fact = |field: &str| {
        item.attribution_facts
            .iter()
            .find(|fact| fact.field == field)
            .map(|fact| fact.value.clone())
    };
    // Depth-1 agent: the direct parent IS the root human session.
    assert_eq!(fact("parent_session_ref").as_deref(), Some(parent_session));
    assert_eq!(fact("root_session_ref").as_deref(), Some(parent_session));
    assert_eq!(fact("agent_kind").as_deref(), Some("workflow-subagent"));
    assert_eq!(fact("agent_ref").as_deref(), Some("a4d1585d310070d0f"));
    assert_eq!(fact("workflow_ref").as_deref(), Some("wf_ffe2de5a-c85"));
    assert_eq!(fact("origin_kind").as_deref(), Some("subagent"));
    // Bounded-payload contract still holds with the full fact set present.
    crate::session_attribution::validate_fact_limits(&item.attribution_facts)
        .expect("subagent facts stay inside the bounded payload budget");
    // The dark parent id must not widen the v6 origin wire object.
    let wire = serde_json::to_value(&item).expect("serialize");
    assert!(wire
        .get("origin")
        .and_then(|origin| origin.get("parent_session_ref"))
        .is_none());

    let _ = fs::remove_dir_all(root);
}

#[test]
fn claude_subagent_sidecar_lineage_cases() {
    let parent = "abeeabab-6bc0-4bc3-8a95-e5d967c6e9a1";
    for (sidecar, parent_ref, kind, depth) in [
        (
            Some(r#"{"agentType":"Explore","spawnDepth":2,"parentAgentId":"a665ed7d7731771a8"}"#),
            format!("{parent}_agent-a665ed7d7731771a8"),
            Some("Explore"),
            Some("2"),
        ),
        (None, parent.to_string(), None, None),
        (Some("{not json at all"), parent.to_string(), None, None),
    ] {
        let root = temp_dir("claude-sidecar-lineage");
        let dir = root.join(parent).join("subagents");
        fs::create_dir_all(&dir).unwrap();
        let agent = "abadf13e89f0b1c4c";
        let path = dir.join(format!("agent-{agent}.jsonl"));
        fs::write(&path,json!({"timestamp":"2026-07-24T11:00:00Z","type":"assistant","sessionId":parent,"agentId":agent,"isSidechain":true,"requestId":"req_N","message":{"id":"msg_N","model":"claude-sonnet-4-6","usage":{"input_tokens":5,"output_tokens":1}}}).to_string()).unwrap();
        if let Some(body) = sidecar {
            fs::write(dir.join(format!("agent-{agent}.meta.json")), body).unwrap();
        }
        let item = parse_claude_code_jsonl_file(&path, "2026-07-24T11:10:00Z", "fp".into())
            .unwrap()
            .remove(0);
        let fact = |field: &str| {
            item.attribution_facts
                .iter()
                .find(|f| f.field == field)
                .map(|f| f.value.as_str())
        };
        assert_eq!(item.source_session_id, format!("{parent}_agent-{agent}"));
        for (field, expected) in [
            ("parent_session_ref", Some(parent_ref.as_str())),
            ("root_session_ref", Some(parent)),
            ("agent_ref", Some(agent)),
            ("agent_kind", kind),
            ("spawn_depth", depth),
            ("workflow_ref", None),
        ] {
            assert_eq!(fact(field), expected, "{field}");
        }
        let _ = fs::remove_dir_all(root);
    }
}

#[test]
fn claude_workflow_journal_is_never_collected_or_emitted() {
    // `journal.jsonl` has no usage rows and no `sessionId`, and its stem
    // collides across the workflow directories of one parent session. It
    // must be dropped at collection time and refused by the parser.
    let root = temp_dir("claude-workflow-journal");
    let parent_session = "1338a80a-f36e-4cbc-a5bb-50fc66430ba5";
    let session_dir = root.join(parent_session);
    let first = session_dir
        .join("subagents")
        .join("workflows")
        .join("wf_ffe2de5a-c85");
    let second = session_dir
        .join("subagents")
        .join("workflows")
        .join("wf_73e1a9d2-065");
    fs::create_dir_all(&first).expect("create first workflow dir");
    fs::create_dir_all(&second).expect("create second workflow dir");
    for dir in [&first, &second] {
        fs::write(
            dir.join("journal.jsonl"),
            "{\"type\":\"started\",\"key\":\"v2:abc\",\"agentId\":\"a1\"}\n{\"type\":\"result\"}\n",
        )
        .expect("write journal");
    }
    fs::write(
        first.join("agent-a1f7743a82e5fe4e9.jsonl"),
        format!(
            "{{\"timestamp\":\"2026-07-24T12:00:00.000Z\",\"type\":\"assistant\",\"sessionId\":\"{parent_session}\",\"isSidechain\":true,\"requestId\":\"req_J\",\"message\":{{\"id\":\"msg_J\",\"model\":\"claude-opus-4-8\",\"usage\":{{\"input_tokens\":4,\"output_tokens\":2}}}}}}\n"
        ),
    )
    .expect("write agent transcript");

    let mut selection = BoundedCandidateSelection::new(None, None, 10);
    let mut census = ScanCensus::default();
    collect_recent_jsonl_files(
        SnapshotSource::ClaudeCode,
        &root,
        &root,
        &mut selection,
        &mut census,
        u64::MAX,
    );
    let (files, _, _, _) = selection.finish(census.discovered_file_count);
    assert!(
        files.iter().all(
            |candidate| candidate.path.file_name().and_then(|value| value.to_str())
                != Some("journal.jsonl")
        ),
        "workflow journals must not become scan candidates"
    );
    assert_eq!(files.len(), 1, "only the agent transcript is a candidate");

    let journal = first.join("journal.jsonl");
    let mut hinted_index = ScanIndex::default();
    let hinted = scan_source_roots_with_limit_and_attribution(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&root),
        &mut hinted_index,
        "2026-07-24T12:10:00Z",
        BACKFILL_WINDOW_DAYS,
        MAX_BACKFILL_FILES_PER_SOURCE,
        None,
        None,
        std::slice::from_ref(&journal),
        false,
    )
    .expect("scan with workflow journal hint");
    assert!(hinted_index
        .files
        .keys()
        .all(|path| !path.ends_with("journal.jsonl")));
    assert_eq!(hinted.scanned_file_count, 1);

    // Even through the public parse entry point the journal yields nothing,
    // so `<parent>_journal` can never exist.
    assert!(parse_claude_code_jsonl_file(
        &first.join("journal.jsonl"),
        "2026-07-24T12:10:00Z",
        "fp".to_string(),
    )
    .expect("parse journal")
    .is_empty());

    let _ = fs::remove_dir_all(root);
}

#[test]
fn launcher_event_binds_a_worker_transcript_to_its_controller_session() {
    // End to end through the real intake: a launcher drops the event file at
    // spawn, the worker then writes its transcript, and the scan that parses
    // that transcript states the controller edge.
    let home = temp_dir("launch-event-wiring");
    let controller = "a9789dcf-1e4a-4a6e-8abd-f30094efb269";
    let worker = "019f6822-403f-7652-a308-b0c12142e337";
    let attempt = "402d846d-c13c-4743-8326-580e4ca70e30";
    let pending = home.join(".ottto/launch-events/pending");
    fs::create_dir_all(&pending).expect("pending dir");
    let event = format!(
        "{{\"capture_source\":\"launcher_event:landing_repair\",\
             \"controller_session_ref\":\"{controller}\",\"evidence\":\"direct\",\
             \"launch_ts\":\"2026-08-09T15:17:21Z\",\"pr_ref\":1653,\
             \"relationship_kind\":\"launched\",\"schema\":\"agent_launch.v1\",\
             \"worker_session_ref\":\"{worker}\",\"workflow_ref\":\"{attempt}\"}}"
    );
    let digest = {
        let mut hasher = Sha256::new();
        hasher.update(format!("{controller}\n{worker}\n{attempt}").as_bytes());
        format!("{:x}", hasher.finalize())
    };
    fs::write(pending.join(format!("{digest}.json")), &event).expect("event file");

    let encoded_key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([13_u8; 32]);
    let context = crate::session_attribution::SessionAttributionContext::from_activity_hint(
        SnapshotSource::ClaudeCode,
        &home,
        true,
        Some(&encoded_key),
        Some(crate::session_attribution::SESSION_ATTRIBUTION_HMAC_KEY_VERSION),
    )
    .expect("attribution context");

    let transcript = home.join(format!("{worker}.jsonl"));
    fs::write(
        &transcript,
        format!(
            "{{\"timestamp\":\"2026-08-09T15:18:00.000Z\",\"type\":\"user\",\"sessionId\":\"{worker}\",\"message\":{{\"role\":\"user\",\"content\":\"repair the pull request\"}}}}\n\
                 {{\"timestamp\":\"2026-08-09T15:18:04.000Z\",\"type\":\"assistant\",\"sessionId\":\"{worker}\",\"requestId\":\"req_A\",\"message\":{{\"id\":\"msg_A\",\"model\":\"claude-opus-4-7\",\"usage\":{{\"input_tokens\":100,\"output_tokens\":20}}}}}}\n"
        ),
    )
    .expect("worker transcript");

    let item = parse_claude_code_jsonl_file_with_title_metadata_and_attribution(
        &transcript,
        "2026-08-09T15:20:00Z",
        "fp-launch-event".to_string(),
        &ClaudeTitleMetadata::default(),
        Some(&context),
    )
    .expect("parse")
    .into_iter()
    .next()
    .expect("worker snapshot");

    let launch_facts: Vec<(&str, &str)> = item
        .attribution_facts
        .iter()
        .filter(|fact| fact.evidence.kind == "launcher_event")
        .map(|fact| (fact.field.as_str(), fact.value.as_str()))
        .collect();
    assert_eq!(
        launch_facts,
        vec![
            ("parent_session_ref", controller),
            ("origin_kind", "agent_spawn"),
            ("workflow_ref", attempt),
            ("agent_kind", "pr-fixer"),
        ]
    );
    crate::session_attribution::validate_fact_limits(&item.attribution_facts)
        .expect("launch facts stay inside the wire contract");
    // The event file left `pending/`, filed under its worker, and stays
    // joinable for the next scan of the same worker.
    assert!(!pending.join(format!("{digest}.json")).exists());
    let processed = home.join(".ottto/launch-events/processed");
    assert!(processed.join(format!("{worker}.{digest}.json")).exists());
    assert!(!processed.join(format!("{digest}.json")).exists());
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn provider_native_parent_edge_outranks_a_launch_event_claim() {
    // A Codex subagent's parent comes from the provider's own spawn graph,
    // and its session id is a plain UUID -- so a launch event CAN name the
    // same session. When it does, the provider owns that family: the launch
    // event must not add a second, competing `parent_session_ref`, because a
    // session has at most one lineage parent and two answers is not evidence.
    let home = temp_dir("launch-event-precedence");
    let worker = "019f6822-403f-7652-a308-b0c12142e337";
    let provider_parent = "1338a80a-f36e-4cbc-a5bb-50fc66430ba5";
    let controller = "a9789dcf-1e4a-4a6e-8abd-f30094efb269";
    let attempt = "402d846d-c13c-4743-8326-580e4ca70e30";
    let pending = home.join(".ottto/launch-events/pending");
    fs::create_dir_all(&pending).expect("pending dir");
    let event = format!(
        "{{\"capture_source\":\"launcher_event:landing_repair\",\
             \"controller_session_ref\":\"{controller}\",\"evidence\":\"direct\",\
             \"launch_ts\":\"2026-08-09T15:17:21Z\",\"pr_ref\":1653,\
             \"relationship_kind\":\"launched\",\"schema\":\"agent_launch.v1\",\
             \"worker_session_ref\":\"{worker}\",\"workflow_ref\":\"{attempt}\"}}"
    );
    let digest = {
        let mut hasher = Sha256::new();
        hasher.update(format!("{controller}\n{worker}\n{attempt}").as_bytes());
        format!("{:x}", hasher.finalize())
    };
    fs::write(pending.join(format!("{digest}.json")), &event).expect("event file");

    let encoded_key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([17_u8; 32]);
    let context = crate::session_attribution::SessionAttributionContext::from_activity_hint(
        SnapshotSource::Codex,
        &home,
        true,
        Some(&encoded_key),
        Some(crate::session_attribution::SESSION_ATTRIBUTION_HMAC_KEY_VERSION),
    )
    .expect("attribution context");

    let mut metadata = CodexTitleMetadata::default();
    metadata
        .spawn_parents
        .insert(worker.to_string(), provider_parent.to_string());

    let transcript = home.join("codex-worker.jsonl");
    fs::write(
        &transcript,
        format!(
            "{{\"timestamp\":\"2026-08-09T15:18:00Z\",\"type\":\"session_meta\",\"payload\":{{\"id\":\"{worker}\",\"originator\":\"codex_exec\",\"thread_source\":\"subagent\"}}}}\n\
                 {{\"timestamp\":\"2026-08-09T15:18:04Z\",\"type\":\"event_msg\",\"payload\":{{\"type\":\"token_count\",\"info\":{{\"total_token_usage\":{{\"input_tokens\":10,\"output_tokens\":5,\"request_count\":1}},\"model\":\"gpt-5.6-sol\"}}}}}}\n"
        ),
    )
    .expect("worker transcript");

    let item = parse_codex_jsonl_file_with_title_metadata_and_attribution(
        &transcript,
        "2026-08-09T15:20:00Z",
        "fp-launch-precedence".to_string(),
        &metadata,
        Some(&context),
    )
    .expect("parse")
    .into_iter()
    .next()
    .expect("worker snapshot");

    let parents: Vec<&str> = item
        .attribution_facts
        .iter()
        .filter(|fact| fact.field == "parent_session_ref")
        .map(|fact| fact.value.as_str())
        .collect();
    assert_eq!(parents, vec![provider_parent]);
    // The rest of the launch event still lands: only the fields the provider
    // already answered are withheld.
    let launch_fields: Vec<&str> = item
        .attribution_facts
        .iter()
        .filter(|fact| fact.evidence.kind == "launcher_event")
        .map(|fact| fact.field.as_str())
        .collect();
    assert!(!launch_fields.contains(&"parent_session_ref"));
    assert!(launch_fields.contains(&"workflow_ref"));
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn claude_subagent_facts_fit_the_bounded_payload_budget() {
    // The budget is a hard byte ceiling over the serialized fact list and
    // one oversized item 422s the whole batch, so the daemon must trim. At
    // ~269 bytes per fact the retired 2 KiB budget fit only seven and
    // dropped `spawn_depth` -- the field deliberately ordered last -- which
    // is what a production Claude subagent session actually lost. The 8 KiB
    // budget the deployed backend also enforces fits all eight with room to
    // spare, which is the whole point of the raise. Pin the full set for the
    // single layout that carries every fact -- a WORKFLOW agent -- so a
    // future trim cannot silently move back onto one of them.
    let root = temp_dir("claude-subagent-budget");
    let parent_session = "1338a80a-f36e-4cbc-a5bb-50fc66430ba5";
    let workflow_dir = root
        .join(parent_session)
        .join("subagents")
        .join("workflows")
        .join("wf_ffe2de5a-c85");
    fs::create_dir_all(&workflow_dir).expect("create workflow dir");
    let path = workflow_dir.join("agent-a4d1585d310070d0f.jsonl");
    fs::write(
        &path,
        format!(
            "{{\"timestamp\":\"2026-07-24T09:00:09.000Z\",\"type\":\"assistant\",\"sessionId\":\"{parent_session}\",\"isSidechain\":true,\"entrypoint\":\"cli\",\"requestId\":\"req_B\",\"message\":{{\"id\":\"msg_B\",\"model\":\"claude-opus-4-8\",\"usage\":{{\"input_tokens\":9,\"output_tokens\":3}}}}}}\n"
        ),
    )
    .expect("write fixture");
    fs::write(
        workflow_dir.join("agent-a4d1585d310070d0f.meta.json"),
        "{\"agentType\":\"workflow-subagent\",\"spawnDepth\":1}",
    )
    .expect("write sidecar");

    let item = parse_claude_code_jsonl_file(&path, "2026-07-24T09:10:00Z", "fp".to_string())
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot");
    assert_eq!(
        item.attribution_facts
            .iter()
            .map(|fact| fact.field.as_str())
            .collect::<Vec<_>>(),
        vec![
            "origin_kind",
            "provider_surface",
            "parent_session_ref",
            "root_session_ref",
            "agent_kind",
            "agent_ref",
            "workflow_ref",
            "spawn_depth",
        ]
    );
    const RETIRED_PAYLOAD_BUDGET_BYTES: usize = 2_048;
    let payload_bytes = serde_json::to_vec(&item.attribution_facts)
        .expect("serialize facts")
        .len();
    assert!(
        payload_bytes <= crate::session_attribution::MAX_SESSION_ATTRIBUTION_PAYLOAD_BYTES,
        "the full workflow-subagent fact set must fit the wire budget"
    );
    assert!(
        payload_bytes > RETIRED_PAYLOAD_BUDGET_BYTES,
        "this set is the one the retired 2 KiB budget trimmed; if it now fits there, the \
             fixture stopped covering the regression"
    );
    // Not merely inside the budget but comfortably inside it: the raise is
    // supposed to leave headroom for the grouping facts appended after these
    // eight, not land one skill fact short of trimming again.
    assert!(
        payload_bytes * 2 <= crate::session_attribution::MAX_SESSION_ATTRIBUTION_PAYLOAD_BYTES,
        "expected the full fact set to use under half the budget, used {payload_bytes}"
    );
    crate::session_attribution::validate_fact_limits(&item.attribution_facts)
        .expect("bounded payload");
    // Re-bounding an already-fitting set must be a no-op; this is the call
    // the upload path makes, and it is where `spawn_depth` used to vanish.
    let mut rebounded = item.attribution_facts.clone();
    crate::session_attribution::enforce_fact_limits(&mut rebounded);
    assert_eq!(
        rebounded, item.attribution_facts,
        "the full workflow-subagent fact set must survive enforce_fact_limits untouched"
    );

    let _ = fs::remove_dir_all(root);
}

#[test]
fn claude_agent_meta_sidecar_rejects_unsafe_values() {
    // Provider identifiers only. Anything that could smuggle a local path or
    // free text into an attribution fact is dropped, not sanitized.
    let dir = temp_dir("claude-agent-meta-safety");
    fs::create_dir_all(&dir).expect("create dir");
    let transcript = dir.join("agent-a1.jsonl");
    fs::write(
        dir.join("agent-a1.meta.json"),
        "{\"agentType\":\"/Users/someone/secret agent\",\"spawnDepth\":\"2\",\"description\":\"do not leak me\",\"worktreePath\":\"/Users/someone/wt\"}",
    )
    .expect("write sidecar");
    let meta = read_claude_agent_meta(&transcript);
    assert_eq!(meta.agent_kind, None, "unsafe agentType is dropped");
    // spawnDepth must be an integer; a string is not silently accepted.
    assert_eq!(meta.spawn_depth, None);
    assert_eq!(meta.parent_agent_id, None);
    // `description` IS retained (operator decision 2026-07-27: short agent
    // titles are wanted) — but only through the display-label allowlist.
    assert_eq!(meta.description.as_deref(), Some("do not leak me"));
    // A path-shaped description is dropped, not sanitized: `worktreePath`
    // stays unread and a description cannot smuggle one in either.
    fs::write(
        dir.join("agent-a1.meta.json"),
        "{\"description\":\"review /Users/someone/private notes\"}",
    )
    .expect("rewrite sidecar");
    assert_eq!(read_claude_agent_meta(&transcript).description, None);

    // Fragments the BACKEND fact validator rejects are dropped locally too:
    // one rejected fact fails the whole upload batch.
    for hostile in [".claude", "x.codex", "workspace_path", "transcript_path"] {
        fs::write(
            dir.join("agent-a1.meta.json"),
            format!("{{\"agentType\":\"{hostile}\"}}"),
        )
        .expect("rewrite sidecar");
        assert_eq!(
            read_claude_agent_meta(&transcript).agent_kind,
            None,
            "{hostile} must not reach an attribution fact"
        );
    }

    fs::write(
        dir.join("agent-a1.meta.json"),
        "{\"agentType\":\"pr-review-toolkit:code-reviewer\",\"spawnDepth\":3}",
    )
    .expect("rewrite sidecar");
    let meta = read_claude_agent_meta(&transcript);
    assert_eq!(
        meta.agent_kind.as_deref(),
        Some("pr-review-toolkit:code-reviewer")
    );
    assert_eq!(meta.spawn_depth.as_deref(), Some("3"));
    // The common real values must survive the allowlist unchanged.
    for allowed in [
        "workflow-subagent",
        "Explore",
        "general-purpose",
        "claude",
        "claude-code-guide",
        "wait-poller",
        "feature-dev:code-explorer",
    ] {
        fs::write(
            dir.join("agent-a1.meta.json"),
            format!("{{\"agentType\":\"{allowed}\"}}"),
        )
        .expect("rewrite sidecar");
        assert_eq!(
            read_claude_agent_meta(&transcript).agent_kind.as_deref(),
            Some(allowed)
        );
    }

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn claude_subagent_title_precedence() {
    let parent = "58e9c6bc-c733-4946-b9e4-aa57c707dbf2";
    let agent = "a09c3096ec4de4f11";
    for (workflow, manifest, sidecar, title) in [
        (false, false, None, None),
        (true, false, None, None),
        (
            true,
            true,
            Some(
                r#"{"agentType":"workflow-subagent","spawnDepth":1,"description":"should lose to label"}"#,
            ),
            Some("probe:data-model"),
        ),
        (
            false,
            false,
            Some(
                r#"{"agentType":"Explore","description":"Fix 2 failing backend integration tests","spawnDepth":1}"#,
            ),
            Some("Fix 2 failing backend integration tests"),
        ),
        (
            false,
            false,
            Some(r#"{"agentType":"Explore","spawnDepth":1}"#),
            Some("Explore"),
        ),
    ] {
        let root = temp_dir("claude-subagent-title");
        let session = root.join(parent);
        let task = session.join("subagents");
        let dir = if workflow {
            task.join("workflows/wf_f7ae7a92-02b")
        } else {
            task
        };
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("agent-{agent}.jsonl"));
        fs::write(&path,json!({"timestamp":"2026-07-24T13:00:00Z","type":"assistant","sessionId":parent,"isSidechain":true,"requestId":"req_T","message":{"id":"msg_T","model":"claude-opus-4-8","usage":{"input_tokens":6,"output_tokens":2}}}).to_string()).unwrap();
        if let Some(body) = sidecar {
            fs::write(dir.join(format!("agent-{agent}.meta.json")), body).unwrap();
        }
        if manifest {
            fs::create_dir_all(session.join("workflows")).unwrap();
            fs::write(session.join("workflows/wf_f7ae7a92-02b.json"),json!({"runId":"wf_f7ae7a92-02b","workflowProgress":[{"type":"workflow_phase","index":1,"title":"Investigate"},{"type":"workflow_agent","agentId":agent,"label":"probe:data-model","promptPreview":"CONTEXT (established facts)"},{"type":"workflow_agent","agentId":"a747add886fd90cd8","label":"verify:data-model"}]}).to_string()).unwrap();
        }
        for parent_title in [None, Some(false), Some(true)] {
            let mut metadata = ClaudeTitleMetadata::default();
            if let Some(user_set) = parent_title {
                metadata.titles.insert(
                    parent.into(),
                    ClaudeTitleCandidate {
                        title: "Parent orchestrator session".into(),
                        user_set,
                    },
                );
            }
            let item = parse_claude_code_jsonl_file_with_title_metadata(
                &path,
                "2026-07-24T13:10:00Z",
                "fp".into(),
                &metadata,
            )
            .unwrap()
            .remove(0);
            assert_ne!(
                item.session_display_name.as_deref(),
                Some("Parent orchestrator session")
            );
            if let Some(title) = title {
                assert_eq!(item.session_display_name.as_deref(), Some(title));
                assert_eq!(
                    item.session_display_name_source.as_deref(),
                    Some("agent_label")
                );
            }
        }
        let _ = fs::remove_dir_all(root);
    }
}

#[test]
fn claude_subagent_first_prompt_never_becomes_title() {
    // A subagent's "first user prompt" is the injected Task/Workflow prompt
    // BODY. Titles yes, content no: with no label material at all the
    // session stays unnamed rather than falling back to prompt text.
    let root = temp_dir("claude-subagent-no-prompt-title");
    let parent_session = "1338a80a-f36e-4cbc-a5bb-50fc66430ba5";
    let task_dir = root.join(parent_session).join("subagents");
    fs::create_dir_all(&task_dir).expect("create dirs");
    let transcript = task_dir.join("agent-a58d4ac79525212cf.jsonl");
    fs::write(
        &transcript,
        format!(
            concat!(
                "{{\"timestamp\":\"2026-07-24T13:00:00.000Z\",\"type\":\"user\",\"sessionId\":\"{parent}\",\"isSidechain\":true,\"message\":{{\"role\":\"user\",\"content\":\"Survey the quota tools\"}}}}\n",
                "{{\"timestamp\":\"2026-07-24T13:00:05.000Z\",\"type\":\"assistant\",\"sessionId\":\"{parent}\",\"isSidechain\":true,\"requestId\":\"req_P\",\"message\":{{\"id\":\"msg_P\",\"model\":\"claude-opus-4-8\",\"usage\":{{\"input_tokens\":6,\"output_tokens\":2}}}}}}\n"
            ),
            parent = parent_session
        ),
    )
    .expect("write transcript");

    let item = parse_claude_code_jsonl_file_with_title_metadata(
        &transcript,
        "2026-07-24T13:10:00Z",
        "fp".to_string(),
        &ClaudeTitleMetadata::default(),
    )
    .expect("parse")
    .into_iter()
    .next()
    .expect("snapshot");
    assert_eq!(item.session_display_name, None);
    assert_eq!(item.session_display_name_source, None);
    // An ordinary top-level transcript with the same shape keeps the
    // first-prompt fallback — the suppression is subagent-scoped.
    let top_level = root.join("aaaaaaaa-bbbb-cccc-dddd-eeeeffff0000.jsonl");
    fs::write(
        &top_level,
        concat!(
            "{\"timestamp\":\"2026-07-24T13:00:00.000Z\",\"type\":\"user\",\"sessionId\":\"aaaaaaaa-bbbb-cccc-dddd-eeeeffff0000\",\"message\":{\"role\":\"user\",\"content\":\"Survey the quota tools\"}}\n",
            "{\"timestamp\":\"2026-07-24T13:00:05.000Z\",\"type\":\"assistant\",\"sessionId\":\"aaaaaaaa-bbbb-cccc-dddd-eeeeffff0000\",\"requestId\":\"req_P\",\"message\":{\"id\":\"msg_P\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":6,\"output_tokens\":2}}}\n"
        ),
    )
    .expect("write top-level transcript");
    let top_item = parse_claude_code_jsonl_file_with_title_metadata(
        &top_level,
        "2026-07-24T13:10:00Z",
        "fp".to_string(),
        &ClaudeTitleMetadata::default(),
    )
    .expect("parse")
    .into_iter()
    .next()
    .expect("snapshot");
    assert_eq!(
        top_item.session_display_name.as_deref(),
        Some("Survey the quota tools")
    );
    assert_eq!(
        top_item.session_display_name_source.as_deref(),
        Some("first_prompt")
    );

    let _ = fs::remove_dir_all(root);
}

#[test]
fn codex_agent_path_labels_replay_anonymous_production_subagents() {
    for (agent_path, expected) in [
        ("/root/repair_baseline_test", "repair baseline test"),
        (
            "/root/repair_docs_ci_disposition",
            "repair docs ci disposition",
        ),
        ("/root/repair_manual_docs_route", "repair manual docs route"),
        (
            "/root/repair_batch_branch_cleanup",
            "repair batch branch cleanup",
        ),
        ("/root/codebuild_implementation", "codebuild implementation"),
    ] {
        assert_eq!(
            safe_codex_agent_display_label(agent_path.to_string()).as_deref(),
            Some(expected),
            "{agent_path} must derive the deployed session label"
        );
    }
    for unsafe_path in [
        "/Users/example/private_task",
        "/root/",
        "/root/task name",
        "/root/task.name",
        "repair_baseline_test",
    ] {
        assert_eq!(
            safe_codex_agent_display_label(unsafe_path.to_string()),
            None,
            "{unsafe_path} must stay out of attribution labels"
        );
    }
}

#[test]
fn claude_subagent_sidecar_fingerprint_tracks_naming_material() {
    let root = temp_dir("claude-subagent-sidecar-fp");
    let parent_session = "58e9c6bc-c733-4946-b9e4-aa57c707dbf2";
    let session_dir = root.join(parent_session);
    let workflow_dir = session_dir
        .join("subagents")
        .join("workflows")
        .join("wf_f7ae7a92-02b");
    fs::create_dir_all(&workflow_dir).expect("create dirs");
    let transcript = workflow_dir.join("agent-a09c3096ec4de4f11.jsonl");
    fs::write(&transcript, "{}\n").expect("write transcript");
    let identity = claude_subagent_identity(&transcript).expect("identity");

    let support_dir = root.join("support");
    let baseline = claude_subagent_sidecar_fingerprint(&transcript, &identity, Some(&support_dir));
    assert_eq!(
        baseline,
        claude_subagent_sidecar_fingerprint(&transcript, &identity, Some(&support_dir)),
        "fingerprint must be deterministic"
    );

    // A workflow manifest appearing later re-selects the transcript.
    fs::create_dir_all(session_dir.join("workflows")).expect("create manifest dir");
    fs::write(
        session_dir.join("workflows").join("wf_f7ae7a92-02b.json"),
        "{\"workflowProgress\":[]}",
    )
    .expect("write manifest");
    let with_manifest =
        claude_subagent_sidecar_fingerprint(&transcript, &identity, Some(&support_dir));
    assert_ne!(baseline, with_manifest);

    // So does a meta sidecar appearing...
    fs::write(
        workflow_dir.join("agent-a09c3096ec4de4f11.meta.json"),
        "{\"agentType\":\"workflow-subagent\"}",
    )
    .expect("write sidecar");
    let with_meta = claude_subagent_sidecar_fingerprint(&transcript, &identity, Some(&support_dir));
    assert_ne!(with_manifest, with_meta);

    // Root-scoped OTLP identity arriving later must also re-select the
    // child; otherwise a child indexed before its final API event would
    // remain unattributed forever.
    let body = format!(
        "{{\"resourceLogs\":[{{\"scopeLogs\":[{{\"logRecords\":[{{\"timeUnixNano\":\"1785654000000000000\",\"body\":{{\"stringValue\":\"claude_code.api_request\"}},\"attributes\":[{{\"key\":\"session.id\",\"value\":{{\"stringValue\":\"{parent_session}\"}}}},{{\"key\":\"user.account_uuid\",\"value\":{{\"stringValue\":\"123E4567-E89B-12D3-A456-426614174000\"}}}},{{\"key\":\"model\",\"value\":{{\"stringValue\":\"claude-opus-4-8\"}}}},{{\"key\":\"input_tokens\",\"value\":{{\"intValue\":\"1\"}}}},{{\"key\":\"output_tokens\",\"value\":{{\"intValue\":\"1\"}}}}]}}]}}]}}]}}"
    );
    assert_eq!(
        crate::claude_local_otel::capture_claude_api_request_logs(
            &support_dir,
            body.as_bytes(),
            "application/json",
        )
        .expect("capture root account evidence"),
        1
    );
    let with_effort =
        claude_subagent_sidecar_fingerprint(&transcript, &identity, Some(&support_dir));
    assert_ne!(with_meta, with_effort);

    let _ = fs::remove_dir_all(root);
}

#[test]
fn claude_code_duplicate_content_block_records_count_usage_once() {
    // Claude Code writes one JSONL record per assistant content block. All
    // records of one API response share message.id + requestId and resolve
    // to one terminal usage occurrence.
    let item = parse_one_claude_jsonl(
        "claude-dedup-same-response",
        concat!(
            "{\"timestamp\":\"2026-06-30T10:01:00Z\",\"sessionId\":\"claude-dedup-1\",\"requestId\":\"req_011AAA\",\"message\":{\"id\":\"msg_011AAA\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"cache_read_input_tokens\":3}}}\n",
            "{\"timestamp\":\"2026-06-30T10:01:01Z\",\"sessionId\":\"claude-dedup-1\",\"requestId\":\"req_011AAA\",\"message\":{\"id\":\"msg_011AAA\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"cache_read_input_tokens\":3}}}\n",
            "{\"timestamp\":\"2026-06-30T10:01:02Z\",\"sessionId\":\"claude-dedup-1\",\"requestId\":\"req_011AAA\",\"isSidechain\":true,\"message\":{\"id\":\"msg_011AAA\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"cache_read_input_tokens\":3}}}\n"
        ),
        "2026-06-30T10:04:00Z",
    );

    assert_eq!(item.input_tokens, 10);
    assert_eq!(item.output_tokens, 5);
    assert_eq!(item.cache_read_tokens, 3);
    // Dedup fixes request_count implicitly: one counted usage = one request.
    assert_eq!(item.request_count, 1);
    // Duplicate records still contribute NON-usage signals: the sidechain
    // flag rode in on the third (skipped-usage) record.
    assert_eq!(
        item.origin.expect("origin forwarded").is_sidechain,
        Some(true)
    );
}

#[test]
fn claude_out_of_order_progressive_response_uses_provider_time() {
    let item = parse_one_claude_jsonl(
        "claude-progressive-provider-time",
        concat!(
            "{\"timestamp\":\"2026-09-11T08:31:20Z\",\"sessionId\":\"claude-progressive-order\",\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"work\"}}\n",
            // Fable appends the terminal observations first, then replays
            // the earlier partial states for those same provider instants.
            "{\"timestamp\":\"2026-09-11T08:31:22.985Z\",\"sessionId\":\"claude-progressive-order\",\"type\":\"assistant\",\"requestId\":\"req_progressive_order\",\"speed\":\"standard\",\"message\":{\"id\":\"msg_progressive_order\",\"model\":\"claude-fable-5-1\",\"usage\":{\"input_tokens\":32,\"output_tokens\":1026,\"cache_read_input_tokens\":960010,\"cache_creation\":{\"ephemeral_1h_input_tokens\":6006}}}}\n",
            "{\"timestamp\":\"2026-09-11T08:31:29.473Z\",\"sessionId\":\"claude-progressive-order\",\"type\":\"assistant\",\"requestId\":\"req_progressive_order\",\"speed\":\"standard\",\"message\":{\"id\":\"msg_progressive_order\",\"model\":\"claude-fable-5-1\",\"usage\":{\"input_tokens\":32,\"output_tokens\":1026,\"cache_read_input_tokens\":960010,\"cache_creation\":{\"ephemeral_1h_input_tokens\":6006}}}}\n",
            "{\"timestamp\":\"2026-09-11T08:31:22.985Z\",\"sessionId\":\"claude-progressive-order\",\"type\":\"assistant\",\"requestId\":\"req_progressive_order\",\"message\":{\"id\":\"msg_progressive_order\",\"model\":\"claude-fable-5-1\",\"usage\":{\"input_tokens\":0,\"output_tokens\":0,\"cache_read_input_tokens\":0,\"cache_creation\":{\"ephemeral_1h_input_tokens\":6006}}}}\n",
            "{\"timestamp\":\"2026-09-11T08:31:29.473Z\",\"sessionId\":\"claude-progressive-order\",\"type\":\"assistant\",\"requestId\":\"req_progressive_order\",\"message\":{\"id\":\"msg_progressive_order\",\"model\":\"claude-fable-5-1\",\"usage\":{\"input_tokens\":0,\"output_tokens\":0,\"cache_read_input_tokens\":0,\"cache_creation\":{\"ephemeral_1h_input_tokens\":6006}}}}\n"
        ),
        "2026-09-11T08:32:00Z",
    );
    assert_eq!(item.input_tokens, 32);
    assert_eq!(item.output_tokens, 1_026);
    assert_eq!(item.cache_read_tokens, 960_010);
    assert_eq!(item.cache_creation_1h_tokens, 6_006);
    assert_eq!(item.request_count, 1);
    assert_eq!(item.first_turn_context_tokens, Some(966_048));
    assert_eq!(item.peak_context_fill_tokens, Some(966_048));
    assert_eq!(item.avg_duration_ms, Some(2_985));
    assert_eq!(
        item.model_usage[0]
            .selector_context
            .get("context_bucket")
            .map(String::as_str),
        Some("long")
    );
    assert_eq!(
        item.model_usage[0]
            .selector_context
            .get("speed_mode")
            .map(String::as_str),
        Some("standard")
    );
}

#[test]
fn claude_mixed_timestamp_progressive_response_preserves_physical_order() {
    let item = parse_one_claude_jsonl(
        "claude-progressive-mixed-time",
        concat!(
            "{\"timestamp\":\"2026-09-11T08:31:20Z\",\"sessionId\":\"claude-progressive-mixed-time\",\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"work\"}}\n",
            "{\"sessionId\":\"claude-progressive-mixed-time\",\"type\":\"assistant\",\"requestId\":\"req_progressive_mixed_time\",\"message\":{\"id\":\"msg_progressive_mixed_time\",\"model\":\"claude-fable-5-1\",\"usage\":{\"input_tokens\":0,\"output_tokens\":1}}}\n",
            "{\"timestamp\":\"2026-09-11T08:31:29Z\",\"sessionId\":\"claude-progressive-mixed-time\",\"type\":\"assistant\",\"requestId\":\"req_progressive_mixed_time\",\"message\":{\"id\":\"msg_progressive_mixed_time\",\"model\":\"claude-fable-5-1\",\"usage\":{\"input_tokens\":32,\"output_tokens\":5,\"cache_read_input_tokens\":100}}}\n"
        ),
        "2026-09-11T08:32:00Z",
    );
    assert_eq!(
        (
            item.input_tokens,
            item.output_tokens,
            item.cache_read_tokens,
            item.request_count,
        ),
        (32, 5, 100, 1)
    );
    assert_eq!(item.first_turn_context_tokens, Some(132));
    assert_eq!(item.peak_context_fill_tokens, Some(132));
}

#[test]
fn claude_equal_provider_time_usage_conflict_quarantines_the_file() {
    // Legacy reported-usage body/authority assertions; `e2` emits request-owned grains.

    let root = temp_dir("claude-progressive-equal-time-conflict");
    let path = root.join("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.jsonl");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-08-02T10:00:01Z\",\"sessionId\":\"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\",\"requestId\":\"req_conflict\",\"message\":{\"id\":\"msg_conflict\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":10,\"output_tokens\":3}}}\n",
            "{\"timestamp\":\"2026-08-02T10:00:01+00:00\",\"sessionId\":\"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\",\"requestId\":\"req_conflict\",\"message\":{\"id\":\"msg_conflict\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":11,\"output_tokens\":2}}}\n"
        ),
    )
    .expect("write fixture");
    writeln!(fs::OpenOptions::new().append(true).open(&path).unwrap(), "{}",
        json!({"timestamp":"2026-08-02T10:00:03Z","sessionId":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "type":"assistant","requestId":"req_healthy","message":{"id":"msg_healthy",
            "model":"claude-opus-4-8","usage":{"input_tokens":7,"output_tokens":3}}})).unwrap();
    let mut index =
        crate::snapshots::e2_pipeline_scan_fixture::ordinary_index(ScanIndex::default());
    let scan = scan_source_roots_with_test_limit(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&root),
        &mut index,
        "2026-08-09T10:01:00Z",
        365,
        10,
    )
    .expect("scan");
    assert_eq!(scan.snapshots.len(), 1);
    assert_eq!(
        (
            scan.snapshots[0].input_tokens,
            scan.snapshots[0].output_tokens
        ),
        (7, 3)
    );
    // One conflicting response is dropped, comprising two physical rows.
    assert_eq!(scan.recognized_usage_drop_count, 1);
    assert_eq!(scan.dropped_usage_record_count, 1);
    assert!(!index
        .confirmed_empty_files
        .contains(&local_index_key(&path)));
    let _ = fs::remove_dir_all(root);

    // Control: a true chronological regression (a later provider time
    // whose output shrinks) is a usage conflict too and quarantines the file.
    let root = temp_dir("claude-progressive-conflict");
    let path = root.join("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.jsonl");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-08-02T10:00:01Z\",\"sessionId\":\"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\",\"requestId\":\"req_conflict\",\"message\":{\"id\":\"msg_conflict\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":10,\"output_tokens\":9}}}\n",
            "{\"timestamp\":\"2026-08-02T10:00:02Z\",\"sessionId\":\"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\",\"requestId\":\"req_conflict\",\"message\":{\"id\":\"msg_conflict\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":11,\"output_tokens\":8}}}\n"
        ),
    )
    .expect("write fixture");
    writeln!(fs::OpenOptions::new().append(true).open(&path).unwrap(), "{}",
        json!({"timestamp":"2026-08-02T10:00:03Z","sessionId":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "type":"assistant","requestId":"req_healthy","message":{"id":"msg_healthy",
            "model":"claude-opus-4-8","usage":{"input_tokens":7,"output_tokens":3}}})).unwrap();
    let mut index =
        crate::snapshots::e2_pipeline_scan_fixture::ordinary_index(ScanIndex::default());
    let scan = scan_source_roots_with_test_limit(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&root),
        &mut index,
        "2026-08-09T10:01:00Z",
        365,
        10,
    )
    .expect("scan");
    assert_eq!(scan.snapshots.len(), 1);
    assert_eq!(
        (
            scan.snapshots[0].input_tokens,
            scan.snapshots[0].output_tokens
        ),
        (7, 3)
    );
    assert!(scan.recognized_usage_drop_count > 0);
    assert!(!index
        .confirmed_empty_files
        .contains(&local_index_key(&path)));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn claude_explicit_fork_excludes_copied_history_from_every_session_metric() {
    let root = temp_dir("claude-explicit-fork");
    let path = root.join("bbbbbbbb-cccc-dddd-eeee-ffffffffffff.jsonl");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-08-01T08:00:00Z\",\"uuid\":\"copied-user\",\"sessionId\":\"bbbbbbbb-cccc-dddd-eeee-ffffffffffff\",\"forkedFrom\":{\"sessionId\":\"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\",\"messageUuid\":\"original-user\"},\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"copied title\"}}\n",
            "{\"timestamp\":\"2026-08-01T08:00:02Z\",\"uuid\":\"copied-assistant\",\"sessionId\":\"bbbbbbbb-cccc-dddd-eeee-ffffffffffff\",\"forkedFrom\":{\"sessionId\":\"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\",\"messageUuid\":\"original-assistant\"},\"type\":\"assistant\",\"requestId\":\"req_copied\",\"message\":{\"id\":\"msg_copied\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":1000,\"output_tokens\":500,\"cache_read_input_tokens\":10000}}}\n",
            "{\"timestamp\":\"2026-08-01T08:00:03Z\",\"uuid\":\"copied-compact\",\"sessionId\":\"bbbbbbbb-cccc-dddd-eeee-ffffffffffff\",\"forkedFrom\":{\"sessionId\":\"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\",\"messageUuid\":\"original-compact\"},\"type\":\"system\",\"subtype\":\"compact_boundary\"}\n",
            "{\"timestamp\":\"2026-08-02T08:00:00Z\",\"sessionId\":\"bbbbbbbb-cccc-dddd-eeee-ffffffffffff\",\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"owned branch work\"}}\n",
            "{\"timestamp\":\"2026-08-02T08:00:04Z\",\"sessionId\":\"bbbbbbbb-cccc-dddd-eeee-ffffffffffff\",\"type\":\"assistant\",\"requestId\":\"req_owned\",\"message\":{\"id\":\"msg_owned\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":12,\"output_tokens\":7,\"cache_read_input_tokens\":20}}}\n"
        ),
    )
    .expect("write fixture");
    let item = parse_claude_code_jsonl_file(&path, "2026-08-02T08:01:00Z", "fp".into())
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot");
    assert_eq!(item.input_tokens, 12);
    assert_eq!(item.output_tokens, 7);
    assert_eq!(item.cache_read_tokens, 20);
    assert_eq!(item.request_count, 1);
    assert_eq!(
        item.source_started_at.as_deref(),
        Some("2026-08-02T08:00:00Z")
    );
    assert_eq!(item.compaction_count, Some(0));
    assert_eq!(
        item.session_display_name.as_deref(),
        Some("owned branch work")
    );
    assert_eq!(item.usage_accounting_contract, None);
    assert!(!item.claude_usage_request_ids.contains("req_copied"));
    assert!(item.claude_usage_request_ids.contains("req_owned"));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn claude_malformed_fork_marker_fails_closed_without_confirming_empty() {
    let root = temp_dir("claude-malformed-fork-marker");
    let path = root.join("bbbbbbbb-cccc-dddd-eeee-ffffffffffff.jsonl");
    fs::write(
        &path,
        "{\"timestamp\":\"2026-08-01T08:00:02Z\",\"sessionId\":\"bbbbbbbb-cccc-dddd-eeee-ffffffffffff\",\"forkedFrom\":{\"sessionId\":\"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\"},\"type\":\"assistant\",\"requestId\":\"req_unknown\",\"message\":{\"id\":\"msg_unknown\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":100,\"output_tokens\":50}}}\n",
    )
    .expect("write fixture");
    let mut index = ScanIndex::default();
    let scan = scan_source_roots_with_test_limit(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&root),
        &mut index,
        "2026-08-09T08:01:00Z",
        365,
        10,
    )
    .expect("scan");
    assert!(scan.snapshots.is_empty());
    assert!(scan.recognized_usage_drop_count > 0);
    assert!(!index
        .confirmed_empty_files
        .contains(&local_index_key(&path)));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn claude_explicit_fork_with_zero_owned_usage_is_confirmed_empty() {
    let root = temp_dir("claude-explicit-fork-empty");
    let path = root.join("cccccccc-dddd-eeee-ffff-000000000000.jsonl");
    fs::write(
        &path,
        "{\"timestamp\":\"2026-08-01T08:00:02Z\",\"uuid\":\"copy\",\"sessionId\":\"cccccccc-dddd-eeee-ffff-000000000000\",\"forkedFrom\":{\"sessionId\":\"bbbbbbbb-cccc-dddd-eeee-ffffffffffff\",\"messageUuid\":\"original\"},\"type\":\"assistant\",\"requestId\":\"req_copy\",\"message\":{\"id\":\"msg_copy\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":100,\"output_tokens\":50}}}\n",
    )
    .expect("write fixture");
    let mut index = ScanIndex::default();
    let scan = scan_source_roots_with_test_limit(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&root),
        &mut index,
        "2026-08-09T08:01:00Z",
        365,
        10,
    )
    .expect("scan");
    assert!(scan.snapshots.is_empty());
    assert_eq!(scan.recognized_usage_drop_count, 0);
    assert!(index
        .confirmed_empty_files
        .contains(&local_index_key(&path)));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn claude_fork_of_fork_counts_only_the_leaf_owned_response() {
    let path = temp_file("claude-fork-of-fork");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-08-02T11:00:00Z\",\"sessionId\":\"leaf\",\"forkedFrom\":{\"sessionId\":\"middle\",\"messageUuid\":\"middle-copy\"},\"requestId\":\"req_inherited\",\"message\":{\"id\":\"msg_inherited\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":90,\"output_tokens\":45}}}\n",
            "{\"timestamp\":\"2026-08-02T11:00:01Z\",\"sessionId\":\"leaf\",\"requestId\":\"req_leaf\",\"message\":{\"id\":\"msg_leaf\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":9,\"output_tokens\":4}}}\n"
        ),
    )
    .expect("write fixture");
    let item = parse_claude_code_jsonl_file(&path, "2026-08-02T11:01:00Z", "fp".into())
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot");
    assert_eq!(
        (item.input_tokens, item.output_tokens, item.request_count),
        (9, 4, 1)
    );
    assert_eq!(item.usage_accounting_contract, None);
    let _ = fs::remove_file(path);
}

#[test]
fn claude_code_usage_without_ids_counts_each_line() {
    // No message.id and no requestId: nothing to dedup on, so identical
    // usage on consecutive lines still counts per line (legacy behavior).
    let item = parse_one_claude_jsonl(
        "claude-dedup-no-ids",
        concat!(
            "{\"timestamp\":\"2026-06-30T12:01:00Z\",\"sessionId\":\"claude-dedup-3\",\"message\":{\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}}\n",
            "{\"timestamp\":\"2026-06-30T12:02:00Z\",\"sessionId\":\"claude-dedup-3\",\"message\":{\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}}\n"
        ),
        "2026-06-30T12:04:00Z",
    );

    assert_eq!(item.input_tokens, 20);
    assert_eq!(item.output_tokens, 10);
    assert_eq!(item.request_count, 2);
    assert_eq!(item.usage_accounting_contract, None);
}

#[test]
fn claude_code_single_id_fallbacks_resolve_progressive_responses() {
    let path = temp_file("claude-dedup-single-ids");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-06-30T12:01:00Z\",\"sessionId\":\"claude-dedup-single\",\"message\":{\"id\":\"msg_only\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":10,\"output_tokens\":2}}}\n",
            "{\"timestamp\":\"2026-06-30T12:01:01Z\",\"sessionId\":\"claude-dedup-single\",\"message\":{\"id\":\"msg_only\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}}\n",
            "{\"timestamp\":\"2026-06-30T12:02:00Z\",\"sessionId\":\"claude-dedup-single\",\"requestId\":\"req_only\",\"message\":{\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":7,\"output_tokens\":1}}}\n",
            "{\"timestamp\":\"2026-06-30T12:02:01Z\",\"sessionId\":\"claude-dedup-single\",\"requestId\":\"req_only\",\"message\":{\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":7,\"output_tokens\":4}}}\n"
        ),
    )
    .expect("write fixture");
    let item = parse_claude_code_jsonl_file(&path, "2026-06-30T12:04:00Z", "fp".into())
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot");
    assert_eq!(
        (item.input_tokens, item.output_tokens, item.request_count),
        (17, 9, 2)
    );
    assert_eq!(item.usage_accounting_contract, None);
    let _ = fs::remove_file(path);
}

#[test]
fn claude_resume_appends_owned_responses_to_the_same_session_once() {
    let path = temp_file("claude-resume-same-session");
    let first = concat!(
        "{\"timestamp\":\"2026-08-02T12:00:00Z\",\"type\":\"user\",\"sessionId\":\"resume-1\",\"message\":{\"role\":\"user\",\"content\":\"first\"}}\n",
        "{\"timestamp\":\"2026-08-02T12:00:01Z\",\"type\":\"assistant\",\"sessionId\":\"resume-1\",\"requestId\":\"req_first\",\"message\":{\"id\":\"msg_first\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":10,\"output_tokens\":3}}}\n"
    );
    fs::write(&path, first).expect("write first run");
    let first_item = parse_claude_code_jsonl_file(&path, "2026-08-02T12:01:00Z", "fp1".into())
        .expect("parse first")
        .into_iter()
        .next()
        .expect("first snapshot");
    assert_eq!(
        (
            first_item.input_tokens,
            first_item.output_tokens,
            first_item.request_count
        ),
        (10, 3, 1)
    );

    fs::write(
        &path,
        format!(
            "{first}{}",
            concat!(
                "{\"timestamp\":\"2026-08-02T13:00:00Z\",\"type\":\"user\",\"sessionId\":\"resume-1\",\"message\":{\"role\":\"user\",\"content\":\"resume\"}}\n",
                "{\"timestamp\":\"2026-08-02T13:00:02Z\",\"type\":\"assistant\",\"sessionId\":\"resume-1\",\"requestId\":\"req_second\",\"message\":{\"id\":\"msg_second\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":20,\"output_tokens\":7}}}\n"
            )
        ),
    )
    .expect("append resumed run");
    let resumed = parse_claude_code_jsonl_file(&path, "2026-08-02T13:01:00Z", "fp2".into())
        .expect("parse resumed")
        .into_iter()
        .next()
        .expect("resumed snapshot");
    assert_eq!(resumed.source_session_id, "resume-1");
    assert_eq!(
        (
            resumed.input_tokens,
            resumed.output_tokens,
            resumed.request_count
        ),
        (30, 10, 2)
    );
    // No explicit modern fork proof exists for this historical-style top
    // fixture, so exact response accounting does not overclaim ownership.
    assert_eq!(resumed.usage_accounting_contract, None);
    let _ = fs::remove_file(path);
}

#[test]
fn claude_code_same_message_id_different_request_id_counts_separately() {
    // Conservative pair-keying: identical message.id under different
    // requestIds is treated as two distinct API responses (e.g. a retry).
    let item = parse_one_claude_jsonl(
        "claude-dedup-pair-key",
        concat!(
            "{\"timestamp\":\"2026-06-30T13:01:00Z\",\"sessionId\":\"claude-dedup-4\",\"requestId\":\"req_011AAA\",\"message\":{\"id\":\"msg_011AAA\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}}\n",
            "{\"timestamp\":\"2026-06-30T13:02:00Z\",\"sessionId\":\"claude-dedup-4\",\"requestId\":\"req_011BBB\",\"message\":{\"id\":\"msg_011AAA\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}}\n"
        ),
        "2026-06-30T13:04:00Z",
    );

    assert_eq!(item.input_tokens, 20);
    assert_eq!(item.output_tokens, 10);
    assert_eq!(item.request_count, 2);
}

#[test]
fn claude_code_context_posture_reads_iterations_when_top_level_is_zero() {
    // Verbatim first assistant record of resumed session
    // d0d65dac-58ed-4efc-98a9-26a455bc2a5f (line 8 of its transcript), the
    // shape that produced a 532x-low baseline. Every top-level prompt field
    // is zero, but `cache_creation.ephemeral_1h_input_tokens` is 1,684 — so
    // the top-level formula returns 1,684, which is POSITIVE and therefore
    // was accepted as the session's first-turn baseline. The prompt the
    // model actually saw is in `iterations[0]`: 2 + 894,911 + 1,684.
    let item = parse_one_claude_jsonl(
        "claude-posture-iterations-zero-top-level",
        concat!(
            "{\"timestamp\":\"2026-08-11T09:00:00Z\",\"sessionId\":\"d0d65dac-58ed-4efc-98a9-26a455bc2a5f\",\"requestId\":\"req_011ZERO\",\"message\":{\"id\":\"msg_011ZERO\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":0,\"cache_creation_input_tokens\":0,\"cache_read_input_tokens\":0,\"output_tokens\":0,\"cache_creation\":{\"ephemeral_1h_input_tokens\":1684,\"ephemeral_5m_input_tokens\":0},\"iterations\":[{\"input_tokens\":2,\"output_tokens\":312,\"cache_read_input_tokens\":894911,\"cache_creation_input_tokens\":1684,\"cache_creation\":{\"ephemeral_5m_input_tokens\":0,\"ephemeral_1h_input_tokens\":1684},\"type\":\"message\"}]}}}\n",
            // A later, smaller healthy turn: the peak must stay on the
            // iterations-derived value above, not fall to this one.
            "{\"timestamp\":\"2026-08-11T09:01:00Z\",\"sessionId\":\"d0d65dac-58ed-4efc-98a9-26a455bc2a5f\",\"requestId\":\"req_011NEXT\",\"message\":{\"id\":\"msg_011NEXT\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":4,\"output_tokens\":90,\"cache_read_input_tokens\":900000,\"cache_creation\":{\"ephemeral_5m_input_tokens\":0,\"ephemeral_1h_input_tokens\":2000},\"iterations\":[{\"input_tokens\":4,\"output_tokens\":90,\"cache_read_input_tokens\":900000,\"cache_creation\":{\"ephemeral_5m_input_tokens\":0,\"ephemeral_1h_input_tokens\":2000},\"type\":\"message\"}]}}}\n"
        ),
        "2026-08-11T09:05:00Z",
    );

    assert_eq!(item.first_turn_context_tokens, Some(896_597));
    // The exact figure this session used to report.
    assert_ne!(item.first_turn_context_tokens, Some(1_684));
    assert_eq!(item.peak_context_fill_tokens, Some(902_004));

    // Billing takes, per kind, the larger of the top level and the
    // iterations' sum: the zeroed record counts what only `iterations[]`
    // states, and its 1,684 cache write once, not twice.
    assert_eq!(item.input_tokens, 6);
    assert_eq!(item.cache_read_tokens, 1_794_911);
    assert_eq!(item.cache_creation_1h_tokens, 3_684);
    assert_eq!(item.output_tokens, 402);
    assert_eq!(item.request_count, 2);
}

#[test]
fn claude_code_context_posture_takes_max_iteration_not_the_sum() {
    // A response spanning several API calls carries one `iterations[]` entry
    // per call, each with its own prompt. Figures are the real ones from
    // session 2418d953: top level 708,733 (it tracks only one of the calls),
    // iterations of 879,891 and 708,526.
    //
    // The watermark models ONE prompt, so the answer is the largest
    // iteration. Summing would post 1,588,417 — past the 1M window for a
    // response whose biggest prompt was 879,891.
    let item = parse_one_claude_jsonl(
        "claude-posture-multi-iteration",
        "{\"timestamp\":\"2026-08-12T09:00:00Z\",\"sessionId\":\"claude-posture-multi\",\"requestId\":\"req_011MULTI\",\"message\":{\"id\":\"msg_011MULTI\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":3,\"output_tokens\":210,\"cache_read_input_tokens\":706730,\"cache_creation\":{\"ephemeral_5m_input_tokens\":2000,\"ephemeral_1h_input_tokens\":0},\"iterations\":[{\"input_tokens\":5,\"output_tokens\":120,\"cache_read_input_tokens\":875886,\"cache_creation\":{\"ephemeral_5m_input_tokens\":4000,\"ephemeral_1h_input_tokens\":0},\"type\":\"message\"},{\"input_tokens\":3,\"output_tokens\":90,\"cache_read_input_tokens\":706523,\"cache_creation\":{\"ephemeral_5m_input_tokens\":2000,\"ephemeral_1h_input_tokens\":0},\"type\":\"message\"}]}}}\n",
        "2026-08-12T09:05:00Z",
    );

    assert_eq!(item.first_turn_context_tokens, Some(879_891));
    assert_eq!(item.peak_context_fill_tokens, Some(879_891));
    // Neither the sum of the iterations nor the top-level-only figure.
    assert_ne!(item.peak_context_fill_tokens, Some(1_588_417));
    assert_ne!(item.peak_context_fill_tokens, Some(708_733));

    // Billing counts both calls (the iterations' sum beats the top level),
    // still as one response.
    assert_eq!(item.input_tokens, 8);
    assert_eq!(item.cache_read_tokens, 1_582_409);
    assert_eq!(item.cache_creation_5m_tokens, 6_000);
    assert_eq!(item.request_count, 1);
}

#[test]
fn claude_code_context_posture_keeps_the_larger_top_level_over_iterations() {
    // The reverse disagreement, also real (session 58e9c6bc): the top level
    // reports 104,266 while the two iterations report 82,241 and 82,222. The
    // reconciliation is a MAX against the top level, not a replacement of
    // it, so the larger top-level figure survives.
    let item = parse_one_claude_jsonl(
        "claude-posture-top-level-wins",
        "{\"timestamp\":\"2026-08-13T09:00:00Z\",\"sessionId\":\"claude-posture-top-wins\",\"requestId\":\"req_011TOP\",\"message\":{\"id\":\"msg_011TOP\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":6,\"output_tokens\":140,\"cache_read_input_tokens\":102260,\"cache_creation\":{\"ephemeral_5m_input_tokens\":2000,\"ephemeral_1h_input_tokens\":0},\"iterations\":[{\"input_tokens\":5,\"output_tokens\":70,\"cache_read_input_tokens\":80236,\"cache_creation\":{\"ephemeral_5m_input_tokens\":2000,\"ephemeral_1h_input_tokens\":0},\"type\":\"message\"},{\"input_tokens\":4,\"output_tokens\":70,\"cache_read_input_tokens\":80218,\"cache_creation\":{\"ephemeral_5m_input_tokens\":2000,\"ephemeral_1h_input_tokens\":0},\"type\":\"message\"}]}}}\n",
        "2026-08-13T09:05:00Z",
    );

    assert_eq!(item.first_turn_context_tokens, Some(104_266));
    assert_eq!(item.peak_context_fill_tokens, Some(104_266));
    assert_ne!(item.peak_context_fill_tokens, Some(82_241));
}

#[test]
fn claude_code_parser_pairs_compaction_summary_through_its_parent_chain() {
    let item = parse_claude_compaction_fixture(
        "claude-compaction-structural-pair",
        &[
            "{\"timestamp\":\"2026-10-20T09:00:00Z\",\"sessionId\":\"claude-pair\",\"requestId\":\"req_pair_1\",\"message\":{\"id\":\"msg_pair_1\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":50,\"output_tokens\":5}}}",
            // Current provider shape: boundary, attachment chain, then the
            // summary 600 ms earlier than the boundary it descends from.
            "{\"timestamp\":\"2026-10-20T09:01:00.600Z\",\"uuid\":\"boundary-1\",\"parentUuid\":null,\"logicalParentUuid\":\"msg-1\",\"sessionId\":\"claude-pair\",\"type\":\"system\",\"subtype\":\"compact_boundary\",\"compactMetadata\":{\"trigger\":\"auto\",\"preTokens\":900000,\"postTokens\":100000,\"durationMs\":20}}",
            "{\"timestamp\":\"2026-10-20T09:01:00.601Z\",\"uuid\":\"attachment-1\",\"parentUuid\":\"boundary-1\",\"sessionId\":\"claude-pair\",\"type\":\"attachment\"}",
            "{\"timestamp\":\"2026-10-20T09:01:00.602Z\",\"uuid\":\"attachment-2\",\"parentUuid\":\"attachment-1\",\"sessionId\":\"claude-pair\",\"type\":\"attachment\"}",
            "{\"timestamp\":\"2026-10-20T09:01:00Z\",\"uuid\":\"summary-1\",\"parentUuid\":\"attachment-2\",\"sessionId\":\"claude-pair\",\"type\":\"user\",\"isCompactSummary\":true,\"isVisibleInTranscriptOnly\":true,\"message\":{\"role\":\"user\",\"content\":\"summary\"}}",
            // Ten minutes later: a second compaction whose summary links
            // directly and sits 5 s away, outside the time fallback.
            "{\"timestamp\":\"2026-10-20T09:11:05Z\",\"uuid\":\"boundary-2\",\"parentUuid\":null,\"logicalParentUuid\":\"msg-2\",\"sessionId\":\"claude-pair\",\"type\":\"system\",\"subtype\":\"compact_boundary\",\"compactMetadata\":{\"trigger\":\"auto\",\"preTokens\":800000,\"postTokens\":90000,\"durationMs\":30}}",
            "{\"timestamp\":\"2026-10-20T09:11:00Z\",\"uuid\":\"summary-2\",\"parentUuid\":\"boundary-2\",\"sessionId\":\"claude-pair\",\"type\":\"user\",\"isCompactSummary\":true,\"isVisibleInTranscriptOnly\":true,\"message\":{\"role\":\"user\",\"content\":\"summary\"}}",
        ],
    );

    assert_eq!(item.compaction_count, Some(2));
    // Time and sizes come from each boundary, never its summary.
    assert_eq!(
        item.compaction_timestamps,
        vec![
            "2026-10-20T09:01:00.600Z".to_string(),
            "2026-10-20T09:11:05Z".to_string(),
        ]
    );
    assert_eq!(item.compaction_total_pre_tokens, Some(1_700_000));
    assert_eq!(item.compaction_total_post_tokens, Some(190_000));
    assert_eq!(item.compaction_total_duration_ms, Some(50));
}

fn parse_claude_compaction_fixture(name: &str, lines: &[&str]) -> SnapshotItem {
    let path = temp_file(name);
    fs::write(
        &path,
        lines
            .iter()
            .map(|line| format!("{line}\n"))
            .collect::<String>(),
    )
    .expect("write fixture");
    let item = parse_claude_code_jsonl_file(
        &path,
        "2026-10-20T12:00:00Z",
        "file-fingerprint".to_string(),
    )
    .expect("parse")
    .into_iter()
    .next()
    .expect("snapshot");
    let _ = fs::remove_file(path);
    item
}

fn claude_sized_request(timestamp: &str, request: &str, input_tokens: u64) -> String {
    format!(
        "{{\"timestamp\":\"{timestamp}\",\"sessionId\":\"claude-sizes\",\"type\":\"assistant\",\"requestId\":\"{request}\",\"message\":{{\"id\":\"msg_{request}\",\"model\":\"claude-opus-4-8\",\"usage\":{{\"input_tokens\":{input_tokens},\"output_tokens\":1}}}}}}"
    )
}

fn claude_sized_boundary(timestamp: &str, trigger: &str) -> String {
    format!(
        "{{\"timestamp\":\"{timestamp}\",\"sessionId\":\"claude-sizes\",\"type\":\"system\",\"subtype\":\"compact_boundary\",\"compactMetadata\":{{\"trigger\":\"{trigger}\",\"preTokens\":1}}}}"
    )
}

/// Builds the compaction scalars with every boundary and request owned.
fn rebuild_all_owned(item: &mut SnapshotItem) {
    let boundaries = item.claude_context_curve_boundaries.clone();
    let mut owned = item
        .claude_usage_occurrences
        .values()
        .cloned()
        .collect::<Vec<_>>();
    owned.sort_by_key(|occurrence| occurrence.sequence);
    let _ = set_claude_compaction_scalars(item, &boundaries, owned.iter(), true, |_| true);
}

/// [behaviour] Events use owned request sizes and preserve automatic triggers across breaks.
#[test]
fn claude_compaction_events_take_owned_sizes_and_trigger() {
    let lines = [
        claude_sized_request("2026-10-20T10:00:00Z", "req_s1", 100_000),
        // Zero-size requests are never a before or an after.
        claude_sized_request("2026-10-20T10:01:00Z", "req_s2", 0),
        claude_sized_boundary("2026-10-20T10:02:00Z", "manual"),
        claude_sized_request("2026-10-20T10:03:00Z", "req_s3", 0),
        claude_sized_request("2026-10-20T10:04:00Z", "req_s4", 30_000),
        claude_sized_request("2026-10-20T10:05:00Z", "req_s5", 150_000),
        claude_sized_boundary("2026-10-20T11:00:00Z", "auto"),
        claude_sized_request("2026-10-20T11:00:30Z", "req_s6", 40_000),
        // Claude Code's own idle marker.
        claude_sized_boundary("2026-10-20T11:01:00Z", "idle"),
        claude_sized_request("2026-10-20T11:02:00Z", "req_s7", 45_000),
        // A legacy summary alone is an event with no trigger.
        "{\"timestamp\":\"2026-10-20T11:03:00Z\",\"uuid\":\"summary-alone\",\"parentUuid\":\"unrelated\",\"sessionId\":\"claude-sizes\",\"type\":\"user\",\"isCompactSummary\":true,\"isVisibleInTranscriptOnly\":true,\"message\":{\"role\":\"user\",\"content\":\"summary\"}}".to_string(),
        // Two minutes after the last request: automatic, after pending.
        claude_sized_boundary("2026-10-20T11:04:00Z", "auto"),
    ];
    let lines = lines.iter().map(String::as_str).collect::<Vec<_>>();
    let mut item = parse_claude_compaction_fixture("claude-compaction-sizes", &lines);
    // finish() never builds Claude sizes or points; only the fold does.
    assert_eq!(item.claude_context_curve_boundaries.len(), 5);
    assert!(item.compaction_events.is_empty());
    assert!(item.local_context_points.is_empty());

    rebuild_all_owned(&mut item);

    // The request index counts the positive requests at or before the
    // marker: zero-size requests are never counted.
    let event = |at: &str, before, after, index, trigger: Option<&str>| SnapshotCompactionEvent {
        at: at.to_string(),
        before,
        after,
        request_index: Some(index),
        trigger: trigger.map(str::to_string),
    };
    assert_eq!(
        item.compaction_events,
        vec![
            event(
                "2026-10-20T10:02:00Z",
                Some(100_000),
                Some(30_000),
                1,
                Some("manual")
            ),
            event(
                "2026-10-20T11:00:00Z",
                Some(150_000),
                Some(40_000),
                3,
                Some("auto")
            ),
            event(
                "2026-10-20T11:01:00Z",
                Some(40_000),
                Some(45_000),
                4,
                Some("idle")
            ),
            event("2026-10-20T11:03:00Z", Some(45_000), None, 5, None),
            event("2026-10-20T11:04:00Z", Some(45_000), None, 5, Some("auto")),
        ]
    );
    assert_eq!(item.context_request_count, Some(5));
    assert_eq!(
        item.compaction_events
            .iter()
            .map(|event| event.at.clone())
            .collect::<Vec<_>>(),
        item.compaction_timestamps
    );
    assert_eq!(item.compaction_count, Some(5));

    // The helper reads the owned requests in any order.
    let (reversed, id_less, counted) = super::compaction_events::claude_compaction_events(
        &item.claude_context_curve_boundaries,
        &paired_claude_legacy_compactions(&item.claude_context_curve_boundaries),
        item.claude_usage_occurrences.values().rev(),
    );
    assert_eq!(reversed, item.compaction_events);
    assert_eq!(id_less, Default::default());
    assert_eq!(counted, 5);

    // Local points: the same requests as first/peak/last, in order.
    let seconds = |at: &str| {
        u32::try_from(
            OffsetDateTime::parse(at, &Rfc3339)
                .unwrap()
                .unix_timestamp(),
        )
        .unwrap()
    };
    assert_eq!(
        item.local_context_points
            .iter()
            .map(|point| (point.at_unix_seconds, point.prompt_tokens))
            .collect::<Vec<_>>(),
        vec![
            (seconds("2026-10-20T10:00:00Z"), 100_000),
            (seconds("2026-10-20T10:04:00Z"), 30_000),
            (seconds("2026-10-20T10:05:00Z"), 150_000),
            (seconds("2026-10-20T11:02:00Z"), 45_000),
        ]
    );

    // Once the next owned request is seen, the pending afters fill.
    let mut grown_lines = lines.clone();
    let next = claude_sized_request("2026-10-20T11:05:00Z", "req_s8", 47_000);
    grown_lines.push(&next);
    let mut grown = parse_claude_compaction_fixture("claude-compaction-sizes-grown", &grown_lines);
    rebuild_all_owned(&mut grown);
    assert_eq!(grown.compaction_events[3].after, Some(47_000));
    assert_eq!(grown.compaction_events[4].after, Some(47_000));
    assert_eq!(grown.compaction_events[..3], item.compaction_events[..3]);

    // The clear drops sizes and points with the rest of the tuple.
    clear_claude_context_posture(&mut item);
    assert!(item.compaction_events.is_empty());
    assert!(item.local_context_points.is_empty());
    assert!(item.compaction_timestamps.is_empty());
}

#[test]
fn claude_context_posture_missing_predecessor_does_not_own_copied_prefix() {
    let path = temp_file("claude-context-curve-missing-predecessor");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-08-20T11:00:59Z\",\"sessionId\":\"fable-takeover\",\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"copied prompt\"}}\n",
            "{\"timestamp\":\"2026-08-20T11:01:00Z\",\"sessionId\":\"fable-takeover\",\"type\":\"assistant\",\"requestId\":\"req_copied_unique\",\"message\":{\"id\":\"msg_copied_unique\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":10,\"cache_read_input_tokens\":895000,\"output_tokens\":2}}}\n",
            "{\"timestamp\":\"2026-08-20T11:01:30Z\",\"sessionId\":\"fable-takeover\",\"type\":\"system\",\"subtype\":\"compact_boundary\",\"compactMetadata\":{\"trigger\":\"auto\",\"preTokens\":895010,\"postTokens\":100000,\"durationMs\":20}}\n",
            "{\"timestamp\":\"2026-08-20T11:01:59Z\",\"sessionId\":\"fable-takeover\",\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"owned prompt\"}}\n",
            "{\"timestamp\":\"2026-08-20T11:02:00Z\",\"sessionId\":\"fable-takeover\",\"type\":\"assistant\",\"requestId\":\"req_owned_unique\",\"message\":{\"id\":\"msg_owned_unique\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":20,\"cache_read_input_tokens\":100,\"output_tokens\":3}}}\n"
        ),
    )
    .expect("write fixture");
    let mut items = parse_claude_code_jsonl_file(
        &path,
        "2026-08-20T11:04:00Z",
        "curve-fingerprint".to_string(),
    )
    .expect("parse");
    assert_eq!(items[0].first_turn_context_tokens, Some(895_010));
    assert_eq!(items[0].peak_context_fill_tokens, Some(895_010));
    assert_eq!(items[0].compaction_count, Some(1));
    assert_eq!(items[0].avg_duration_ms, Some(1_000));
    assert_eq!(items[0].max_duration_ms, Some(1_000));
    let api_report = crate::claude_local_otel::ClaudeLocalOtelLoadReport {
        evidence: BTreeMap::new(),
        health: Default::default(),
    };
    apply_claude_reported_usage_with_index(
        &mut items,
        &api_report,
        &crate::claude_local_otel::ClaudeTraceOwnershipLoadReport::default(),
        &mut ScanIndex::default(),
    );
    assert_eq!(items[0].first_turn_context_tokens, None);
    assert_eq!(items[0].peak_context_fill_tokens, None);
    assert_eq!(items[0].last_turn_context_tokens, None);
    assert_eq!(items[0].compaction_count, None);
    assert!(items[0].compaction_timestamps.is_empty());
    assert_eq!(items[0].compaction_total_pre_tokens, None);
    assert_eq!(items[0].compaction_total_post_tokens, None);
    assert_eq!(items[0].compaction_total_duration_ms, None);
    assert_eq!(items[0].avg_duration_ms, Some(1_000));
    assert_eq!(items[0].max_duration_ms, Some(1_000));
    let _ = fs::remove_file(path);
}

#[test]
fn codex_parser_derives_context_posture_watermarks() {
    // Codex reports each response's own usage in `last_token_usage`, so the
    // watermarks come from there. Shapes asserted, in file order:
    //   * turn 1 (22817) sets the first-turn baseline,
    //   * turn 2 (33205) raises the peak,
    //   * a DUPLICATE of turn 2 must be idempotent (max/first, not a sum),
    //   * turn 3 (45272) is the session peak,
    //   * the zero-usage event Codex emits at a compaction is ignored,
    //   * the post-compaction turn (25182) drops well below the peak, which
    //     must retain the pre-compaction high-water mark.
    let item = parse_one_codex_jsonl(
        "codex-context-posture",
        concat!(
            "{\"timestamp\":\"2026-07-17T03:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019f6d5f-abbf-7502-9448-a68952e2c988\"}}\n",
            "{\"timestamp\":\"2026-07-17T03:01:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":22817,\"cached_input_tokens\":9984,\"output_tokens\":440},\"last_token_usage\":{\"input_tokens\":22817,\"cached_input_tokens\":9984,\"output_tokens\":440},\"model_context_window\":258400,\"model\":\"gpt-5.5\"}}}\n",
            "{\"timestamp\":\"2026-07-17T03:02:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":56022,\"cached_input_tokens\":32256,\"output_tokens\":921},\"last_token_usage\":{\"input_tokens\":33205,\"cached_input_tokens\":22272,\"output_tokens\":481},\"model_context_window\":258400,\"model\":\"gpt-5.5\"}}}\n",
            "{\"timestamp\":\"2026-07-17T03:02:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":56022,\"cached_input_tokens\":32256,\"output_tokens\":921},\"last_token_usage\":{\"input_tokens\":33205,\"cached_input_tokens\":22272,\"output_tokens\":481},\"model_context_window\":258400,\"model\":\"gpt-5.5\"}}}\n",
            "{\"timestamp\":\"2026-07-17T03:03:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":101294,\"cached_input_tokens\":75008,\"output_tokens\":1165},\"last_token_usage\":{\"input_tokens\":45272,\"cached_input_tokens\":42752,\"output_tokens\":244},\"model_context_window\":258400,\"model\":\"gpt-5.5\"}}}\n",
            "{\"timestamp\":\"2026-07-17T03:04:00Z\",\"type\":\"compacted\",\"payload\":{\"message\":\"\",\"replacement_history\":[]}}\n",
            "{\"timestamp\":\"2026-07-17T03:04:01Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":101294,\"cached_input_tokens\":75008,\"output_tokens\":1165},\"last_token_usage\":{\"input_tokens\":0,\"cached_input_tokens\":0,\"output_tokens\":0},\"model_context_window\":258400,\"model\":\"gpt-5.5\"}}}\n",
            "{\"timestamp\":\"2026-07-17T03:04:02Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"context_compacted\"}}\n",
            "{\"timestamp\":\"2026-07-17T03:05:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":126476,\"cached_input_tokens\":97280,\"output_tokens\":1300},\"last_token_usage\":{\"input_tokens\":25182,\"cached_input_tokens\":22272,\"output_tokens\":135},\"model_context_window\":258400,\"model\":\"gpt-5.5\"}}}\n"
        ),
        "2026-07-17T03:06:00Z",
        "file-fingerprint".to_string(),
    );

    assert_eq!(item.first_turn_context_tokens, Some(22817));
    assert_eq!(item.peak_context_fill_tokens, Some(45272));
    // The `compacted` rollout record and its paired `context_compacted` UI
    // event describe ONE compaction; counting both would report two.
    assert_eq!(item.compaction_count, Some(1));
    assert_eq!(
        item.compaction_timestamps,
        vec!["2026-07-17T03:04:00Z".to_string()]
    );
}

#[test]
fn codex_context_posture_reads_per_turn_usage_not_the_cumulative() {
    // Regression guard for the two ways the cumulative `total_token_usage`
    // misreports per-turn context, both taken from real rollouts:
    //   * the cumulative is a session-wide SUM, so on turn 2 it is 56022
    //     while the turn's actual context is 33205;
    //   * Codex `input_tokens` already includes `cached_input_tokens`, so
    //     adding cache reads (the Claude-side formula) would report
    //     33205 + 22272 = 55477 for a turn that saw 33205.
    // Either mistake inflates the peak, and the backend divides the peak by
    // the model's context window — so an inflated peak reads as a session
    // filling far more of its window than it did.
    let item = parse_one_codex_jsonl(
        "codex-posture-not-cumulative",
        concat!(
            "{\"timestamp\":\"2026-07-17T04:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019f6d5f-1111-7502-9448-bbbbbbbbbbbb\"}}\n",
            "{\"timestamp\":\"2026-07-17T04:01:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":22817,\"cached_input_tokens\":9984,\"output_tokens\":440},\"last_token_usage\":{\"input_tokens\":22817,\"cached_input_tokens\":9984,\"output_tokens\":440},\"model\":\"gpt-5.5\"}}}\n",
            "{\"timestamp\":\"2026-07-17T04:02:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":56022,\"cached_input_tokens\":32256,\"output_tokens\":921},\"last_token_usage\":{\"input_tokens\":33205,\"cached_input_tokens\":22272,\"output_tokens\":481},\"model\":\"gpt-5.5\"}}}\n"
        ),
        "2026-07-17T04:03:00Z",
        "file-fingerprint".to_string(),
    );

    assert_eq!(item.peak_context_fill_tokens, Some(33205));
    // The session-wide cumulative and the cache-additive figure must never
    // surface as a context reading.
    assert_ne!(item.peak_context_fill_tokens, Some(56022));
    assert_ne!(item.peak_context_fill_tokens, Some(55477));
    // Usage accounting still reconciles off the cumulative deltas, and
    // stays inclusive-scoped: `input_tokens` is the session-wide total with
    // `cache_read_tokens` as a SUBSET of it, not an addend (the backend
    // subtracts that subset exactly once, per `input_token_scope`). Summing
    // the two here would yield 88278 — the same double-count that must
    // never reach a context reading above.
    assert_eq!(item.input_tokens, 56022);
    assert_eq!(item.cache_read_tokens, 32256);
    assert_eq!(
        item.provenance.input_token_scope.as_deref(),
        Some("inclusive_cached")
    );
}

#[test]
fn context_posture_source_contracts() {
    for (source,body,peak,compaction) in [
(SnapshotSource::Codex,concat!(
            "{\"timestamp\":\"2026-07-01T12:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019e253c-7777-7000-9000-aaaaaaaaaaaa\"}}\n",
            "{\"timestamp\":\"2026-07-01T12:03:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":50,\"output_tokens\":9},\"model\":\"gpt-5.5\"}}}\n"
        ),None,Some(0)),
(SnapshotSource::Codex,concat!(
            "{\"timestamp\":\"2026-07-01T12:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019e253c-8888-7000-9000-cccccccccccc\"}}\n",
            "{\"timestamp\":\"2026-07-01T12:03:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":5000,\"cached_input_tokens\":1000,\"output_tokens\":9},\"last_token_usage\":{\"input_tokens\":5000,\"cached_input_tokens\":1000,\"output_tokens\":9},\"model\":\"gpt-5.5\"}}}\n"
        ),Some(5000),Some(0)),
(SnapshotSource::Pi,concat!(
            "{\"type\":\"session\",\"session_id\":\"019e2700-eeee-7000-9000-444444444444\",\"cwd\":\"/Users/example/work\",\"timestamp\":\"2026-05-19T11:00:00Z\"}\n",
            "{\"type\":\"message_end\",\"message\":{\"provider\":\"openai\",\"model\":\"gpt-5.4\",\"api\":\"responses\",\"timestamp\":1779234002000,\"usage\":{\"input\":80,\"output\":20,\"cacheRead\":10,\"cacheWrite\":0}}}\n"
        ),None,None)
    ] {
        let path = temp_file("posture-source");
        fs::write(&path,body).unwrap();
        let item = if source == SnapshotSource::Codex {parse_codex_jsonl_file(&path,"2026-07-01T12:04:00Z","fp".into())} else {parse_pi_jsonl_file(&path,"2026-07-01T12:04:00Z","fp".into())}.unwrap().remove(0);
        assert_eq!(item.peak_context_fill_tokens,peak);
        assert_eq!(item.compaction_count,compaction);
        let wire = serde_json::to_value(&item).unwrap();
        if peak.is_none() {
            assert_eq!(item.first_turn_context_tokens,None);
            assert!(wire.get("peak_context_fill_tokens").is_none());
            assert!(wire.get("first_turn_context_tokens").is_none());
        }
        let mut changed = item.clone();
        if source == SnapshotSource::Pi {
            assert!(item.compaction_timestamps.is_empty());
            assert!(wire.get("compaction_count").is_none());
            assert!(wire.get("compaction_timestamps").is_none());
            changed.peak_context_fill_tokens=Some(10);
            changed.first_turn_context_tokens=Some(5);
            changed.compaction_count=Some(1);
            assert_eq!(snapshot_fingerprint(source,&changed),snapshot_fingerprint(source,&item));
        } else if peak.is_some() {
            changed.peak_context_fill_tokens=None;
            changed.first_turn_context_tokens=None;
            changed.compaction_count=None;
            changed.compaction_timestamps.clear();
            assert_ne!(snapshot_fingerprint(source,&changed),snapshot_fingerprint(source,&item));
        } else {
            assert!(item.context_curve.is_none());
        }
        let _=fs::remove_file(path);
    }
}

/// Pins the `context_posture` semantic-envelope component.
///
/// This component is one of `POLICY_NEUTRAL_COMPONENTS`, so `content_hash`
/// is computed over everything in it. Adding a field therefore re-mints
/// every session's content identity fleet-wide — which
/// `SNAPSHOT_CONTENT_HASH_EPOCH` reserves for a deliberate, announced epoch
/// move, never a side effect of shipping a field.
///
/// That is easy to do by accident: a new watermark or metric naturally
/// "belongs" next to the posture fields, and nothing at the call site says
/// otherwise. It has already happened twice.
///
/// If this test fails you are changing identity. Either carry the value as
/// a plain `SnapshotItem` wire field — which is what almost every new
/// signal actually wants, and costs nothing here — or move the epoch on
/// purpose and re-pin this hash in the same change.
#[test]
fn context_posture_component_is_pinned_against_accidental_identity_churn() {
    let mut item = valid_v6_batch_request()
        .snapshots
        .into_iter()
        .next()
        .expect("fixture snapshot");
    item.peak_context_fill_tokens = Some(977_698);
    item.first_turn_context_tokens = Some(84_043);
    item.compaction_count = Some(3);
    item.compaction_timestamps = vec!["2026-08-14T09:00:00Z".to_string()];
    // The withheld marker is wire-only: it cannot move this pin.
    item.claude_file_birth_verdict = Some(ClaudeFileBirthVerdict::MultiFile);

    let hashes = snapshot_semantic_component_hashes(SnapshotSource::ClaudeCode, &item);
    assert_eq!(
        hashes
            .get("context_posture")
            .map(String::as_str)
            .expect("claude sessions carry a context_posture component"),
        "e69a7dbf291f50c62e8298740c57e812d30ea41fadb888fb4d7cb438f699da0d",
        "context_posture feeds content_hash; read this test's docs before re-pinning"
    );
}

/// Compaction sizes and local context points are additive evidence: they
/// must never move semantic identity, the content hash or the body
/// witness, and the points must never reach the wire.
#[test]
fn compaction_events_and_local_context_points_are_identity_neutral() {
    let mut request = valid_v6_batch_request();
    let policy = request.upload_policy;
    let mut item = request.snapshots.remove(0);
    item.peak_context_fill_tokens = Some(250_000);
    item.first_turn_context_tokens = Some(40_000);
    item.compaction_count = Some(1);
    item.compaction_timestamps = vec!["2026-08-14T09:00:00Z".to_string()];
    let mut with = item.clone();
    with.compaction_events = vec![SnapshotCompactionEvent {
        at: "2026-08-14T09:00:00Z".to_string(),
        before: Some(250_000),
        after: Some(59_000),
        request_index: None,
        trigger: Some("manual".to_string()),
    }];
    with.local_context_points = vec![LocalContextPoint {
        at_unix_seconds: 1_786_000_000,
        prompt_tokens: 250_000,
    }];
    for source in [SnapshotSource::ClaudeCode, SnapshotSource::Codex] {
        assert_eq!(
            snapshot_semantic_component_hashes(source, &with),
            snapshot_semantic_component_hashes(source, &item),
            "{source:?}"
        );
        assert_eq!(
            snapshot_fingerprint(source, &with),
            snapshot_fingerprint(source, &item),
            "{source:?}"
        );
        // The whole envelope, so the lists can never slip into the
        // revision or revision v2 input either.
        assert_eq!(
            snapshot_semantic_envelope(source, &with, policy),
            snapshot_semantic_envelope(source, &item, policy),
            "{source:?}"
        );
    }
    assert_eq!(
        snapshot_upload_body_witness(&with),
        snapshot_upload_body_witness(&item)
    );
    assert_eq!(
        snapshot_upload_body_witness_version(&with),
        snapshot_upload_body_witness_version(&item)
    );
    let wire = serde_json::to_value(&with).expect("serialize");
    assert_eq!(
        wire["compaction_events"],
        json!([{"at": "2026-08-14T09:00:00Z", "before": 250_000, "after": 59_000, "trigger": "manual"}])
    );
    assert!(wire.get("local_context_points").is_none());
    let wire = serde_json::to_value(&item).expect("serialize");
    assert!(wire.get("compaction_events").is_none());
}

/// `context_posture_withheld` is absent unless ownership is unknown, rides
/// only beside a cleared posture (the server refuses anything else), and
/// moves no identity, so it starts no re-upload.
#[test]
fn context_posture_withheld_marks_only_unknown_ownership() {
    let mut request = valid_v6_batch_request();
    let policy = request.upload_policy;
    let mut item = request.snapshots.remove(0);
    item.peak_context_fill_tokens = Some(250_000);
    item.compaction_count = Some(1);
    item.first_own_request_at = Some("2026-08-14T08:00:00Z".to_string());
    let mut authoritative = item.clone();
    authoritative.claude_file_birth_verdict = Some(ClaudeFileBirthVerdict::AllCopied);
    assert_eq!(
        serde_json::to_value(&authoritative).expect("serialize"),
        serde_json::to_value(&item).expect("serialize")
    );
    clear_claude_context_posture(&mut item);
    for (verdict, reason) in [
        (ClaudeFileBirthVerdict::MultiFile, "multi_file"),
        (ClaudeFileBirthVerdict::UnknownBirth, "unknown_birth"),
    ] {
        let mut marked = item.clone();
        marked.claude_file_birth_verdict = Some(verdict);
        let wire = serde_json::to_value(&marked).expect("serialize");
        assert_eq!(wire["context_posture_withheld"], reason);
        // The posture beside the marker is empty.
        for field in [
            "peak_context_fill_tokens",
            "compaction_count",
            "first_own_request_at",
        ] {
            assert!(wire.get(field).is_none(), "{verdict:?} {field}");
        }
        assert_eq!(
            snapshot_semantic_envelope(SnapshotSource::ClaudeCode, &marked, policy),
            snapshot_semantic_envelope(SnapshotSource::ClaudeCode, &item, policy)
        );
        assert_eq!(
            snapshot_fingerprint(SnapshotSource::ClaudeCode, &marked),
            snapshot_fingerprint(SnapshotSource::ClaudeCode, &item)
        );
        assert_eq!(
            snapshot_upload_body_witness(&marked),
            snapshot_upload_body_witness(&item)
        );
    }
}

#[test]
fn context_curve_is_hash_neutral_and_deterministically_bounded() {
    let first = max_fractional_context_curve_fixture();
    let second = max_fractional_context_curve_fixture();
    assert_eq!(first, second);
    assert_eq!(first.coverage, "sampled");
    assert_eq!(first.total_owned_request_count, 1_300);
    assert_eq!(first.total_compaction_boundary_count, 70);
    assert_eq!(first.retained_boundary_count, 64);
    assert_eq!(first.model_windows.len(), MAX_CONTEXT_CURVE_MODEL_WINDOWS);
    assert!(first
        .model_windows
        .iter()
        .all(|window| window.model.len() == 128));
    assert!(first.retained_point_count <= MAX_CONTEXT_CURVE_POINTS as u64);
    assert!(serde_json::to_vec(&first).expect("serialize").len() <= MAX_CONTEXT_CURVE_WIRE_BYTES);
    assert_eq!(
        first
            .boundaries
            .iter()
            .map(|boundary| boundary.boundary_index)
            .collect::<Vec<_>>(),
        (1..=32).chain(39..=70).collect::<Vec<_>>()
    );
    assert_eq!(
        first
            .points
            .iter()
            .filter(|point| {
                point.compaction_before_request_boundary_index.is_some()
                    || point.compaction_after_request_boundary_index.is_some()
            })
            .count(),
        128,
        "all before/after points for 64 retained boundaries stay present"
    );
    for ordinal in [1_u64, 2, 5, 10, 20] {
        assert!(first.points.iter().any(|point| {
            point.owned_request_ordinal == ordinal
                && point.retention_flags & CONTEXT_CURVE_RETENTION_ANCHOR != 0
        }));
    }
    assert!(first.points.iter().any(|point| {
        point.owned_request_ordinal == 1
            && point.retention_flags & CONTEXT_CURVE_RETENTION_PEAK != 0
    }));
    assert!(first.points.iter().any(|point| {
        point.owned_request_ordinal == 1_300
            && point.retention_flags & CONTEXT_CURVE_RETENTION_TAIL != 0
    }));

    let mut item = valid_v6_batch_request().snapshots.remove(0);
    let before = snapshot_semantic_component_hashes(SnapshotSource::ClaudeCode, &item);
    item.context_curve = Some(first.clone());
    let after = snapshot_semantic_component_hashes(SnapshotSource::ClaudeCode, &item);
    assert_eq!(before, after, "curve stays out of semantic/content hashes");

    let mut request = valid_v6_batch_request();
    {
        let item = &mut request.snapshots[0];
        item.context_curve = Some(first.clone());
        item.compaction_timestamps = (0..MAX_COMPACTION_TIMESTAMPS)
            .map(|second| format!("2026-08-20T12:00:{:02}Z", second % 60))
            .collect();
        item.compaction_events = item
            .compaction_timestamps
            .iter()
            .map(|at| SnapshotCompactionEvent {
                at: at.clone(),
                before: Some(u64::MAX),
                after: Some(u64::MAX),
                request_index: None,
                trigger: Some("manual".to_string()),
            })
            .collect();
        item.tool_usage = Some(
            (0..MAX_TOOL_USAGE_NAMES)
                .map(|index| SnapshotToolUsage {
                    name: format!("tool_{index:03}_{}", "x".repeat(119)),
                    count: u64::MAX,
                })
                .collect(),
        );
        item.tool_usage_truncated = true;
        item.session_artifacts = (0..MAX_SESSION_ARTIFACTS)
            .map(|index| SessionArtifact {
                kind: "pull_request".to_string(),
                value: format!("https://example.invalid/org/repository/pull/{index}"),
            })
            .collect();
        item.snapshot_fingerprint = snapshot_fingerprint(SnapshotSource::ClaudeCode, item);
    }
    validate_snapshot_batch_request(&request).expect("max curve fits populated item");
    let item = &request.snapshots[0];
    let envelope =
        snapshot_semantic_envelope(SnapshotSource::ClaudeCode, item, request.upload_policy);
    let curve_bytes = serde_json::to_vec(item.context_curve.as_ref().expect("curve"))
        .expect("serialize curve")
        .len();
    let item_bytes = serde_json::to_vec(&SnapshotItemWire {
        snapshot: item,
        semantic_envelope: envelope,
    })
    .expect("serialize item")
    .len();
    let batch_bytes = serde_json::to_vec(&request).expect("serialize batch").len();
    eprintln!(
        "max context curve bytes={curve_bytes}; retained points={}; populated item bytes={item_bytes}; batch bytes={batch_bytes}",
        first.retained_point_count
    );
    assert!(curve_bytes <= MAX_CONTEXT_CURVE_WIRE_BYTES);
    assert!(item_bytes <= MAX_SNAPSHOT_ITEM_WIRE_BYTES);
    assert!(batch_bytes <= MAX_SNAPSHOT_BATCH_WIRE_BYTES);
}

#[test]
fn context_curve_wire_is_content_free_and_field_allowlisted() {
    fn collect_keys(value: &Value, keys: &mut BTreeSet<String>) {
        match value {
            Value::Object(object) => {
                for (key, child) in object {
                    keys.insert(key.clone());
                    collect_keys(child, keys);
                }
            }
            Value::Array(values) => {
                for child in values {
                    collect_keys(child, keys);
                }
            }
            _ => {}
        }
    }

    let value =
        serde_json::to_value(max_fractional_context_curve_fixture()).expect("curve serializes");
    let mut keys = BTreeSet::new();
    collect_keys(&value, &mut keys);
    let expected = BTreeSet::from_iter(
        [
            "contract_version",
            "parser_revision",
            "ownership_revision",
            "sampling_revision",
            "coverage",
            "total_owned_request_count",
            "retained_point_count",
            "total_compaction_boundary_count",
            "retained_boundary_count",
            "points",
            "boundaries",
            "model_windows",
            "owned_request_ordinal",
            "observed_at",
            "effective_input_tokens",
            "model_window_index",
            "segment_ordinal",
            "retention_flags",
            "compaction_before_request_boundary_index",
            "compaction_after_request_boundary_index",
            "boundary_index",
            "before_owned_request_ordinal",
            "after_owned_request_ordinal",
            "segment_before_ordinal",
            "segment_after_ordinal",
            "model",
            "context_window_tokens",
            "evidence_kind",
            "evidence_revision",
        ]
        .into_iter()
        .map(str::to_string),
    );
    assert_eq!(keys, expected);
    let encoded = serde_json::to_string(&value).expect("curve encodes");
    for forbidden in [
        "http://",
        "https://",
        "/Users/",
        "prompt",
        "tool_result",
        "command",
        "screenshot",
        "reasoning",
    ] {
        assert!(!encoded.contains(forbidden), "curve leaked {forbidden}");
    }
}

#[test]
fn context_curve_cross_language_golden_is_canonical_and_current() {
    // The builder is retired; the committed fixture is the source of
    // truth and must still round-trip byte-for-byte.
    let codex = context_curve_golden_fixture("context-curve-v1-golden.json", "/codex");
    let claude = context_curve_golden_fixture("context-curve-v1-golden.json", "/claude_code");
    let fixture = json!({
        "fixture_version": "local_context_curve_wire:v1",
        "codex": codex,
        "claude_code": claude,
    });
    let canonical =
        crate::canonical_json::canonicalize(&fixture).expect("curve fixture canonicalizes");
    let fixture_hash = format!("{:x}", Sha256::digest(&canonical));
    let max_fractional_curve = max_fractional_context_curve_fixture();
    let max_fractional_canonical = crate::canonical_json::canonicalize(
        &serde_json::to_value(&max_fractional_curve).expect("max fractional curve serializes"),
    )
    .expect("max fractional curve canonicalizes");
    let max_fractional_hash = format!("{:x}", Sha256::digest(&max_fractional_canonical));
    let manifest = json!({
        "manifest_version": "local_context_curve_wire_manifest:v1",
        "contract_version": CONTEXT_CURVE_CONTRACT_VERSION,
        "canonicalization": crate::canonical_json::CANONICAL_JSON_CONTRACT_VERSION,
        "fixture_file": "context-curve-v1-golden.json",
        "fixture_trailing_newline": true,
        "fixture_canonical_sha256": fixture_hash,
        "max_fractional_fixture_file": "context-curve-v1-max-fractional.json",
        "max_fractional_fixture_trailing_newline": true,
        "max_fractional_fixture_canonical_sha256": max_fractional_hash,
        "max_fractional_fixture_wire_bytes": max_fractional_canonical.len(),
        "caps": {
            "points": MAX_CONTEXT_CURVE_POINTS,
            "boundaries": MAX_CONTEXT_CURVE_BOUNDARIES,
            "model_windows": MAX_CONTEXT_CURVE_MODEL_WINDOWS,
            "wire_bytes": MAX_CONTEXT_CURVE_WIRE_BYTES,
        },
        "retention_flags": {
            "anchor": CONTEXT_CURVE_RETENTION_ANCHOR,
            "compaction_before": CONTEXT_CURVE_RETENTION_COMPACTION_BEFORE,
            "compaction_after": CONTEXT_CURVE_RETENTION_COMPACTION_AFTER,
            "peak": CONTEXT_CURVE_RETENTION_PEAK,
            "tail": CONTEXT_CURVE_RETENTION_TAIL,
            "deterministic_fill": CONTEXT_CURVE_RETENTION_FILL,
        },
        "revisions": {
            "sampling": CONTEXT_CURVE_SAMPLING_REVISION,
            "codex_parser": CODEX_SNAPSHOT_PARSER_VERSION,
            "codex_ownership": "codex_owned_rollout_occurrences:v1",
            "codex_model_window_evidence": "codex_token_count_model_context_window:v1",
            "claude_parser": CLAUDE_CODE_SNAPSHOT_PARSER_VERSION,
            "claude_ownership": "claude_owned_request_start_proof:v2",
            "claude_model_window_evidence": "claude_transcript_model:v1",
        },
    });
    let canonical_manifest =
        crate::canonical_json::canonicalize(&manifest).expect("curve manifest canonicalizes");
    let fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/snapshot-audit/context-curve-v1-golden.json");
    let manifest_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/snapshot-audit/context-curve-v1-manifest.json");
    let max_fractional_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/snapshot-audit/context-curve-v1-max-fractional.json");
    if std::env::var_os("UPDATE_CONTEXT_CURVE_GOLDEN").is_some() {
        let mut fixture_file = canonical.clone();
        fixture_file.push(b'\n');
        fs::write(&fixture_path, fixture_file).expect("write curve fixture");
        let mut manifest_file = canonical_manifest.clone();
        manifest_file.push(b'\n');
        fs::write(&manifest_path, manifest_file).expect("write curve manifest");
        let mut max_fractional_file = max_fractional_canonical.clone();
        max_fractional_file.push(b'\n');
        fs::write(&max_fractional_path, max_fractional_file)
            .expect("write max fractional curve fixture");
    }
    let mut expected_fixture = canonical;
    expected_fixture.push(b'\n');
    let mut expected_manifest = canonical_manifest;
    expected_manifest.push(b'\n');
    let mut expected_max_fractional = max_fractional_canonical;
    expected_max_fractional.push(b'\n');
    assert_eq!(
        fs::read(&fixture_path).expect("read curve fixture"),
        expected_fixture,
        "run UPDATE_CONTEXT_CURVE_GOLDEN=1 cargo test -p ottto-service --lib context_curve_cross_language_golden_is_canonical_and_current"
    );
    assert_eq!(
        fs::read(&manifest_path).expect("read curve manifest"),
        expected_manifest,
        "run UPDATE_CONTEXT_CURVE_GOLDEN=1 cargo test -p ottto-service --lib context_curve_cross_language_golden_is_canonical_and_current"
    );
    assert_eq!(
        fs::read(&max_fractional_path).expect("read max fractional curve fixture"),
        expected_max_fractional,
        "run UPDATE_CONTEXT_CURVE_GOLDEN=1 cargo test -p ottto-service --lib context_curve_cross_language_golden_is_canonical_and_current"
    );
}

#[test]
fn body_witness_ack_normalization_fixture_is_canonical_and_current() {
    // Evidence-bearing legacy bodies reserve v21/v22. Envelope evidence
    // uses v23/v24, so public normalization must be an explicit mapping.
    let mappings = [
        (7_u64, 1_u64),
        (8, 2),
        (9, 3),
        (10, 4),
        (15, 13),
        (16, 14),
        (23, 7),
        (24, 8),
    ]
    .into_iter()
    .map(|(internal_version, released_ack_version)| {
        json!({
            "internal_version": internal_version,
            "released_ack_version": released_ack_version,
        })
    })
    .collect::<Vec<_>>();
    let header = codex_creator_header();
    let creator_case = |exclusive: bool| {
        // Exercise the actual original-session parser and its model/hourly
        // usage fold rather than a metadata-only item with positive totals.
        let mut item = codex_creator_item(
            std::slice::from_ref(&header),
            header["payload"]["id"].as_str().unwrap(),
        );
        item.cache_observations = None;
        item.cache_observations_state = None;
        if !exclusive {
            item.usage_accounting_contract = None;
        }
        assert_eq!(
            (item.input_tokens, item.output_tokens, item.request_count),
            (100, 5, 1)
        );
        assert_eq!(item.model_usage.len(), 1);
        assert_eq!(item.usage_buckets.len(), 1);
        let bucket = &item.usage_buckets[0];
        assert_eq!(bucket.bucket_start, "2026-09-30T10:00:00Z");
        assert_eq!(bucket.model_usage, item.model_usage);
        assert_eq!(
            (
                item.model_usage[0].input_tokens,
                item.model_usage[0].output_tokens,
                item.model_usage[0].request_count
            ),
            (100, 5, 1)
        );
        assert!(item
            .source_file_fingerprint
            .as_deref()
            .is_some_and(|fp| fp.len() == 64));
        let mut request = valid_v6_batch_request();
        request.source = "codex".into();
        request.snapshots = vec![item.clone()];
        apply_upload_policy(
            SnapshotSource::Codex,
            &mut request.snapshots,
            request.upload_policy,
        );
        let item = &mut request.snapshots[0];
        item.snapshot_fingerprint = snapshot_fingerprint(SnapshotSource::Codex, item);
        let wire = serde_json::to_value(&request).unwrap();
        let item = &request.snapshots[0];
        let envelope =
            snapshot_semantic_envelope(SnapshotSource::Codex, item, request.upload_policy);
        assert_eq!(
            wire["snapshots"][0]["semantic_envelope"],
            serde_json::to_value(&envelope).unwrap()
        );
        assert_eq!(
            item.snapshot_fingerprint,
            snapshot_fingerprint_from_component_hashes(
                SnapshotSource::Codex,
                &item.source_session_id,
                &envelope.component_hashes
            )
        );
        let canonical =
            crate::canonical_json::canonicalize(&snapshot_upload_body_witness_payload(item))
                .unwrap();
        assert_eq!(
            snapshot_upload_body_witness(item),
            format!("{:x}", Sha256::digest(canonical))
        );
        assert_eq!(
            wire["snapshots"][0]["usage_buckets"][0]["model_usage"],
            wire["snapshots"][0]["model_usage"]
        );
        json!({
            "wire": wire,
            "internal_version": snapshot_upload_body_witness_version(item),
            "released_ack_version": if exclusive { 8 } else { 7 },
            "digest": snapshot_upload_body_witness(item),
            "body_projection": snapshot_upload_body_witness_payload(item),
        })
    };
    let fixture = json!({
        "contract_version": "snapshot_body_witness_ack_normalization:v1",
        "session_account_omission_contract": {
            "session_account_evidence": "omitted when absent; never serialized as null",
            "source_created_at": "omitted when absent; never serialized as null",
            "source_created_at_spelling": "RFC3339 formatted original own-header time; fixture 2026-09-30T10:00:00Z",
            "requires_semantic_envelope_for_internal_versions_23_24": true,
            "reserved_legacy_session_account_witness_domain": [21, 22],
            "legacy_content_hash_epoch": SNAPSHOT_CONTENT_HASH_EPOCH,
        },
        "session_account_cases": {
            "nonexclusive": creator_case(false),
            "exclusive": creator_case(true),
        },
        "mappings": mappings,
        "declared_cache_session_account_ack_mappings": {"23": 13, "24": 14},
    });
    let mut canonical = crate::canonical_json::canonicalize(&fixture)
        .expect("ACK normalization fixture canonicalizes");
    canonical.push(b'\n');
    let fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/snapshot-audit/body-witness-ack-normalization-v1.json");
    if std::env::var_os("UPDATE_BODY_WITNESS_ACK_GOLDEN").is_some() {
        fs::write(&fixture_path, &canonical).expect("write ACK normalization fixture");
    }
    assert_eq!(
        fs::read(&fixture_path).expect("read ACK normalization fixture"),
        canonical,
        "run UPDATE_BODY_WITNESS_ACK_GOLDEN=1 cargo test -p ottto-service --lib body_witness_ack_normalization_fixture_is_canonical_and_current"
    );
}

#[test]
fn cache_physical_record_loss_preserves_usage_and_accepted_observations() {
    use std::io::Write;
    let root = temp_dir("cache-physical-record-loss");
    let id = "00000000-0000-7000-8000-000000000001";
    let path = root.join(format!("rollout-{id}.jsonl"));
    let header =
        json!({"type":"session_meta","timestamp":"2026-09-30T10:00:00Z","payload":{"id":id}});
    let mut prefix = format!(
        "{header}\n{}\n",
        json!({"type":"turn_context","payload":{"model":"gpt-5.6-sol","effort":"high"}})
    );
    let mut suffix = String::new();
    let mut lost_request = String::new();
    let mut reads = 0;
    for (index, read) in [90_000, 0, 90_000].into_iter().enumerate() {
        reads += read;
        let timestamp = format!("2026-09-30T10:00:0{index}Z");
        let rows = [
            json!({"type":"token_usage_record","timestamp":timestamp,"payload":{"response_id":format!("resp_cache_fixture_{index}"),"usage":{"input_tokens":100_000,"cached_input_tokens":read,"cache_write_input_tokens":0,"output_tokens":1}}}),
            json!({"type":"event_msg","timestamp":timestamp,"payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":100_000*(index+1),"cached_input_tokens":reads,"output_tokens":index+1},"last_token_usage":{"input_tokens":100_000,"cached_input_tokens":read,"output_tokens":1}}}}),
        ];
        let text = rows
            .iter()
            .map(|row| format!("{row}\n"))
            .collect::<String>();
        if index == 0 {
            prefix.push_str(&text);
        } else if index == 1 {
            lost_request = rows[0].to_string();
            suffix.push_str(&format!("{}\n", rows[1]));
        } else {
            suffix.push_str(&text);
        }
    }
    fs::write(&path, format!("{prefix}{lost_request}\n{suffix}")).unwrap();
    let clean = parse_codex_test(&path);
    assert!(clean.progress_complete());
    let mut prior_item = clean.snapshots[0].clone();
    prepare_cache_observations(&mut prior_item, None);
    let prior = prior_item.cache_observations_state.unwrap();
    assert_eq!(prior["observations"].as_array().unwrap().len(), 1);
    for loss in ["malformed", "invalid_utf8"] {
        let mut file = File::create(&path).unwrap();
        file.write_all(prefix.as_bytes()).unwrap();
        match loss {
            "malformed" => file.write_all(b"{broken boundary\n").unwrap(),
            _ => file.write_all(b"\xff\n").unwrap(),
        }
        file.write_all(suffix.as_bytes()).unwrap();
        drop(file);
        let parsed = parse_codex_test(&path);
        assert!(!parsed.report.complete());
        assert!(
            parsed.progress_complete(),
            "valid siblings progress without certifying complete source history"
        );
        let mut item = parsed.snapshots[0].clone();
        assert_eq!((item.input_tokens, item.output_tokens), (300_000, 3));
        assert_eq!(item.model_usage, clean.snapshots[0].model_usage);
        assert_eq!(item.usage_buckets, clean.snapshots[0].usage_buckets);
        assert_eq!(
            item.cache_requests.len(),
            2,
            "the skipped owned response is absent"
        );
        // A complete patch whose book lacks the row's request keeps the
        // row: only a request still read can correct it.
        let mut keeps_row_when_request_missing_from_book = item.clone();
        let book = &mut keeps_row_when_request_missing_from_book;
        book.cache_observations = Some(cache_wire(id, &item.cache_requests, true));
        prepare_cache_observations(book, Some(&prior));
        assert!(book
            .cache_observations
            .as_ref()
            .unwrap()
            .operations
            .is_empty());
        assert_eq!(
            book.cache_observations_state.as_ref().unwrap()["observations"],
            prior["observations"]
        );
        assert!(
            !item.cache_requests_complete,
            "{loss}: skipped physical boundary is unknown"
        );
        let patch = item.cache_observations.as_ref().unwrap();
        assert_eq!(patch.coverage, "partial");
        assert!(
            patch.operations.is_empty(),
            "no inferred requests across lost records"
        );
        prepare_cache_observations(&mut item, Some(&prior));
        assert!(item
            .cache_observations
            .as_ref()
            .unwrap()
            .operations
            .is_empty());
        assert_eq!(
            item.cache_observations_state.as_ref().unwrap()["observations"],
            prior["observations"],
            "loss cannot retract accepted evidence"
        );
    }
    fs::remove_dir_all(root).unwrap();
}

/// [regress] A file past the former 65,536-request limit keeps every owned
/// request and certifies complete cache coverage.
#[test]
fn cache_codex_file_past_former_request_limit_keeps_every_request() {
    let root = temp_dir("cache-codex-request-limit");
    let id = "00000000-0000-7000-8000-000000000002";
    let path = root.join(format!("rollout-{id}.jsonl"));
    let mut body = format!(
        "{}\n{}\n",
        json!({"type":"session_meta","timestamp":"2026-09-30T00:00:00Z","payload":{"id":id}}),
        json!({"type":"turn_context","payload":{"model":"gpt-5.6-sol","effort":"high"}})
    );
    let requests = 65_537;
    for index in 0..requests {
        let n = index as u64 + 1;
        let timestamp = format!(
            "2026-09-30T{:02}:{:02}:{:02}Z",
            n / 3600,
            n / 60 % 60,
            n % 60
        );
        body.push_str(&format!(
            "{}\n{}\n",
            json!({"type":"token_usage_record","timestamp":timestamp,"payload":{"response_id":format!("resp_{index}"),"usage":{"input_tokens":100_000,"cached_input_tokens":90_000,"cache_write_input_tokens":0,"output_tokens":1}}}),
            json!({"type":"event_msg","timestamp":timestamp,"payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":100_000*n,"cached_input_tokens":90_000*n,"output_tokens":n},"last_token_usage":{"input_tokens":100_000,"cached_input_tokens":90_000,"output_tokens":1}}}})
        ));
    }
    fs::write(&path, body).unwrap();
    let parsed = parse_codex_test(&path);
    fs::remove_dir_all(root).unwrap();
    assert!(parsed.report.complete());
    let item = &parsed.snapshots[0];
    assert_eq!(item.cache_requests.len(), requests);
    assert!(item.cache_requests_complete);
    assert_eq!(
        item.cache_observations.as_ref().unwrap().coverage,
        "complete"
    );
}

#[test]
fn paired_creator_cache_wire_corpus_matches_exact_ack() {
    // One physical source stream supplies both creator and owned canonical
    // cache requests. No source identity is grafted onto another session.
    let header = codex_creator_header();
    let session = header["payload"]["id"].as_str().unwrap().to_string();
    let mut records = vec![
        header,
        json!({"type":"turn_context","payload":{"model":"gpt-5.6-sol","effort":"high","current_date":"2026-09-30"}}),
    ];
    let mut read_total = 0;
    for (index, read) in [90_000, 0, 90_000].into_iter().enumerate() {
        let timestamp = format!("2026-09-30T10:00:0{index}Z");
        read_total += read;
        records.push(json!({"type":"token_usage_record","timestamp":timestamp,"payload":{"response_id":format!("resp_paired_{index}"),"usage":{"input_tokens":100_000,"cached_input_tokens":read,"cache_write_input_tokens":0,"output_tokens":1}}}));
        records.push(json!({"type":"event_msg","timestamp":timestamp,"payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":100_000*(index+1),"cached_input_tokens":read_total,"output_tokens":index+1},"last_token_usage":{"input_tokens":100_000,"cached_input_tokens":read,"output_tokens":1}}}}));
    }
    let root = temp_dir("paired-creator-cache");
    let path = root.join(format!("rollout-2026-09-30T10-00-00-{session}.jsonl"));
    fs::write(
        &path,
        records
            .iter()
            .map(|row| format!("{row}\n"))
            .collect::<String>(),
    )
    .unwrap();
    let mut parsed = parse_codex_jsonl_file(&path, "2026-09-30T10:05:00Z", "f".repeat(64))
        .unwrap()
        .remove(0);
    fs::remove_dir_all(root).unwrap();
    prepare_cache_observations(&mut parsed, None);
    assert!(parsed.session_account_evidence.is_some());
    assert!(parsed.cache_observations.is_some());
    assert!(parsed.context_curve.is_none());
    assert_eq!((parsed.input_tokens, parsed.output_tokens), (300_000, 3));
    let mut cases = Vec::new();
    for capability in ["creator", "cache", "combined", "legacy"] {
        for exclusive in [false, true] {
            for tools in [
                "omitted",
                "empty_default_only",
                "nonempty",
                "truncated_only",
            ] {
                let mut item = parsed.clone();
                if capability == "cache" || capability == "legacy" {
                    item.session_account_evidence = None;
                }
                if capability == "creator" || capability == "legacy" {
                    item.cache_observations = None;
                    item.cache_observations_state = None;
                }
                if !exclusive {
                    item.usage_accounting_contract = None;
                }
                item.tool_usage = match tools {
                    "empty_default_only" => Some(vec![]),
                    "nonempty" => Some(vec![SnapshotToolUsage {
                        name: "Read".into(),
                        count: 2,
                    }]),
                    _ => None,
                };
                item.tool_usage_truncated = tools == "truncated_only";
                let mut request = valid_v6_batch_request();
                request.source = "codex".into();
                request.snapshots = vec![item];
                apply_upload_policy(
                    SnapshotSource::Codex,
                    &mut request.snapshots,
                    request.upload_policy,
                );
                request.snapshots[0].snapshot_fingerprint =
                    snapshot_fingerprint(SnapshotSource::Codex, &request.snapshots[0]);
                let item = &request.snapshots[0];
                // These are exact normal HTTP body bytes, not reconstructed
                // canonical JSON or a mutation of the serialized leaves.
                let wire_bytes = serde_json::to_vec(&request).unwrap();
                let wire: Value = serde_json::from_slice(&wire_bytes).unwrap();
                let projection = snapshot_upload_body_witness_payload(item);
                let internal = snapshot_upload_body_witness_version(item);
                let public = internal.map(|version| match version {
                    9 => 3,
                    10 => 4,
                    15 => 13,
                    16 => 14,
                    23 => {
                        if item.cache_observations.is_some() {
                            13
                        } else {
                            7
                        }
                    }
                    24 => {
                        if item.cache_observations.is_some() {
                            14
                        } else {
                            8
                        }
                    }
                    _ => panic!("unexpected paired domain"),
                });
                let digest = internal.map(|_| snapshot_upload_body_witness(item));
                for field in [
                    "tool_usage",
                    "tool_usage_truncated",
                    "session_account_evidence",
                ] {
                    if let Some(declared) = wire["snapshots"][0].get(field) {
                        assert_eq!(projection.get(field), Some(declared));
                    } else if capability != "legacy" || tools == "omitted" {
                        assert!(projection.get(field).is_none());
                    }
                }
                let response = |version, proof, unchanged| {
                    let reference = crate::snapshot_client::SnapshotEntityRef {
                        source_session_id: item.source_session_id.clone(),
                        snapshot_fingerprint: item.snapshot_fingerprint.clone(),
                        occurrence_count: 1,
                        body_witness_version: version,
                        body_witness_digest: proof,
                        head_etag: item.cache_observations.as_ref().map(|_| "a".repeat(64)),
                        head_challenge: None,
                        unchanged_basis: None,
                        cache_observations_state: None,
                    };
                    crate::snapshot_client::SnapshotBatchResponse {
                        conflict_rescans: Default::default(),
                        accepted: 1,
                        disabled: false,
                        disabled_reason: None,
                        entity_ack_contract: Some(SNAPSHOT_ENTITY_ACK_CONTRACT.into()),
                        accepted_entities: if unchanged {
                            vec![]
                        } else {
                            vec![reference.clone()]
                        },
                        unchanged_entities: if unchanged { vec![reference] } else { vec![] },
                        rejected_entities: vec![],
                        conflict_entities: vec![],
                    }
                };
                for unchanged in [false, true] {
                    response(public, digest.clone(), unchanged)
                        .validate_entity_ack(&request)
                        .unwrap();
                    if capability != "legacy" {
                        assert!(response(public, Some("0".repeat(64)), unchanged)
                            .validate_entity_ack(&request)
                            .is_err());
                        assert!(response(None, None, unchanged)
                            .validate_entity_ack(&request)
                            .is_err());
                        assert!(response(Some(99), digest.clone(), unchanged)
                            .validate_entity_ack(&request)
                            .is_err());
                    }
                }
                cases.push(json!({"admission":"first_admission","capability":capability,"exclusive":exclusive,"tools":tools,
                    "provenance":"real Codex parser and normal SnapshotBatchRequest serializer",
                    "wire":wire,"wire_body_utf8":String::from_utf8(wire_bytes).unwrap(),
                    "internal_version":internal,"released_ack_version":public,"digest":digest,
                    "body_projection":projection,"cache_observations_state":item.cache_observations_state}));
            }
        }
    }
    assert_eq!(cases.len(), 32);
}

fn projection_adoption_fixture(name: &str, count: usize) -> (PathBuf, PathBuf, ScanIndex) {
    let home = temp_dir(name);
    let root = home.join("transcripts");
    fs::create_dir_all(&root).unwrap();
    for slot in 0..count {
        let session = format!("00000000-0000-7000-8000-{slot:012x}");
        fs::write(
            root.join(format!("rollout-{session}.jsonl")),
            format!(
                "{{\"type\":\"session_meta\",\"ordinal\":0,\"timestamp\":\"2026-07-22T08:00:00Z\",\"payload\":{{\"id\":\"{session}\"}}}}\n{}\n",
                codex_test_token_line("2026-07-22T08:00:01Z", Some(1), (12, 0, 4, 0), Some((12, 0, 4, 0)))
            ),
        ).unwrap();
    }
    let mut index = ScanIndex::default();
    index.activate_upload_context("already-admitted-context".into());
    let baseline = scan_source_roots(
        SnapshotSource::Codex,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-22T08:02:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .unwrap();
    assert_eq!(baseline.snapshots.len(), count);
    index.record_accepted_snapshot_fingerprints(
        &baseline
            .snapshots
            .iter()
            .map(|item| item.snapshot_fingerprint.clone())
            .collect(),
    );
    // The same exact ACKs earn each file its receipt, as the service finish does.
    crate::snapshots::e2_pipeline_scan_fixture::accept_upload_context_acks_for_test(
        &mut index,
        &baseline.snapshots,
        &crate::snapshots::e2_pipeline_scan_fixture::exact_acks_for_test(&baseline.snapshots),
    );
    index.save_fixture(&home.join("scan-index.json")).unwrap();
    let mut loaded = ScanIndex::load(&home.join("scan-index.json")).unwrap();
    loaded.activate_upload_context("already-admitted-context".into());
    assert_eq!(loaded.accepted_snapshot_fingerprints.len(), count);
    assert_eq!(
        loaded.accepted_snapshot_fingerprint_ledger_version,
        SNAPSHOT_ACCEPTED_LEDGER_VERSION
    );
    assert!(loaded.files.values().all(|entry| {
        entry.scan_identity_version.as_deref() == Some(LOCAL_SCAN_INDEX_IDENTITY_VERSION)
            && entry.effective_upload_body_witness_revision == 0
            && entry.last_upload_body_witness.is_some()
    }));
    (home, root, loaded)
}

fn projection_adoption_scan(root: &Path, index: &mut ScanIndex, limit: usize) -> SourceScanResult {
    e2_pipeline_scan_fixture::age_listing_for_test(index);
    if state_v2::state_v2_growth_retention_active(index) {
        state_v2::release_collection_page_limit_for_test(index);
    }
    scan_source_roots_with_limit(
        SnapshotSource::Codex,
        &[root.to_path_buf()],
        index,
        "2026-07-22T08:03:00Z",
        BACKFILL_WINDOW_DAYS,
        limit,
    )
    .unwrap()
}

/// [money] Queue membership grants no ACK or hold release. Exact ACKs,
/// local/decode holds and unobserved keys remain outside the new queue.
#[test]
fn unkept_queue_preserves_ack_holds_and_observation_guard() {
    let (home, root, previous) = projection_adoption_fixture("unkept-guards", 3);
    for guard in [
        "none",
        "accepted",
        "local",
        "decode_file",
        "decode_entity",
        "unobserved",
    ] {
        let mut working = previous.clone();
        working.activate_effective_upload_body_witness_revision(1);
        let scan = projection_adoption_scan(&root, &mut working, 2);
        assert_eq!(scan.scanned_file_count, 2);
        let read = scan
            .completed_parses()
            .map(|(key, _)| key.to_string())
            .collect::<BTreeSet<_>>();
        assert_eq!(read.len(), 2);
        // A source-changed unkept revision, independent of ACK eligibility.
        for key in &read {
            working.files.get_mut(key).unwrap().source_file_fingerprint = "changed".into();
        }
        let entities = read
            .iter()
            .flat_map(|key| {
                working
                    .file_snapshot_fingerprints
                    .get(key)
                    .unwrap()
                    .iter()
                    .cloned()
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(entities.len(), 2);
        let accepted = if guard == "accepted" {
            entities.clone()
        } else {
            BTreeSet::new()
        };
        let local = if guard == "local" {
            entities.clone()
        } else {
            BTreeSet::new()
        };
        if guard == "decode_file" {
            for key in &read {
                working
                    .decode_holds
                    .v2_insert("files", key.clone(), b"{}".to_vec(), None, 2)
                    .unwrap();
            }
        }
        if guard == "decode_entity" {
            for entity in &entities {
                working
                    .decode_holds
                    .v2_insert(
                        "quarantined_snapshot_fingerprints",
                        entity.clone(),
                        b"{}".to_vec(),
                        None,
                        2,
                    )
                    .unwrap();
            }
        }
        if guard == "unobserved" {
            working
                .traversal
                .as_mut()
                .unwrap()
                .observed_index_keys
                .clear();
        }
        let mut selected = working.committable_subset_with_local_holds(
            &ScanIndex::default(),
            &accepted,
            &BTreeMap::new(),
            &local,
        );
        let before = selected
            .traversal
            .as_ref()
            .unwrap()
            .pending_candidates
            .len();
        selected.requeue_unkept_scanned_keys(SnapshotSource::Codex, &working, &local);
        let after = selected
            .traversal
            .as_ref()
            .unwrap()
            .pending_candidates
            .len();
        assert_eq!(
            after - before,
            if guard == "none" { 2 } else { 0 },
            "{guard}"
        );
        selected.requeue_unkept_scanned_keys(SnapshotSource::Codex, &working, &local);
        assert_eq!(
            selected
                .traversal
                .as_ref()
                .unwrap()
                .pending_candidates
                .len(),
            after,
            "deduplicated"
        );
        assert_eq!(selected.accepted_snapshot_fingerprints, accepted);
    }
    let _ = fs::remove_dir_all(home);
}

/// [money] Same-source-stamp projection adoption stays outside this queue;
/// an unaccepted revision remains owed through the existing generation walk.
#[test]
fn unkept_same_stamp_adoption_retains_the_existing_walk_residual() {
    let (home, root, previous) = projection_adoption_fixture("unkept-same-stamp", 3);
    let mut working = previous.clone();
    working.activate_effective_upload_body_witness_revision(1);
    let mut scan = projection_adoption_scan(&root, &mut working, 2);
    finalize_scan_after_policy_with_body_witness(
        SnapshotSource::Codex,
        &mut scan,
        &mut working,
        snapshot_upload_body_witness,
    );
    assert_eq!(scan.snapshots.len(), 2);
    let mut selected = working.committable_subset(&previous, &BTreeSet::new(), &BTreeMap::new());
    let before = selected
        .traversal
        .as_ref()
        .unwrap()
        .pending_candidates
        .len();
    selected.requeue_unkept_scanned_keys(SnapshotSource::Codex, &working, &BTreeSet::new());
    assert_eq!(
        selected
            .traversal
            .as_ref()
            .unwrap()
            .pending_candidates
            .len(),
        before
    );
    assert!(selected
        .files
        .values()
        .all(|entry| entry.effective_upload_body_witness_revision == 0));
    for (key, entry) in &working.files {
        assert_eq!(
            entry.source_file_fingerprint,
            previous.files[key].source_file_fingerprint
        );
    }
    let _ = fs::remove_dir_all(home);
}

/// [behaviour] A terminal partial page has no retained traversal to queue
/// into. A fresh ordinary traversal still discovers the undelivered files.
#[test]
fn unkept_terminal_page_waits_for_a_fresh_traversal() {
    let (home, root, _) = projection_adoption_fixture("unkept-terminal", 3);
    let previous = ScanIndex::default();
    let mut working = previous.clone();
    let mut scan = projection_adoption_scan(&root, &mut working, MAX_BACKFILL_FILES_PER_SOURCE);
    finalize_scan_after_policy(SnapshotSource::Codex, &mut scan, &mut working);
    assert_eq!(scan.snapshots.len(), 3);
    assert!(working.traversal.is_none());
    let mut selected = working.committable_subset(&previous, &BTreeSet::new(), &BTreeMap::new());
    selected.requeue_unkept_scanned_keys(SnapshotSource::Codex, &working, &BTreeSet::new());
    assert!(selected.traversal.is_none());
    assert!(selected.files.is_empty());
    selected
        .save_fixture(&home.join("terminal-index.json"))
        .unwrap();
    let mut restart = ScanIndex::load(&home.join("terminal-index.json")).unwrap();
    let next = projection_adoption_scan(&root, &mut restart, MAX_BACKFILL_FILES_PER_SOURCE);
    assert_eq!(next.scanned_file_count, 3);
    assert_eq!(next.snapshots.len(), 3);
    let _ = fs::remove_dir_all(home);
}

#[test]
fn projection_adoption_reselects_3_current_files_with_equal_body_once() {
    let (home, root, mut index) = projection_adoption_fixture("projection-adoption-3", 3);
    let unchanged = projection_adoption_scan(&root, &mut index, MAX_BACKFILL_FILES_PER_SOURCE);
    assert_eq!(
        unchanged.scanned_file_count, 0,
        "released current identities skip"
    );
    index.activate_effective_upload_body_witness_revision(1);
    let previous = index.clone();
    let mut scan = projection_adoption_scan(&root, &mut index, MAX_BACKFILL_FILES_PER_SOURCE);
    assert_eq!(
        scan.scanned_file_count, 3,
        "projection revision selects unchanged files"
    );
    finalize_scan_after_policy_with_body_witness(
        SnapshotSource::Codex,
        &mut scan,
        &mut index,
        snapshot_upload_body_witness,
    );
    assert_eq!((scan.snapshots.len(), scan.semantic_noop_count), (3, 0));
    for (key, entry) in &index.files {
        assert_eq!(entry.effective_upload_body_witness_revision, 1);
        assert_eq!(
            entry.last_snapshot_fingerprint,
            previous.files[key].last_snapshot_fingerprint
        );
        assert_eq!(
            entry.last_upload_body_witness,
            previous.files[key].last_upload_body_witness
        );
    }
    let mut unaccepted = index.committable_subset(&previous, &BTreeSet::new(), &BTreeMap::new());
    assert!(unaccepted
        .files
        .values()
        .all(|entry| entry.effective_upload_body_witness_revision == 0));
    unaccepted.mark_bounded_sweep_unsettled();
    unaccepted
        .save_fixture(&home.join("scan-index.json"))
        .unwrap();
    let mut retry_index = ScanIndex::load(&home.join("scan-index.json")).unwrap();
    retry_index.activate_upload_context("already-admitted-context".into());
    retry_index.activate_effective_upload_body_witness_revision(1);
    let retry_previous = retry_index.clone();
    let mut retry =
        projection_adoption_scan(&root, &mut retry_index, MAX_BACKFILL_FILES_PER_SOURCE);
    finalize_scan_after_policy(SnapshotSource::Codex, &mut retry, &mut retry_index);
    assert_eq!((retry.scanned_file_count, retry.snapshots.len()), (3, 3));
    let accepted = retry
        .snapshots
        .iter()
        .map(|item| item.snapshot_fingerprint.clone())
        .collect();
    let mut settled = retry_index.committable_subset(&retry_previous, &accepted, &BTreeMap::new());
    crate::snapshots::e2_pipeline_scan_fixture::accept_upload_context_acks_for_test(
        &mut settled,
        &retry.snapshots,
        &crate::snapshots::e2_pipeline_scan_fixture::exact_acks_for_test(&retry.snapshots),
    );
    settled.save_fixture(&home.join("scan-index.json")).unwrap();
    let mut loaded = ScanIndex::load(&home.join("scan-index.json")).unwrap();
    assert_eq!(loaded.active_effective_upload_body_witness_revision, 0);
    loaded.activate_upload_context("already-admitted-context".into());
    loaded.activate_effective_upload_body_witness_revision(1);
    let stable = projection_adoption_scan(&root, &mut loaded, MAX_BACKFILL_FILES_PER_SOURCE);
    assert_eq!((stable.scanned_file_count, stable.snapshots.len()), (0, 0));
    let _ = fs::remove_dir_all(home);
}

#[test]
fn projection_adoption_partial_file_never_stamps_while_sibling_progresses() {
    let (home, root, mut index) = projection_adoption_fixture("projection-adoption-partial", 2);
    let partial_key = index.files.keys().next().unwrap().clone();
    // Keep the native owner while replacing all usage with one invalid record.
    let body = fs::read_to_string(&partial_key).unwrap();
    let header = body.lines().next().unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(header).unwrap()["type"],
        "session_meta"
    );
    let invalid = json!({"type":"event_msg","ordinal":1,"timestamp":"2026-07-22T08:00:00Z",
        "fixture_padding":"x".repeat(body.len()),"payload":{"type":"token_count","info":{"total_token_usage":{
            "input_tokens":"invalid","output_tokens":"invalid"}}}});
    fs::write(
        &partial_key,
        format!("{header}\n{invalid}\nnot valid json\n"),
    )
    .unwrap();
    index.activate_effective_upload_body_witness_revision(1);
    let previous = index.clone();
    let mut scan = projection_adoption_scan(&root, &mut index, MAX_BACKFILL_FILES_PER_SOURCE);
    assert!(!scan.census_complete);
    assert!(scan
        .pending_finalization
        .iter()
        .any(|pending| { pending.index_key == partial_key && !pending.parse_complete }));
    finalize_scan_after_policy(SnapshotSource::Codex, &mut scan, &mut index);
    assert_eq!((scan.scanned_file_count, scan.snapshots.len()), (2, 1));
    assert_eq!(
        index.files[&partial_key].effective_upload_body_witness_revision,
        0
    );
    assert!(index
        .files
        .iter()
        .filter(|(key, _)| **key != partial_key)
        .all(|(_, entry)| { entry.effective_upload_body_witness_revision == 1 }));
    let accepted = scan
        .snapshots
        .iter()
        .map(|item| item.snapshot_fingerprint.clone())
        .collect();
    let mut settled = index.committable_subset(&previous, &accepted, &BTreeMap::new());
    settled.save_fixture(&home.join("scan-index.json")).unwrap();
    let loaded = ScanIndex::load(&home.join("scan-index.json")).unwrap();
    assert_eq!(
        loaded.files[&partial_key].effective_upload_body_witness_revision,
        0
    );
    assert_eq!(
        loaded.files[&partial_key].last_upload_body_witness,
        previous.files[&partial_key].last_upload_body_witness
    );
    let _ = fs::remove_dir_all(home);
}

#[test]
fn projection_adoption_capped_pages_stamp_and_settle_individually() {
    let (home, root, mut index) = projection_adoption_fixture("projection-adoption-pages", 4);
    for page in 1..=2 {
        index.activate_effective_upload_body_witness_revision(1);
        let previous = index.clone();
        let mut scan = projection_adoption_scan(&root, &mut index, 2);
        assert_eq!(scan.scanned_file_count, 2);
        assert_eq!(scan.census_complete, page == 2);
        finalize_scan_after_policy(SnapshotSource::Codex, &mut scan, &mut index);
        assert_eq!((scan.snapshots.len(), scan.semantic_noop_count), (2, 0));
        assert_eq!(
            index
                .files
                .values()
                .filter(|entry| entry.effective_upload_body_witness_revision == 1)
                .count(),
            page * 2
        );
        let accepted = scan
            .snapshots
            .iter()
            .map(|item| item.snapshot_fingerprint.clone())
            .collect();
        let mut settled = index.committable_subset(&previous, &accepted, &BTreeMap::new());
        crate::snapshots::e2_pipeline_scan_fixture::accept_upload_context_acks_for_test(
            &mut settled,
            &scan.snapshots,
            &crate::snapshots::e2_pipeline_scan_fixture::exact_acks_for_test(&scan.snapshots),
        );
        settled.save_fixture(&home.join("scan-index.json")).unwrap();
        index = ScanIndex::load(&home.join("scan-index.json")).unwrap();
        index.activate_upload_context("already-admitted-context".into());
    }
    index.activate_effective_upload_body_witness_revision(1);
    let stable = projection_adoption_scan(&root, &mut index, 4);
    assert_eq!((stable.scanned_file_count, stable.snapshots.len()), (0, 0));
    assert!(stable.census_complete);
    let _ = fs::remove_dir_all(home);
}

#[test]
fn projection_adoption_zero_preserves_legacy_and_default_behavior() {
    let (home, root, mut index) = projection_adoption_fixture("projection-adoption-zero", 1);
    assert!(!serde_json::to_string(&index)
        .unwrap()
        .contains("effective_upload_body_witness_revision"));
    index.activate_effective_upload_body_witness_revision(0);
    let unchanged = projection_adoption_scan(&root, &mut index, 1);
    assert_eq!(unchanged.scanned_file_count, 0);
    // Callers using the default API do not downgrade an adopted checkpoint.
    index
        .files
        .values_mut()
        .next()
        .unwrap()
        .effective_upload_body_witness_revision = 1;
    let mut unchanged = projection_adoption_scan(&root, &mut index, 1);
    finalize_scan_after_policy(SnapshotSource::Codex, &mut unchanged, &mut index);
    assert_eq!(unchanged.scanned_file_count, 0);
    assert_eq!(
        index
            .files
            .values()
            .next()
            .unwrap()
            .effective_upload_body_witness_revision,
        1
    );
    let _ = fs::remove_dir_all(home);
}

/// `roots` Claude families (a root transcript plus one subagent each),
/// indexed and accepted under the released body-witness revision 1.
fn claude_context_backfill_fixture(name: &str, roots: usize) -> (PathBuf, PathBuf, ScanIndex) {
    let home = temp_dir(name);
    let root = home.join("project");
    for slot in 0..roots {
        let session = format!("aaaaaaaa-bbbb-4ccc-8ddd-{slot:012x}");
        for agent in [None, Some(format!("{slot:016x}"))] {
            let path = match &agent {
                Some(agent) => root
                    .join(&session)
                    .join("subagents")
                    .join(format!("agent-{agent}.jsonl")),
                None => root.join(format!("{session}.jsonl")),
            };
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            let request_id = agent.as_deref().unwrap_or("root");
            fs::write(
                &path,
                format!(
                    "{}\n",
                    json!({
                        "timestamp": "2026-08-23T18:20:00Z",
                        "type": "assistant",
                        "sessionId": session,
                        "agentId": agent,
                        "isSidechain": agent.is_some(),
                        "requestId": format!("request-{slot}-{request_id}"),
                        "message": {
                            "id": format!("message-{slot}-{request_id}"),
                            "model": "claude-haiku-4-5",
                            "usage": {"input_tokens": 10, "output_tokens": 1}
                        }
                    })
                ),
            )
            .unwrap();
        }
    }
    let mut index = ScanIndex::default();
    index.activate_upload_context("already-admitted-context".into());
    index.activate_effective_upload_body_witness_revision(1);
    let baseline = scan_source_roots(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&root),
        &mut index,
        "2026-08-23T18:30:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .unwrap();
    assert_eq!(baseline.snapshots.len(), roots * 2);
    index.record_accepted_snapshot_fingerprints(
        &baseline
            .snapshots
            .iter()
            .map(|item| item.snapshot_fingerprint.clone())
            .collect(),
    );
    // The same exact ACKs earn each file its receipt, as the service finish does.
    crate::snapshots::e2_pipeline_scan_fixture::accept_upload_context_acks_for_test(
        &mut index,
        &baseline.snapshots,
        &crate::snapshots::e2_pipeline_scan_fixture::exact_acks_for_test(&baseline.snapshots),
    );
    index.save_fixture(&home.join("scan-index.json")).unwrap();
    let mut loaded = ScanIndex::load(&home.join("scan-index.json")).unwrap();
    loaded.activate_upload_context("already-admitted-context".into());
    assert_eq!(loaded.files.len(), roots * 2);
    assert!(loaded
        .files
        .values()
        .all(|entry| entry.effective_upload_body_witness_revision == 1));
    (home, root, loaded)
}

fn claude_context_backfill_scan(
    root: &Path,
    index: &mut ScanIndex,
    limit: usize,
) -> SourceScanResult {
    index.activate_upload_context("already-admitted-context".into());
    index.activate_effective_upload_body_witness_revision(
        crate::snapshot_sync::effective_upload_body_witness_revision(SnapshotSource::ClaudeCode),
    );
    index.adopt_effective_upload_body_witness_revision_monotonically();
    scan_source_roots_with_limit(
        SnapshotSource::ClaudeCode,
        &[root.to_path_buf()],
        index,
        "2026-08-23T18:40:00Z",
        BACKFILL_WINDOW_DAYS,
        limit,
    )
    .unwrap()
}

#[test]
fn claude_context_backfill_leaves_codex_and_pi_unselected() {
    use crate::snapshot_sync::effective_upload_body_witness_revision as revision;
    assert_eq!(
        (
            revision(SnapshotSource::Codex),
            revision(SnapshotSource::Pi)
        ),
        (1, 1)
    );
    let (home, root, mut index) = projection_adoption_fixture("claude-context-backfill-codex", 3);
    index.activate_effective_upload_body_witness_revision(1);
    let previous = index.clone();
    // The Claude-only list never holds Codex adoption, whatever its age.
    let mut adopted = claude_reemission_exclusions::with_no_list_cutoff(u64::MAX, || {
        projection_adoption_scan(&root, &mut index, MAX_BACKFILL_FILES_PER_SOURCE)
    });
    assert_eq!(adopted.scanned_file_count, 3);
    finalize_scan_after_policy(SnapshotSource::Codex, &mut adopted, &mut index);
    let accepted = adopted
        .snapshots
        .iter()
        .map(|item| item.snapshot_fingerprint.clone())
        .collect();
    let mut settled = index.committable_subset(&previous, &accepted, &BTreeMap::new());
    crate::snapshots::e2_pipeline_scan_fixture::accept_upload_context_acks_for_test(
        &mut settled,
        &adopted.snapshots,
        &crate::snapshots::e2_pipeline_scan_fixture::exact_acks_for_test(&adopted.snapshots),
    );
    settled.save_fixture(&home.join("scan-index.json")).unwrap();
    let mut loaded = ScanIndex::load(&home.join("scan-index.json")).unwrap();
    loaded.activate_upload_context("already-admitted-context".into());
    loaded.activate_effective_upload_body_witness_revision(revision(SnapshotSource::Codex));
    let codex = projection_adoption_scan(&root, &mut loaded, MAX_BACKFILL_FILES_PER_SOURCE);
    assert_eq!(codex.scanned_file_count, 0, "Codex history is not re-read");
    let _ = fs::remove_dir_all(home);

    let pi_root = temp_dir("claude-context-backfill-pi");
    fs::write(
        pi_root.join("session.jsonl"),
        concat!(
            "{\"type\":\"session\",\"id\":\"fixture-session\",\"timestamp\":\"2026-07-22T08:00:00Z\"}\n",
            "{\"type\":\"message_end\",\"message\":{\"responseId\":\"pi-response\",\"model\":\"gpt-5.4\",\"timestamp\":\"1784707201000\",\"usage\":{\"input\":30,\"output\":3}}}\n",
        ),
    )
    .unwrap();
    let mut pi_index = ScanIndex::default();
    pi_index.activate_effective_upload_body_witness_revision(1);
    let first = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&pi_root),
        &mut pi_index,
        "2026-07-22T08:02:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .unwrap();
    assert_eq!(first.scanned_file_count, 1);
    pi_index.activate_effective_upload_body_witness_revision(revision(SnapshotSource::Pi));
    let pi = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&pi_root),
        &mut pi_index,
        "2026-07-22T08:03:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .unwrap();
    assert_eq!(pi.scanned_file_count, 0, "Pi history is not re-read");
    let _ = fs::remove_dir_all(pi_root);
}

fn body_witness_finalizer_scan(
    root: &Path,
    index: &mut ScanIndex,
    revision: usize,
) -> SourceScanResult {
    let base = "{\"timestamp\":\"2026-08-20T12:00:01Z\",\"sessionId\":\"curve-session\",\"requestId\":\"req_curve_1\",\"message\":{\"id\":\"msg_curve_1\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":100,\"output_tokens\":5}}}\n";
    fs::write(
        root.join("curve-session.jsonl"),
        format!("{base}{}", "{}\n".repeat(revision)),
    )
    .expect("write forced-parse fixture");
    let result = scan_source_roots_with_limit(
        SnapshotSource::ClaudeCode,
        &[root.to_path_buf()],
        index,
        "2026-08-20T12:05:00Z",
        BACKFILL_WINDOW_DAYS,
        MAX_BACKFILL_FILES_PER_SOURCE,
    )
    .expect("scan forced-parse fixture");
    assert_eq!(result.snapshots.len(), 1);
    assert!(!result.snapshots[0].tool_usage_truncated);
    result
}

/// A delivery-only projection: it declares a witnessed leaf the raw body
/// omits, so the effective witness differs from the raw one.
fn projected_body_witness(item: &SnapshotItem) -> String {
    assert_eq!(
        item.snapshot_fingerprint,
        snapshot_fingerprint(SnapshotSource::ClaudeCode, item),
        "effective witness runs after semantic fingerprint recomputation"
    );
    let mut effective = item.clone();
    effective.tool_usage_truncated = true;
    snapshot_upload_body_witness(&effective)
}

#[test]
fn body_witness_finalizer_effective_projection_changes_only_delivery() {
    let root = temp_dir("body-witness-finalizer-effective");
    let mut index = ScanIndex::default();
    let mut first = body_witness_finalizer_scan(&root, &mut index, 1);
    let mut raw = first.snapshots[0].clone();
    raw.snapshot_fingerprint = snapshot_fingerprint(SnapshotSource::ClaudeCode, &raw);
    let raw_bytes = serde_json::to_vec(&raw).unwrap();
    first.snapshots[0].snapshot_fingerprint = "provisional".into();
    finalize_scan_after_policy_with_body_witness(
        SnapshotSource::ClaudeCode,
        &mut first,
        &mut index,
        projected_body_witness,
    );
    assert_eq!(serde_json::to_vec(&first.snapshots[0]).unwrap(), raw_bytes);
    let semantic_state = index.file_snapshot_fingerprints.clone();
    let activity_state = index.snapshot_activity_at.clone();
    for (revision, omitted, expected_count) in [(2, true, 0), (3, false, 1), (4, false, 0)] {
        let mut scan = body_witness_finalizer_scan(&root, &mut index, revision);
        let mut local_item = scan.snapshots[0].clone();
        local_item.snapshot_fingerprint =
            snapshot_fingerprint(SnapshotSource::ClaudeCode, &local_item);
        let local_bytes = serde_json::to_vec(&local_item).unwrap();
        scan.snapshots[0].snapshot_fingerprint = "provisional".into();
        finalize_scan_after_policy_with_body_witness(
            SnapshotSource::ClaudeCode,
            &mut scan,
            &mut index,
            |item| {
                if omitted {
                    projected_body_witness(item)
                } else {
                    assert_eq!(item.snapshot_fingerprint, raw.snapshot_fingerprint);
                    snapshot_upload_body_witness(item)
                }
            },
        );
        assert_eq!(scan.snapshots.len(), expected_count);
        assert_eq!(scan.semantic_noop_count, 1 - expected_count);
        assert_eq!(index.file_snapshot_fingerprints, semantic_state);
        assert_eq!(index.snapshot_activity_at, activity_state);
        if expected_count == 1 {
            assert_eq!(serde_json::to_vec(&scan.snapshots[0]).unwrap(), local_bytes);
        }
    }
    let _ = fs::remove_dir_all(root);
}

#[test]
fn body_witness_finalizer_quarantine_uses_effective_projection() {
    let root = temp_dir("body-witness-finalizer-quarantine");
    let mut index = ScanIndex::default();
    let mut first = body_witness_finalizer_scan(&root, &mut index, 1);
    finalize_scan_after_policy_with_body_witness(
        SnapshotSource::ClaudeCode,
        &mut first,
        &mut index,
        projected_body_witness,
    );
    let item = &first.snapshots[0];
    let raw_witness = snapshot_upload_body_witness(item);
    let effective_witness = projected_body_witness(item);
    assert_ne!(raw_witness, effective_witness);
    let scan = body_witness_finalizer_scan(&root, &mut index, 2);
    for (witness, expected_count) in [(effective_witness, 0), (raw_witness, 1)] {
        let mut retry_index = index.clone();
        let mut retry = scan.clone();
        let mut record = snapshot_quarantine_record(SnapshotSource::ClaudeCode);
        record.upload_body_witness = Some(witness);
        retry_index
            .quarantined_snapshot_fingerprints
            .insert(item.snapshot_fingerprint.clone(), record);
        retry.snapshots[0].snapshot_fingerprint = "provisional".into();
        let calls = std::cell::Cell::new(0);
        finalize_scan_after_policy_with_body_witness(
            SnapshotSource::ClaudeCode,
            &mut retry,
            &mut retry_index,
            |item| {
                calls.set(calls.get() + 1);
                projected_body_witness(item)
            },
        );
        assert_eq!(calls.get(), 2, "file fold and quarantine share the witness");
        assert_eq!(retry.snapshots.len(), expected_count);
        assert_eq!(retry.semantic_noop_count, 1 - expected_count);
    }
    let _ = fs::remove_dir_all(root);
}

#[test]
fn claude_desktop_user_title_overrides_transcript_title() {
    let (home, transcript_path, projects_root) = claude_desktop_fixture(
        "claude-desktop-user-override",
        "s-2",
        "{\"cliSessionId\":\"s-2\",\"title\":\"My renamed session\",\"titleSource\":\"user\"}",
        concat!(
            "{\"timestamp\":\"2026-07-10T10:00:00Z\",\"sessionId\":\"s-2\",\"summary\":\"Stale summary title\"}\n",
            "{\"timestamp\":\"2026-07-10T10:01:00Z\",\"sessionId\":\"s-2\",\"message\":{\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":5,\"output_tokens\":2}}}\n",
        ),
    );
    let metadata = ClaudeTitleMetadata::load_from_roots(std::slice::from_ref(&projects_root));

    let item = parse_claude_code_jsonl_file_with_title_metadata(
        &transcript_path,
        "2026-07-10T10:04:00Z",
        "fp".to_string(),
        &metadata,
    )
    .expect("parse")
    .into_iter()
    .next()
    .expect("snapshot");

    assert_eq!(
        item.session_display_name.as_deref(),
        Some("My renamed session")
    );
    assert_eq!(
        item.session_display_name_source.as_deref(),
        Some("desktop_title")
    );

    let _ = fs::remove_dir_all(home);
}

/// Build a fake home with one Claude transcript and one desktop-store
/// session file, returning (home, transcript_path, projects_root).
fn claude_desktop_fixture(
    name: &str,
    session_id: &str,
    desktop_json: &str,
    transcript: &str,
) -> (PathBuf, PathBuf, PathBuf) {
    let home = temp_dir(name);
    let projects_root = home.join(".claude").join("projects");
    let project_dir = projects_root.join("-Users-dev-repo");
    fs::create_dir_all(&project_dir).expect("create project dir");
    let transcript_path = project_dir.join(format!("{session_id}.jsonl"));
    fs::write(&transcript_path, transcript).expect("write transcript");
    let store_dir = home
        .join("Library")
        .join("Application Support")
        .join("Claude")
        .join("claude-code-sessions")
        .join("account-ctx")
        .join("workspace");
    fs::create_dir_all(&store_dir).expect("create store dir");
    fs::write(store_dir.join("local_desktop-1.json"), desktop_json).expect("write store");
    (home, transcript_path, projects_root)
}

fn claude_original_carrier_fixture(metadata: &ClaudeTitleMetadata, prefix: &str) -> SnapshotItem {
    // Several tests call this helper concurrently. Timestamp-only names
    // plus create_dir_all can adopt another call's transcript directory.
    let root = crate::test_scratch::ScratchDir::new("claude-original-carrier");
    let path = root.join("native-session.jsonl");
    let record = json!({"timestamp":"2026-09-30T10:00:00Z", "type":"assistant",
        "sessionId":"native-session", "requestId":"owned-request", "message":{
        "id":"message-1", "role":"assistant", "model":"claude-opus-4-8", "content":[{"type":"tool_use","id":"tool-1","name":"Read","input":{}}], "usage":{"input_tokens":10,"output_tokens":2}}});
    let owned_start = json!({"timestamp":"2026-09-30T09:59:00Z", "type":"assistant",
        "sessionId":"native-session", "forkedFrom":{"sessionId":"parent-session","messageUuid":"copied-message"},
        "requestId":"copied-request", "message":{"id":"copied-message", "model":"claude-opus-4-8",
        "usage":{"input_tokens":100,"output_tokens":50}}});
    fs::write(&path, format!("{prefix}{owned_start}\n{record}\n")).unwrap();
    // Born before its first line, as a fork's file is; the test file
    // system's birth (now) would make both responses copied.
    let born = OffsetDateTime::parse("2026-09-30T09:58:00Z", &Rfc3339)
        .unwrap()
        .unix_timestamp_nanos() as u64;
    let mut item = crate::snapshots::claude_history_upgrade::with_staged_births_for_test(
        BTreeMap::from([(local_index_key(&path), born)]),
        || {
            crate::snapshots::e2_pipeline_scan_fixture::parse_ordinary_with_metadata(
                &path,
                "2026-09-30T10:05:00Z",
                "f".repeat(64),
                metadata,
            )
        },
    )
    .unwrap()
    .remove(0);
    let mut index = ScanIndex::default();
    apply_claude_reported_usage_with_index(
        std::slice::from_mut(&mut item),
        &crate::claude_local_otel::ClaudeLocalOtelLoadReport::default(),
        &crate::claude_local_otel::ClaudeTraceOwnershipLoadReport::default(),
        &mut index,
    );
    item
}

fn claude_original_carrier_metadata() -> ClaudeTitleMetadata {
    let root = crate::test_scratch::ScratchDir::new("claude-original-native-index");
    let path = root
        .join("123e4567-e89b-12d3-a456-426614174000")
        .join("123e4567-e89b-12d3-a456-426614174001")
        .join("native.json");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(
        &path,
        r#"{"cliSessionId":"native-session","createdAt":"2026-09-30T10:00:00Z"}"#,
    )
    .unwrap();
    let entry = load_claude_desktop_session_title(
        &path,
        claude_desktop_account_identifier_hash(&root, &path),
        claude_desktop_original_identity(&root, &path),
    )
    .unwrap()
    .unwrap();
    let mut index = ScanIndex::default();
    index
        .claude_desktop_title_files
        .insert(local_index_key(&path), entry);
    let restored: ScanIndex = serde_json::from_slice(&serde_json::to_vec(&index).unwrap()).unwrap();
    ClaudeTitleMetadata::from_durable_index(&restored, false)
}

fn claude_original_carrier_missing_metadata() -> ClaudeTitleMetadata {
    let mut metadata = claude_original_carrier_metadata();
    // Isolate the additive original pair: existing scalar account stays
    // identical to an older durable index that had no organization leaf.
    metadata.original_identity_evidence.clear();
    metadata
}

#[test]
fn claude_original_carrier_actual_parse_preserves_identity_and_usage() {
    let metadata = claude_original_carrier_metadata();
    let complete = claude_original_carrier_fixture(&metadata, "");
    let missing = claude_original_carrier_fixture(&claude_original_carrier_missing_metadata(), "");
    let identity = complete.session_account_evidence.as_ref().unwrap();
    assert_eq!(identity.identity_disposition, Some("complete"));
    assert_eq!(
        identity.source_created_at.as_deref(),
        Some("2026-09-30T10:00:00Z")
    );
    assert_eq!(
        (
            complete.input_tokens,
            complete.output_tokens,
            complete.request_count
        ),
        (10, 2, 1)
    );
    assert_eq!(complete.model_usage, missing.model_usage);
    assert_eq!(complete.usage_buckets, missing.usage_buckets);
    assert_eq!(
        snapshot_semantic_component_hashes(SnapshotSource::ClaudeCode, &complete),
        snapshot_semantic_component_hashes(SnapshotSource::ClaudeCode, &missing)
    );
    let wire = serde_json::to_value(&missing).unwrap();
    assert_eq!(
        wire["session_account_evidence"]["identity_disposition"],
        "missing"
    );
    assert!(wire["session_account_evidence"]
        .get("account_identifier_hash")
        .is_none());
    assert!(wire["session_account_evidence"]
        .get("provider_workspace_hash")
        .is_none());
    let partial = claude_original_carrier_fixture(&metadata, "malformed\n");
    assert_eq!(
        partial
            .session_account_evidence
            .unwrap()
            .identity_disposition,
        Some("missing")
    );
    let invalid_fork = format!(
        "{}\n",
        json!({"timestamp":"2026-09-30T09:59:00Z",
        "type":"assistant", "sessionId":"native-session", "forkedFrom":{"sessionId":"parent"},
        "requestId":"unknown-request", "message":{"id":"unknown-message","model":"claude-opus-4-8",
        "usage":{"input_tokens":100,"output_tokens":50}}})
    );
    let semantic_partial = claude_original_carrier_fixture(&metadata, &invalid_fork);
    assert_eq!(
        (
            semantic_partial.input_tokens,
            semantic_partial.output_tokens
        ),
        (10, 2)
    );
    assert_eq!(
        semantic_partial
            .session_account_evidence
            .unwrap()
            .identity_disposition,
        Some("missing")
    );
    let mut incomplete = metadata.clone();
    incomplete.sidecar_census_incomplete = true;
    incomplete.original_identity_census_incomplete = true;
    assert_eq!(
        claude_original_carrier_fixture(&incomplete, "")
            .session_account_evidence
            .unwrap()
            .identity_disposition,
        Some("missing")
    );
    let mut imported = metadata.clone();
    let mut entry = imported
        .original_identity_evidence
        .remove("native-session")
        .unwrap()
        .pop_first()
        .unwrap();
    entry.imported = true;
    imported
        .original_identity_evidence
        .insert("native-session".into(), BTreeSet::from([entry]));
    assert_eq!(
        claude_original_carrier_fixture(&imported, "")
            .session_account_evidence
            .unwrap()
            .identity_disposition,
        Some("missing")
    );
    let mut conflict = metadata;
    let mut other = conflict.original_identity_evidence["native-session"]
        .first()
        .unwrap()
        .clone();
    other.provider_workspace_hash = Some("c".repeat(64));
    conflict
        .original_identity_evidence
        .get_mut("native-session")
        .unwrap()
        .insert(other);
    let identity = claude_original_carrier_fixture(&conflict, "")
        .session_account_evidence
        .unwrap();
    assert_eq!(identity.identity_disposition, Some("conflict"));
    assert_eq!(
        identity.account_identifier_hash,
        ottto_core::billing_identity_hash(
            "anthropic",
            "account",
            "123e4567-e89b-12d3-a456-426614174000"
        )
    );
    assert!(identity.provider_workspace_hash.is_none());
    assert_eq!(
        claude_original_carrier_fixture(&conflict, &invalid_fork)
            .session_account_evidence
            .unwrap()
            .identity_disposition,
        Some("conflict")
    );
}

#[test]
fn claude_original_carrier_healthy_paged_refresh_keeps_completed_identity() {
    let root = temp_dir("claude-original-paged-stability");
    let bucket = root
        .join("123e4567-e89b-12d3-a456-426614174000")
        .join("123e4567-e89b-12d3-a456-426614174001");
    fs::create_dir_all(&bucket).unwrap();
    for number in 0..MAX_CLAUDE_DESKTOP_SESSION_FILES + 1 {
        fs::write(
            bucket.join(format!("{number:05}.json")),
            format!(r#"{{"cliSessionId":"session-{number}"}}"#),
        )
        .unwrap();
    }
    let dirs = BTreeSet::from([root.clone()]);
    let mut index = ScanIndex::default();
    let first = ClaudeTitleMetadata::load_from_store_dirs_with_index(
        &dirs,
        &mut index,
        "2026-09-30T10:00:00Z",
    );
    assert!(first.original_identity_census_incomplete);
    let complete = ClaudeTitleMetadata::load_from_store_dirs_with_index(
        &dirs,
        &mut index,
        "2026-09-30T10:05:00Z",
    );
    assert_eq!(
        complete
            .session_account_evidence("session-0")
            .identity_disposition,
        Some("complete")
    );
    let fingerprint = complete.session_sidecar_fingerprint("session-0");
    let mut restored: ScanIndex =
        serde_json::from_slice(&serde_json::to_vec(&index).unwrap()).unwrap();
    for minute in [10, 15, 20, 25] {
        let refreshed = ClaudeTitleMetadata::load_from_store_dirs_with_index(
            &dirs,
            &mut restored,
            &format!("2026-09-30T10:{minute:02}:00Z"),
        );
        assert_eq!(
            refreshed
                .session_account_evidence("session-0")
                .identity_disposition,
            Some("complete")
        );
        assert_eq!(
            refreshed.session_sidecar_fingerprint("session-0"),
            fingerprint
        );
    }
    fs::write(
        bucket.join("00000.json"),
        br#"{"cliSessionId":"changed-session"}"#,
    )
    .unwrap();
    let changed = ClaudeTitleMetadata::load_from_store_dirs_with_index(
        &dirs,
        &mut restored,
        "2026-09-30T10:27:00Z",
    );
    assert!(
        changed.original_identity_census_incomplete,
        "changed original evidence waits for complete bounded refresh"
    );
    assert_eq!(
        changed
            .session_account_evidence("changed-session")
            .identity_disposition,
        Some("missing")
    );
    let settled = ClaudeTitleMetadata::load_from_store_dirs_with_index(
        &dirs,
        &mut restored,
        "2026-09-30T10:29:00Z",
    );
    assert_eq!(
        settled
            .session_account_evidence("changed-session")
            .identity_disposition,
        Some("complete")
    );
    // Actual malformed input invalidates the prior completed evaluation;
    // retry backoff cannot accidentally restore it from the durable index.
    fs::write(bucket.join("00000.json"), b"{bad json}").unwrap();
    let lost = ClaudeTitleMetadata::load_from_store_dirs_with_index(
        &dirs,
        &mut restored,
        "2026-09-30T10:30:00Z",
    );
    assert_eq!(
        lost.session_account_evidence("changed-session")
            .identity_disposition,
        Some("missing")
    );
    let backed_off = ClaudeTitleMetadata::load_from_store_dirs_with_index(
        &dirs,
        &mut restored,
        "2026-09-30T10:30:01Z",
    );
    assert_eq!(
        backed_off
            .session_account_evidence("changed-session")
            .identity_disposition,
        Some("missing")
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn claude_original_carrier_census_loss_revisits_consumed_transcript_page() {
    let record = |id: &str| {
        json!({"timestamp":"2026-09-30T10:00:00Z", "sessionId":id,
        "message":{"id":id,"model":"claude-opus-4-8","usage":{"input_tokens":5,"output_tokens":2}}})
        .to_string()
    };
    let (home, first_path, projects) = claude_desktop_fixture(
        "claude-original-loss-revisit",
        "a-session",
        "{}",
        &record("a-session"),
    );
    fs::write(
        first_path.with_file_name("b-session.jsonl"),
        record("b-session"),
    )
    .unwrap();
    let store = home.join("Library/Application Support/Claude/claude-code-sessions");
    fs::remove_dir_all(store.join("account-ctx")).unwrap();
    let bucket = store
        .join("123e4567-e89b-12d3-a456-426614174000")
        .join("123e4567-e89b-12d3-a456-426614174001");
    fs::create_dir_all(&bucket).unwrap();
    for id in ["a-session", "b-session"] {
        fs::write(
            bucket.join(format!("{id}.json")),
            format!(r#"{{"cliSessionId":"{id}","createdAt":"2026-09-30T10:00:00Z"}}"#),
        )
        .unwrap();
    }
    let mut index = ScanIndex::default();
    let first = scan_source_roots_with_limit(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&projects),
        &mut index,
        "2026-09-30T10:05:00Z",
        BACKFILL_WINDOW_DAYS,
        1,
    )
    .unwrap();
    assert_eq!(first.snapshots.len(), 1);
    let consumed_id = first.snapshots[0].source_session_id.clone();
    assert_eq!(
        first.snapshots[0]
            .session_account_evidence
            .as_ref()
            .unwrap()
            .identity_disposition,
        Some("complete")
    );
    fs::write(bucket.join("a-session.json"), b"{bad json}").unwrap();
    let lost = scan_source_roots_with_limit(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&projects),
        &mut index,
        "2026-09-30T10:06:00Z",
        BACKFILL_WINDOW_DAYS,
        1,
    )
    .unwrap();
    assert_eq!(lost.snapshots.len(), 1);
    assert_eq!(
        lost.snapshots[0].source_session_id, consumed_id,
        "revisit consumed page, not remaining sibling"
    );
    assert_eq!(
        lost.snapshots[0]
            .session_account_evidence
            .as_ref()
            .unwrap()
            .identity_disposition,
        Some("missing")
    );
    let continued = scan_source_roots_with_limit(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&projects),
        &mut index,
        "2026-09-30T10:06:01Z",
        BACKFILL_WINDOW_DAYS,
        1,
    )
    .unwrap();
    assert!(
        continued
            .snapshots
            .iter()
            .all(|item| item.source_session_id != consumed_id),
        "persistent failure must not continually reset traversal"
    );
    fs::remove_dir_all(home).unwrap();
}

#[test]
fn claude_original_carrier_creation_never_comes_from_retained_activity() {
    let metadata = claude_original_carrier_metadata();
    for (created, expected) in [
        (Some("2026-09-30T09:00:00Z"), Some("complete")),
        (None, Some("missing")),
        (Some("invalid"), Some("missing")),
        (Some("2026-09-30T10:01:00Z"), Some("missing")),
        (Some("2027-09-30T10:00:00Z"), Some("missing")),
    ] {
        let mut candidate = metadata.clone();
        let mut entry = candidate
            .original_identity_evidence
            .remove("native-session")
            .unwrap()
            .pop_first()
            .unwrap();
        entry.source_created_at = created.map(str::to_string);
        candidate
            .original_identity_evidence
            .insert("native-session".into(), BTreeSet::from([entry]));
        let item = claude_original_carrier_fixture(&candidate, "");
        let evidence = item.session_account_evidence.unwrap();
        assert_eq!(evidence.identity_disposition, expected);
        assert_eq!(
            evidence.source_created_at.as_deref(),
            if expected == Some("complete") {
                created
            } else {
                None
            }
        );
        assert_eq!((item.input_tokens, item.output_tokens), (10, 2));
    }
}

#[test]
fn claude_original_carrier_requires_owned_id_and_tracks_census_recovery() {
    let metadata = claude_original_carrier_metadata();
    let root = temp_dir("claude-original-no-owned-id");
    let path = root.join("native-session.jsonl");
    fs::write(
        &path,
        json!({"timestamp":"2026-09-30T10:00:00Z", "message":{
        "id":"message", "model":"claude-opus-4-8","usage":{"input_tokens":10,"output_tokens":2}}})
        .to_string(),
    )
    .unwrap();
    let item = parse_claude_code_jsonl_file_with_title_metadata(
        &path,
        "2026-09-30T10:05:00Z",
        "f".repeat(64),
        &metadata,
    )
    .unwrap()
    .remove(0);
    assert_eq!(item.source_session_id, "native-session");
    assert_eq!(
        item.session_account_evidence.unwrap().identity_disposition,
        Some("missing")
    );
    let healthy = metadata.session_sidecar_fingerprint("native-session");
    let mut incomplete = metadata;
    incomplete.sidecar_census_incomplete = true;
    incomplete.original_identity_census_incomplete = true;
    let partial = incomplete.session_sidecar_fingerprint("native-session");
    assert_ne!(
        healthy, partial,
        "census recovery must re-evaluate unchanged transcripts"
    );
    incomplete.sidecar_census_incomplete = false;
    incomplete.original_identity_census_incomplete = false;
    assert_eq!(
        healthy,
        incomplete.session_sidecar_fingerprint("native-session")
    );
    let mut candidate = test_candidate(path.clone());
    candidate.source_file_fingerprint = partial;
    let mut index = ScanIndex::default();
    index.record(
        candidate.clone(),
        Some("settled".into()),
        ScanParseOutcome::Snapshot,
    );
    index
        .snapshot_activity_at
        .insert("settled".into(), Some("2026-09-30T10:00:00Z".into()));
    assert_eq!(
        index.candidate_decision(&candidate),
        CandidateDecision::Skip
    );
    candidate.source_file_fingerprint = healthy;
    assert_eq!(
        index.candidate_decision(&candidate),
        CandidateDecision::Parse,
        "actual selection must revisit unchanged transcript after census recovery"
    );
    index.record(
        candidate.clone(),
        Some("settled".into()),
        ScanParseOutcome::Snapshot,
    );
    assert_eq!(
        index.candidate_decision(&candidate),
        CandidateDecision::Skip,
        "recovery converges instead of forcing repeated uploads"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn claude_original_carrier_source_generated_wire_corpus() {
    // Released pre-flip bytes built without e2::finish_page, which emits the hours gate on.

    let complete = claude_original_carrier_fixture(&claude_original_carrier_metadata(), "");
    assert!(complete
        .tool_usage
        .as_ref()
        .is_some_and(|rows| rows.iter().any(|row| row.name == "Read" && row.count == 1)));
    let mut cases = Vec::new();
    let mut declared_cases = Vec::new();
    for disposition in ["complete", "missing", "conflict"] {
        for cache in [false, true] {
            let mut item = complete.clone();
            if disposition == "missing" {
                item = claude_original_carrier_fixture(
                    &claude_original_carrier_missing_metadata(),
                    "",
                );
            } else if disposition == "conflict" {
                let mut metadata = claude_original_carrier_metadata();
                let mut other = metadata.original_identity_evidence["native-session"]
                    .first()
                    .unwrap()
                    .clone();
                other.provider_workspace_hash = Some("c".repeat(64));
                metadata
                    .original_identity_evidence
                    .get_mut("native-session")
                    .unwrap()
                    .insert(other);
                item = claude_original_carrier_fixture(&metadata, "");
            }
            prepare_cache_observations(&mut item, None);
            if !cache {
                item.cache_observations = None;
                item.cache_observations_state = None;
            }
            let source_item = item;
            for tools in [
                "omitted",
                "empty_default_only",
                "nonempty",
                "truncated_only",
            ] {
                let mut item = source_item.clone();
                match tools {
                    "omitted" | "truncated_only" => item.tool_usage = None,
                    "empty_default_only" => item.tool_usage = Some(vec![]),
                    _ => {}
                }
                item.tool_usage_truncated = tools == "truncated_only";
                let mut request = valid_v6_batch_request();
                request.source = "claude_code".into();
                request.snapshots = vec![item];
                apply_upload_policy(
                    SnapshotSource::ClaudeCode,
                    &mut request.snapshots,
                    request.upload_policy,
                );
                request.snapshots[0].snapshot_fingerprint =
                    snapshot_fingerprint(SnapshotSource::ClaudeCode, &request.snapshots[0]);
                let item = &request.snapshots[0];
                assert_eq!(
                    item.session_account_evidence
                        .as_ref()
                        .unwrap()
                        .identity_disposition,
                    Some(disposition)
                );
                assert_eq!(snapshot_upload_body_witness_version(item), Some(23));
                assert_eq!(item.cache_observations.is_some(), cache);
                assert_eq!(
                    item.session_account_evidence,
                    source_item.session_account_evidence
                );
                assert_eq!(
                    (item.input_tokens, item.output_tokens, item.request_count),
                    (
                        source_item.input_tokens,
                        source_item.output_tokens,
                        source_item.request_count
                    )
                );
                assert_eq!(item.model_usage, source_item.model_usage);
                assert_eq!(item.usage_buckets, source_item.usage_buckets);
                let bytes = serde_json::to_vec(&request).unwrap();
                let wire: Value = serde_json::from_slice(&bytes).unwrap();
                let projection = snapshot_upload_body_witness_payload(item);
                for field in [
                    "session_account_evidence",
                    "tool_usage",
                    "tool_usage_truncated",
                ] {
                    assert_eq!(
                        projection.get(field),
                        wire["snapshots"][0].get(field),
                        "original Claude declared presence: {field}/{tools}"
                    );
                }
                assert_eq!(
                    wire["snapshots"][0].get("tool_usage_truncated"),
                    (tools == "truncated_only").then_some(&Value::Bool(true))
                );
                let canonical = crate::canonical_json::canonicalize(&projection).unwrap();
                let digest = snapshot_upload_body_witness(item);
                assert_eq!(digest, format!("{:x}", Sha256::digest(&canonical)));
                let public = if cache { 13 } else { 7 };
                let response = |version, proof, unchanged| {
                    let reference = crate::snapshot_client::SnapshotEntityRef {
                        source_session_id: item.source_session_id.clone(),
                        snapshot_fingerprint: item.snapshot_fingerprint.clone(),
                        occurrence_count: 1,
                        body_witness_version: version,
                        body_witness_digest: proof,
                        head_etag: item.cache_observations.as_ref().map(|_| "a".repeat(64)),
                        head_challenge: None,
                        unchanged_basis: None,
                        cache_observations_state: None,
                    };
                    crate::snapshot_client::SnapshotBatchResponse {
                        conflict_rescans: Default::default(),
                        accepted: 1,
                        disabled: false,
                        disabled_reason: None,
                        entity_ack_contract: Some(SNAPSHOT_ENTITY_ACK_CONTRACT.into()),
                        accepted_entities: if unchanged {
                            vec![]
                        } else {
                            vec![reference.clone()]
                        },
                        unchanged_entities: if unchanged { vec![reference] } else { vec![] },
                        rejected_entities: vec![],
                        conflict_entities: vec![],
                    }
                };
                for unchanged in [false, true] {
                    response(Some(public), Some(digest.clone()), unchanged)
                        .validate_entity_ack(&request)
                        .unwrap();
                    for (version, proof) in [
                        (Some(public), Some("0".repeat(64))),
                        (None, None),
                        (Some(23), Some(digest.clone())),
                        (Some(if cache { 7 } else { 13 }), Some(digest.clone())),
                    ] {
                        assert!(response(version, proof, unchanged)
                            .validate_entity_ack(&request)
                            .is_err());
                    }
                }
                let case = json!({"disposition":disposition,"cache":cache,
                "provenance":"actual Claude transcript parser, original Desktop index and normal HTTP serializer",
                "wire":wire,
                "wire_body_utf8":String::from_utf8(bytes).unwrap(),
                "internal_version":snapshot_upload_body_witness_version(item),
                "released_ack_version":public,
                "digest":digest,
                "body_projection":projection,
                "cache_observations_state":item.cache_observations_state});
                if tools == "nonempty" {
                    cases.push(case.clone());
                }
                let mut declared_case = case;
                declared_case["tools"] = json!(tools);
                declared_case["body_projection_canonical_utf8"] =
                    json!(String::from_utf8(canonical).unwrap());
                declared_cases.push(declared_case);
            }
        }
    }
    assert_eq!(cases.len(), 6);
    let bytes = serde_json::to_vec_pretty(
        &json!({"contract_version":"claude_original_wire_corpus:v1", "cases":cases}),
    )
    .unwrap();
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/snapshot-audit/claude-original-source-corpus-v1.json");
    if std::env::var_os("UPDATE_CLAUDE_ORIGINAL_CORPUS").is_some() {
        fs::write(&fixture, &bytes).unwrap();
    }
    assert_eq!(fs::read(&fixture).unwrap(), bytes,
        "regenerate only from the actual Claude source/index/HTTP path with UPDATE_CLAUDE_ORIGINAL_CORPUS=1");
    if let Ok(output) = std::env::var("OTTTO_CLAUDE_ORIGINAL_CORPUS_OUT") {
        fs::write(output, &bytes).unwrap();
    }
    assert_eq!(declared_cases.len(), 24);
    if let Ok(output) = std::env::var("OTTTO_CLAUDE_ORIGINAL_DECLARED_CORPUS_OUT") {
        fs::write(output, serde_json::to_vec_pretty(
            &json!({"contract_version":"claude_original_declared_wire_corpus:v1", "cases":declared_cases})
        ).unwrap()).unwrap();
    }
}

#[test]
fn claude_original_carrier_request_observations_veto_without_creating_identity() {
    use crate::claude_local_otel::{
        ClaudeIdentityAttributeEvidence, ClaudeIdentityAttributeOrigin, ClaudeIdentityDisposition,
        ClaudeLocalOtelEvidence, ClaudeRequestIdentityEvidence,
    };
    let original = claude_original_carrier_fixture(&claude_original_carrier_metadata(), "");
    let observed = |request: &str, org: &str| ClaudeLocalOtelEvidence {
        request_id: request.into(),
        request_identity: Some(std::sync::Arc::new(ClaudeRequestIdentityEvidence {
            identity_hash_scheme: "provider-sha256:v1".into(),
            account: ClaudeIdentityAttributeEvidence {
                origin: ClaudeIdentityAttributeOrigin::LogRecord,
                disposition: ClaudeIdentityDisposition::Complete,
                resource_hash: None,
                log_record_hash: ottto_core::billing_identity_hash(
                    "anthropic",
                    "account",
                    "123e4567-e89b-12d3-a456-426614174000",
                ),
            },
            organization: ClaudeIdentityAttributeEvidence {
                origin: ClaudeIdentityAttributeOrigin::LogRecord,
                disposition: ClaudeIdentityDisposition::Complete,
                resource_hash: None,
                log_record_hash: Some(org.into()),
            },
            disposition: ClaudeIdentityDisposition::Complete,
        })),
        ..Default::default()
    };
    let mut item = original.clone();
    assert!(!veto_claude_original_identity(
        &mut item,
        &[observed("other-request", &"c".repeat(64))]
    ));
    assert!(!veto_claude_original_identity(
        &mut item,
        &[observed(
            "owned-request",
            &ottto_core::billing_identity_hash(
                "anthropic",
                "organization",
                "123e4567-e89b-12d3-a456-426614174001"
            )
            .unwrap()
        )]
    ));
    assert!(veto_claude_original_identity(
        &mut item,
        &[observed("owned-request", &"c".repeat(64))]
    ));
    assert_eq!(
        item.session_account_evidence
            .as_ref()
            .unwrap()
            .identity_disposition,
        Some("conflict")
    );
    assert_eq!(
        item.session_account_evidence
            .as_ref()
            .unwrap()
            .provider_workspace_hash,
        ottto_core::billing_identity_hash(
            "anthropic",
            "organization",
            "123e4567-e89b-12d3-a456-426614174001"
        )
    );
    assert_eq!(item.model_usage, original.model_usage);
    let mut missing =
        claude_original_carrier_fixture(&claude_original_carrier_missing_metadata(), "");
    assert!(!veto_claude_original_identity(
        &mut missing,
        &[observed(
            "owned-request",
            &ottto_core::billing_identity_hash(
                "anthropic",
                "organization",
                "123e4567-e89b-12d3-a456-426614174001"
            )
            .unwrap()
        )]
    ));
    assert_eq!(
        missing
            .session_account_evidence
            .unwrap()
            .identity_disposition,
        Some("missing")
    );
}

#[test]
fn claude_desktop_original_identity_preserves_full_native_pair() {
    let store = Path::new("native-store");
    let account = "123e4567-e89b-12d3-a456-426614174000";
    let org = "123e4567-e89b-12d3-a456-426614174001";
    let evidence = claude_desktop_original_identity(
        store,
        &store
            .join(account.to_uppercase())
            .join(org)
            .join("native.json"),
    )
    .expect("in-scope native file");
    assert_eq!(
        evidence.account_identifier_hash,
        ottto_core::billing_identity_hash("anthropic", "account", account)
    );
    assert_eq!(
        evidence.provider_workspace_hash,
        ottto_core::billing_identity_hash("anthropic", "organization", org)
    );
    assert!(!evidence.imported);
    let encoded = serde_json::to_string(&evidence).expect("encode evidence");
    assert!(!encoded.contains(account));
    assert!(!encoded.contains(org));
    for (account, org) in [
        ("account-ctx", org),
        (account, "short-org"),
        ("device", "synthetic"),
    ] {
        let incomplete = claude_desktop_original_identity(
            store,
            &store.join(account).join(org).join("native.json"),
        )
        .expect("in-scope incomplete identity");
        assert!(
            incomplete.account_identifier_hash.is_none()
                || incomplete.provider_workspace_hash.is_none()
        );
    }
    assert!(claude_desktop_original_identity(store, Path::new("other/file.json")).is_none());
}

#[test]
fn claude_desktop_original_identity_retains_import_veto_without_raw_tag() {
    let home = temp_dir("claude-original-import-origin");
    let store = home.join("store");
    let path = store
        .join("123e4567-e89b-12d3-a456-426614174000")
        .join("123e4567-e89b-12d3-a456-426614174001")
        .join("native.json");
    fs::create_dir_all(path.parent().expect("parent")).expect("directories");
    for marker in [
        None,
        Some(serde_json::json!("terminal-cli")),
        Some(serde_json::json!("unknown-sensitive-tag")),
        Some(serde_json::Value::Null),
    ] {
        let mut body = serde_json::json!({"cliSessionId":"native-session", "title":"Title", "titleSource":"auto"});
        if let Some(marker) = &marker {
            body["importedFrom"] = marker.clone();
        }
        fs::write(&path, body.to_string()).expect("write metadata");
        let entry = load_claude_desktop_session_title(
            &path,
            claude_desktop_account_identifier_hash(&store, &path),
            claude_desktop_original_identity(&store, &path),
        )
        .expect("load metadata")
        .expect("entry");
        assert_eq!(
            entry.original_identity.as_ref().expect("identity").imported,
            marker.is_some()
        );
        assert!(entry.account_identifier_hash.is_some());
        assert_eq!(entry.title.as_deref(), Some("Title"));
        let encoded = serde_json::to_string(&entry).expect("encode index entry");
        assert!(!encoded.contains("terminal-cli"));
        assert!(!encoded.contains("unknown-sensitive-tag"));
    }
    fs::remove_dir_all(home).expect("remove fixture");
}

#[test]
fn claude_desktop_original_identity_distinguishes_same_account_org_conflict() {
    let home = temp_dir("claude-original-org-conflict");
    let store = home.join("store");
    let account = "123e4567-e89b-12d3-a456-426614174000";
    let mut index = ScanIndex::default();
    let mut first_fingerprint = None;
    for org in [
        "123e4567-e89b-12d3-a456-426614174001",
        "123e4567-e89b-12d3-a456-426614174002",
    ] {
        let path = store.join(account).join(org).join("native.json");
        fs::create_dir_all(path.parent().expect("parent")).expect("directories");
        fs::write(
            &path,
            r#"{"cliSessionId":"same-session","title":"Title","titleSource":"auto"}"#,
        )
        .expect("metadata");
        let entry = load_claude_desktop_session_title(
            &path,
            claude_desktop_account_identifier_hash(&store, &path),
            claude_desktop_original_identity(&store, &path),
        )
        .expect("load")
        .expect("entry");
        index
            .claude_desktop_title_files
            .insert(local_index_key(&path), entry);
        let metadata = ClaudeTitleMetadata::from_durable_index(&index, false);
        assert!(metadata.account_identifier_hash("same-session").is_some());
        let fingerprint = metadata.session_sidecar_fingerprint("same-session");
        if let Some(first) = &first_fingerprint {
            assert_ne!(&fingerprint, first);
        } else {
            first_fingerprint = Some(fingerprint);
        }
    }
    let encoded = serde_json::to_vec(&index).expect("persist durable index");
    let restored: ScanIndex = serde_json::from_slice(&encoded).expect("restore index");
    let metadata = ClaudeTitleMetadata::from_durable_index(&restored, false);
    assert_eq!(metadata.original_identity_evidence["same-session"].len(), 2);
    assert!(!metadata
        .original_identity_evidence
        .contains_key("unrelated-session"));
    fs::remove_dir_all(home).expect("remove fixture");
}

#[test]
fn claude_desktop_original_identity_legacy_omission_rearms_carrier_without_identity() {
    let entry: ClaudeDesktopTitleIndexEntry = serde_json::from_value(serde_json::json!({
        "cli_session_id":"legacy-session", "title":"Title", "user_set":true,
        "account_identifier_hash":"legacy-account-hash"
    }))
    .expect("read released index entry");
    assert!(entry.original_identity.is_none());
    let mut index = ScanIndex::default();
    index
        .claude_desktop_title_files
        .insert("legacy-path".to_string(), entry);
    let metadata = ClaudeTitleMetadata::from_durable_index(&index, false);
    assert_eq!(
        metadata.session_sidecar_fingerprint("legacy-session"),
        sha256_hex(&[
            "claude_session_sidecar:v2",
            "legacy-session",
            "Title",
            "user",
            "legacy-account-hash",
            "original_session_carrier:v1",
            "",
            "complete"
        ])
    );
    assert!(metadata.original_identity_evidence.is_empty());
}

/// A stable canonical transcript UUID for a readable test label; desktop
/// lineage is exported only for canonical UUIDs.
fn spawn_cli(label: &str) -> String {
    let hash = sha256_hex(&[label]);
    format!(
        "{}-{}-{}-{}-{}",
        &hash[0..8],
        &hash[8..12],
        &hash[12..16],
        &hash[16..20],
        &hash[20..32]
    )
}

#[test]
fn finalized_parentless_desktop_child_counts_only_incomplete_emission() {
    for complete in [false, true] {
        let child = spawn_cli("parentless-count-child");
        let parent = spawn_cli("parentless-count-parent");
        let mut index = ScanIndex {
            claude_desktop_lineage_census_complete: complete,
            ..crate::snapshots::e2_pipeline_scan_fixture::ordinary_index(ScanIndex::default())
        };
        index.claude_desktop_title_files.insert(
            "child".into(),
            desktop_spawn_entry_raw(&child, "local_child", Some("local_parent")),
        );
        index.claude_desktop_title_files.insert(
            "parent".into(),
            desktop_spawn_entry_raw(&parent, "local_parent", None),
        );
        let metadata = ClaudeTitleMetadata::from_durable_index(&index, !complete);
        let home = crate::test_scratch::ScratchDir::new("parentless-offer-count");
        let path = home.join(format!("{child}.jsonl"));
        fs::write(
            &path,
            json!({"timestamp":"2026-09-30T10:00:00Z",
            "type":"assistant", "sessionId":child, "requestId":"child-request",
            "message":{"id":"child-message", "model":"claude-opus-4-8",
                "usage":{"input_tokens":10,"output_tokens":2}}})
            .to_string(),
        )
        .unwrap();
        let item = crate::snapshots::e2_pipeline_scan_fixture::parse_ordinary_with_metadata(
            &path,
            "2026-09-30T10:05:00Z",
            "f".repeat(64),
            &metadata,
        )
        .unwrap()
        .remove(0);
        assert_eq!(
            item.attribution_facts
                .iter()
                .any(|fact| fact.field == "parent_session_ref"),
            complete
        );
        let mut result = SourceScanResult::empty(SnapshotSource::ClaudeCode);
        result.snapshots.push(item);
        let scope = crate::local_resource_diagnostics::claude_reread::Scope::begin(true);
        finalize_scan_after_policy(SnapshotSource::ClaudeCode, &mut result, &mut index);
        crate::snapshot_sync::classify_holds_for_test(
            SnapshotSource::ClaudeCode,
            &mut index,
            &mut result,
        );
        assert_eq!(result.snapshots.len(), 1, "the child is actually offered");
        let counts = serde_json::to_value(scope.finish()).unwrap();
        assert_eq!(
            counts["lineage_parentless_while_incomplete"]["files"]
                .as_u64()
                .unwrap_or(0),
            u64::from(!complete)
        );
        if !complete {
            // Repeated entities for one physical file count once; ordinary
            // sessions and files already carrying a parent count zero.
            result.snapshots.push(result.snapshots[0].clone());
            let scope = crate::local_resource_diagnostics::claude_reread::Scope::begin(true);
            finalize_scan_after_policy(SnapshotSource::ClaudeCode, &mut result, &mut index);
            record_lineage_parentless_while_incomplete(
                SnapshotSource::ClaudeCode,
                &result.snapshots,
                &index,
            );
            assert_eq!(
                serde_json::to_value(scope.finish()).unwrap()
                    ["lineage_parentless_while_incomplete"]["files"],
                1
            );
            result.snapshots.truncate(1);
            result.snapshots[0]
                .origin
                .get_or_insert_with(SnapshotOrigin::default)
                .parent_session_ref = Some(parent.clone());
            let scope = crate::local_resource_diagnostics::claude_reread::Scope::begin(true);
            finalize_scan_after_policy(SnapshotSource::ClaudeCode, &mut result, &mut index);
            record_lineage_parentless_while_incomplete(
                SnapshotSource::ClaudeCode,
                &result.snapshots,
                &index,
            );
            assert!(serde_json::to_value(scope.finish())
                .unwrap()
                .get("lineage_parentless_while_incomplete")
                .is_none());
            result.snapshots[0].origin = None;
            result.snapshots[0].source_session_id = "ordinary".into();
            result.snapshots.truncate(1);
            let scope = crate::local_resource_diagnostics::claude_reread::Scope::begin(true);
            finalize_scan_after_policy(SnapshotSource::ClaudeCode, &mut result, &mut index);
            record_lineage_parentless_while_incomplete(
                SnapshotSource::ClaudeCode,
                &result.snapshots,
                &index,
            );
            assert!(serde_json::to_value(scope.finish())
                .unwrap()
                .get("lineage_parentless_while_incomplete")
                .is_none());
        }
    }
}

fn desktop_spawn_entry_raw(
    cli: &str,
    desktop: &str,
    spawned_from: Option<&str>,
) -> ClaudeDesktopTitleIndexEntry {
    ClaudeDesktopTitleIndexEntry {
        cli_session_id: cli.to_string(),
        title: None,
        user_set: false,
        account_identifier_hash: None,
        original_identity: None,
        desktop_session_id: Some(desktop.to_string()),
        spawned_from_desktop_session_id: spawned_from.map(str::to_string),
        spawned_from_unresolved: false,
        scheduled_task: false,
        scheduled_task_id: None,
    }
}

fn desktop_spawn_entry(
    label: &str,
    desktop: &str,
    spawned_from: Option<&str>,
) -> ClaudeDesktopTitleIndexEntry {
    desktop_spawn_entry_raw(&spawn_cli(label), desktop, spawned_from)
}

#[test]
fn claude_desktop_spawn_lineage_waits_for_a_complete_store_census() {
    let parent = spawn_cli("parent");
    let child = spawn_cli("child");
    let mut index = ScanIndex::default();
    for (key, entry) in [
        (
            "parent",
            desktop_spawn_entry("parent", "local_parent", None),
        ),
        (
            "child",
            desktop_spawn_entry("child", "local_child", Some("local_parent")),
        ),
    ] {
        index
            .claude_desktop_title_files
            .insert(key.to_string(), entry);
    }
    assert!(!index.claude_desktop_lineage_census_complete);
    let partial = ClaudeTitleMetadata::from_durable_index(&index, false);
    assert!(partial.spawn_lineage(&child).is_none());

    index.claude_desktop_lineage_census_complete = true;
    let complete = ClaudeTitleMetadata::from_durable_index(&index, false);
    assert_eq!(
        complete
            .spawn_lineage(&child)
            .map(|lineage| lineage.parent_session_id.as_str()),
        Some(parent.as_str())
    );
}

fn desktop_spawn_entry_created(
    label: &str,
    desktop: &str,
    spawned_from: Option<&str>,
    created_at: Option<&str>,
) -> ClaudeDesktopTitleIndexEntry {
    let mut entry = desktop_spawn_entry(label, desktop, spawned_from);
    entry.original_identity = Some(ClaudeDesktopIdentityEvidence {
        account_identifier_hash: None,
        provider_workspace_hash: None,
        source_created_at: created_at.map(str::to_string),
        imported: false,
    });
    entry
}

#[test]
fn claude_desktop_spawn_lineage_dates_switched_transcripts_from_the_index() {
    let root = temp_dir("claude-desktop-spawn-by-time");
    let project = root.join("-Users-dev-repo");
    fs::create_dir_all(&project).expect("project dir");
    let line = |stamp: &str| {
        format!("{{\"type\":\"user\",\"timestamp\":\"{stamp}\",\"message\":{{\"timestamp\":\"2001-01-01T00:00:00Z\"}}}}\n")
    };
    // The old transcript is larger than both bounded reads together, and
    // its last line is still being written; nested stamps never count.
    let mut old = String::from("{\"type\":\"custom-title\"}\n");
    old.push_str(&line("2026-09-09T18:31:55Z"));
    let filler = format!(
        "{{\"type\":\"attachment\",\"timestamp\":\"2026-09-12T00:00:00Z\",\"pad\":\"{}\"}}\n",
        "x".repeat(4096)
    );
    while (old.len() as u64) < CLAUDE_TRANSCRIPT_WINDOW_READ_BYTES * 3 {
        old.push_str(&filler);
    }
    old.push_str(&line("2026-09-26T14:31:52Z"));
    old.push_str("{\"type\":\"custom-title\"}\n{\"type\":\"user\",\"timesta");
    let new = format!(
        "{}{}{}",
        line("2026-09-27T19:19:35Z"),
        line("2026-09-27T18:26:48Z"),
        line("2026-09-28T15:10:20Z")
    );
    let mut index = ScanIndex::default();
    for (label, body) in [("old", old), ("new", new)] {
        let path = project.join(format!("{}.jsonl", spawn_cli(label)));
        fs::write(&path, body).expect("write transcript");
        index
            .files
            .insert(local_index_key(&path), manifest_index_entry(None));
    }
    for (key, entry) in [
        (
            "old",
            desktop_spawn_entry_created("old", "local_owner", None, None),
        ),
        (
            "new",
            desktop_spawn_entry_created("new", "local_owner", None, None),
        ),
        (
            "child",
            desktop_spawn_entry_created(
                "child",
                "local_child",
                Some("local_owner"),
                Some("2026-09-18T11:29:54.915Z"),
            ),
        ),
    ] {
        index
            .claude_desktop_title_files
            .insert(key.to_string(), entry);
    }
    index.claude_desktop_lineage_census_complete = true;

    let old_path = project.join(format!("{}.jsonl", spawn_cli("old")));
    let window = claude_transcript_file_live_window(&old_path).expect("old window");
    assert_eq!(
        window.first_unix_nanos,
        rfc3339_unix_nanos("2026-09-09T18:31:55Z").unwrap()
    );
    assert_eq!(
        window.last_unix_nanos,
        rfc3339_unix_nanos("2026-09-26T14:31:52Z").unwrap()
    );
    let metadata = ClaudeTitleMetadata::from_durable_index(&index, false);
    assert_eq!(
        metadata
            .spawn_lineage(&spawn_cli("child"))
            .map(|lineage| lineage.parent_session_id.clone()),
        Some(spawn_cli("old"))
    );

    // A final record larger than the tail read leaves the end unknown.
    let oversized_tail = project.join("oversized-tail.jsonl");
    fs::write(
        &oversized_tail,
        format!(
            "{}{}{{\"type\":\"user\",\"timestamp\":\"2026-09-30T00:00:00Z\",\"pad\":\"{}\"}}\n",
            line("2026-09-09T18:31:55Z"),
            filler.repeat(64),
            "x".repeat(CLAUDE_TRANSCRIPT_WINDOW_READ_BYTES as usize * 2)
        ),
    )
    .expect("write oversized tail");
    assert_eq!(claude_transcript_file_live_window(&oversized_tail), None);

    // Without the old transcript on disk the child is undatable.
    fs::remove_file(&old_path).expect("remove old transcript");
    let metadata = ClaudeTitleMetadata::from_durable_index(&index, false);
    assert!(metadata.spawn_lineage(&spawn_cli("child")).is_none());
    let _ = fs::remove_dir_all(root);
}

fn claude_desktop_spawn_test_transcript(session_id: &str) -> String {
    format!(
        "{{\"timestamp\":\"2026-10-18T10:12:00Z\",\"sessionId\":\"{session_id}\",\"entrypoint\":\"claude-desktop\",\"message\":{{\"model\":\"claude-opus-5-5\",\"usage\":{{\"input_tokens\":35,\"output_tokens\":8}}}}}}\n"
    )
}

#[test]
fn claude_desktop_spawned_session_emits_starting_session_lineage() {
    let parent = "94bd328b-f2a9-4c31-bbfe-e174d41b4310";
    let child = "da1dc804-1c50-4401-8c3c-0898b126772f";
    let (home, transcript_path, projects_root) = claude_desktop_fixture(
        "claude-desktop-spawned",
        child,
        &format!(
            "{{\"sessionId\":\"local_b804dc1e\",\"cliSessionId\":\"{child}\",\"title\":\"UI proposal\",\"titleSource\":\"tool\",\"spawnedFrom\":{{\"sessionId\":\"local_25ffd936\",\"taskId\":\"task_1\",\"sideSession\":true}}}}"
        ),
        &claude_desktop_spawn_test_transcript(child),
    );
    let store_dir = home
        .join("Library")
        .join("Application Support")
        .join("Claude")
        .join("claude-code-sessions")
        .join("account-ctx")
        .join("workspace");
    let unlinked = ClaudeTitleMetadata::load_from_roots(std::slice::from_ref(&projects_root));
    assert!(
        unlinked.spawn_lineage.is_empty(),
        "parent not in the store yet"
    );
    fs::write(
        store_dir.join("local_desktop-0.json"),
        format!(
            "{{\"sessionId\":\"local_25ffd936\",\"cliSessionId\":\"{parent}\",\"title\":\"Repo analysis\",\"spawnedFrom\":null}}"
        ),
    )
    .expect("write parent store file");
    // The parent is its own top-level transcript in the same project.
    let parent_path = transcript_path.with_file_name(format!("{parent}.jsonl"));
    fs::write(&parent_path, claude_desktop_spawn_test_transcript(parent))
        .expect("write parent transcript");
    let metadata = ClaudeTitleMetadata::load_from_roots(std::slice::from_ref(&projects_root));

    // Only the child's sidecar fingerprint moves, so only it re-emits.
    assert_ne!(
        metadata.session_sidecar_fingerprint(child),
        unlinked.session_sidecar_fingerprint(child)
    );
    assert!(metadata.spawn_lineage(parent).is_none());

    let parse = |path: &Path| {
        parse_claude_code_jsonl_file_with_title_metadata(
            path,
            "2026-10-18T10:20:00Z",
            "fp".to_string(),
            &metadata,
        )
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot")
    };
    let item = parse(transcript_path.as_path());
    let parent_item = parse(parent_path.as_path());
    let by_field: BTreeMap<&str, &crate::session_attribution::SessionAttributionFact> = item
        .attribution_facts
        .iter()
        .map(|fact| (fact.field.as_str(), fact))
        .collect();
    // The launch provenance survives as the direct parent edge.
    assert_eq!(by_field["parent_session_ref"].value, parent);
    assert_eq!(by_field["origin_kind"].value, "agent_spawn");
    assert_eq!(by_field["agent_kind"].value, "claude_desktop_session");
    assert_eq!(
        by_field["parent_session_ref"].evidence.kind,
        "provider_artifact"
    );
    assert_eq!(
        by_field["parent_session_ref"].evidence.source_version,
        "claude_desktop_spawn:v1"
    );
    // It never states a Task/Workflow family root or depth.
    assert!(!by_field.contains_key("root_session_ref"));
    assert!(!by_field.contains_key("spawn_depth"));
    assert!(parent_item
        .attribution_facts
        .iter()
        .all(|fact| fact.evidence.source_version != "claude_desktop_spawn:v1"));

    // Both top-level transcripts stay independent usage families, and the
    // fact-derived root agrees with the path-derived complete family.
    assert_eq!(claude_snapshot_family_root(&item), child);
    assert_eq!(claude_snapshot_family_root(&parent_item), parent);
    for (path, root) in [(&transcript_path, child), (&parent_path, parent)] {
        assert_eq!(
            claude_index_path_family_member(Path::new(&local_index_key(path))),
            Some((root.to_string(), root.to_string()))
        );
    }
    fs::remove_dir_all(home).expect("remove fixture");
}

/// [behaviour] Who started a desktop session: a task an agent suggested and
/// the person clicked (`spawnedFrom` without `sideSession`) carries no
/// lineage, the app's own scheduled task states `provider_scheduled_task`
/// and `claude_scheduled`, plus a keyed schedule id only under a key and one
/// agreed task id (records that disagree give none), and a Remote Control session driven from the phone (`promptSource: sdk`,
/// `clientPlatform: ios`) states only its desktop surface, never a headless
/// mode or an origin.
#[test]
fn claude_desktop_click_scheduled_task_and_remote_control_state_who_started_them() {
    let parent = "94bd328b-f2a9-4c31-bbfe-e174d41b4310";
    let clicked = "da1dc804-1c50-4401-8c3c-0898b126772f";
    let clicked_false = "0b5c9f3e-6d3a-4e8b-9a52-2f0c8d4b7e11";
    let scheduled = "5f2a7c10-8e4b-4f6d-b3a9-1c2d3e4f5a6b";
    let conflicted = "7c3e9a21-4b5d-4f8e-a6c2-3d4e5f6a7b8c";
    let remote = "05578284-3c1d-4e7a-9b2f-6a8d0e4c1f35";
    let remote_transcript = |session_id: &str| {
        format!(
            "{{\"type\":\"user\",\"timestamp\":\"2026-11-23T08:18:00Z\",\"sessionId\":\"{session_id}\",\"entrypoint\":\"claude-desktop\",\"turnOrigin\":\"human\",\"origin\":{{\"kind\":\"human\"}},\"promptSource\":\"sdk\",\"clientPlatform\":\"ios\",\"message\":{{\"role\":\"user\",\"content\":\"hi\"}}}}\n{}",
            claude_desktop_spawn_test_transcript(session_id)
        )
    };
    let (home, clicked_path, projects_root) = claude_desktop_fixture(
        "claude-desktop-who-started",
        clicked,
        &format!(
            "{{\"sessionId\":\"local_clicked\",\"cliSessionId\":\"{clicked}\",\"spawnedFrom\":{{\"sessionId\":\"local_parent\",\"taskId\":\"task_1\"}}}}"
        ),
        &remote_transcript(clicked),
    );
    let store_dir = home
        .join("Library")
        .join("Application Support")
        .join("Claude")
        .join("claude-code-sessions")
        .join("account-ctx")
        .join("workspace");
    let project = clicked_path.parent().expect("project dir").to_path_buf();
    for (file, record, session, transcript) in [
        (
            "local_desktop-0.json",
            format!("{{\"sessionId\":\"local_parent\",\"cliSessionId\":\"{parent}\",\"spawnedFrom\":null}}"),
            parent,
            claude_desktop_spawn_test_transcript(parent),
        ),
        (
            "local_desktop-2.json",
            format!("{{\"sessionId\":\"local_clicked_false\",\"cliSessionId\":\"{clicked_false}\",\"spawnedFrom\":{{\"sessionId\":\"local_parent\",\"sideSession\":false}}}}"),
            clicked_false,
            claude_desktop_spawn_test_transcript(clicked_false),
        ),
        (
            "local_desktop-3.json",
            format!("{{\"sessionId\":\"local_scheduled\",\"cliSessionId\":\"{scheduled}\",\"scheduledTaskId\":\"daily-review\",\"spawnedFrom\":null}}"),
            scheduled,
            claude_desktop_spawn_test_transcript(scheduled),
        ),
        (
            "local_desktop-4.json",
            format!("{{\"sessionId\":\"local_remote\",\"cliSessionId\":\"{remote}\",\"steeredByRemoteClient\":true,\"spawnedFrom\":null}}"),
            remote,
            remote_transcript(remote),
        ),
        (
            "local_desktop-5.json",
            format!("{{\"sessionId\":\"local_conflicted_a\",\"cliSessionId\":\"{conflicted}\",\"scheduledTaskId\":\"daily-review\",\"spawnedFrom\":null}}"),
            conflicted,
            claude_desktop_spawn_test_transcript(conflicted),
        ),
        (
            "local_desktop-6.json",
            format!("{{\"sessionId\":\"local_conflicted_b\",\"cliSessionId\":\"{conflicted}\",\"scheduledTaskId\":\"weekly-review\",\"spawnedFrom\":null}}"),
            conflicted,
            claude_desktop_spawn_test_transcript(conflicted),
        ),
    ] {
        fs::write(store_dir.join(file), record).expect("write store file");
        fs::write(project.join(format!("{session}.jsonl")), transcript)
            .expect("write transcript");
    }
    let metadata = ClaudeTitleMetadata::load_from_roots(std::slice::from_ref(&projects_root));
    assert!(
        metadata.spawn_lineage.is_empty(),
        "no agent opened any of them"
    );
    assert!(metadata.scheduled_task(scheduled));
    assert!(metadata.scheduled_task(conflicted));
    for session in [parent, clicked, clicked_false, remote] {
        assert!(!metadata.scheduled_task(session), "{session}");
    }
    let key = [11_u8; 32];
    let encoded_key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key);
    let keyed = crate::session_attribution::SessionAttributionContext::from_activity_hint(
        SnapshotSource::ClaudeCode,
        &home,
        true,
        Some(&encoded_key),
        Some(crate::session_attribution::SESSION_ATTRIBUTION_HMAC_KEY_VERSION),
    )
    .expect("attribution context");
    let keyed_facts = |session: &str,
                       context: Option<&crate::session_attribution::SessionAttributionContext>|
     -> BTreeMap<String, (String, String, String)> {
        parse_claude_code_jsonl_file_with_title_metadata_and_attribution(
            &project.join(format!("{session}.jsonl")),
            "2026-11-23T08:20:00Z",
            "fp".to_string(),
            &metadata,
            context,
        )
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot")
        .attribution_facts
        .into_iter()
        .map(|fact| {
            (
                fact.field,
                (fact.value, fact.evidence.kind, fact.evidence.source_version),
            )
        })
        .collect()
    };
    let facts = |session: &str| keyed_facts(session, None);
    // Clicked tasks and the Remote Control session: the desktop surface only,
    // so the backend reads them as started by the person.
    for session in [clicked, clicked_false, remote] {
        let facts = facts(session);
        for field in [
            "parent_session_ref",
            "origin_kind",
            "agent_kind",
            "execution_mode",
        ] {
            assert!(!facts.contains_key(field), "{session} {field}: {facts:?}");
        }
        assert_eq!(facts["provider_surface"].0, "claude_desktop");
    }
    let scheduled_facts = facts(scheduled);
    assert_eq!(
        scheduled_facts["origin_kind"],
        (
            "provider_scheduled_task".to_string(),
            "provider_artifact".to_string(),
            "claude_desktop_task:v1".to_string()
        )
    );
    assert!(!scheduled_facts.contains_key("parent_session_ref"));
    assert!(!scheduled_facts.contains_key("execution_mode"));
    // The scheduler kind needs no key; the schedule id needs a key and one
    // agreed task id, and is the keyed HMAC of that id.
    let schedule_id = |facts: &BTreeMap<String, (String, String, String)>| {
        facts
            .get("schedule_definition_id")
            .map(|fact| fact.0.clone())
    };
    for (session, context, expected) in [
        (scheduled, None, None),
        (
            scheduled,
            Some(&keyed),
            Some(
                crate::session_attribution::opaque_hmac_id(
                    &key,
                    "claude_desktop_task",
                    "daily-review",
                )
                .expect("keyed id"),
            ),
        ),
        (conflicted, Some(&keyed), None),
    ] {
        let facts = keyed_facts(session, context);
        assert_eq!(
            facts["scheduler_kind"],
            (
                "claude_scheduled".to_string(),
                "provider_artifact".to_string(),
                "claude_desktop_task:v1".to_string()
            ),
            "{session}"
        );
        assert_eq!(schedule_id(&facts), expected, "{session}");
    }
    // Only the scheduled session's sidecar fingerprint carries the marker.
    let mut unmarked = metadata.clone();
    unmarked.scheduled_tasks.clear();
    assert_ne!(
        metadata.session_sidecar_fingerprint(scheduled),
        unmarked.session_sidecar_fingerprint(scheduled)
    );
    assert_eq!(
        metadata.session_sidecar_fingerprint(remote),
        unmarked.session_sidecar_fingerprint(remote)
    );
    fs::remove_dir_all(home).expect("remove fixture");
}

#[test]
fn claude_desktop_spawned_session_with_a_path_cli_session_id_emits_no_lineage() {
    let parent = "94bd328b-f2a9-4c31-bbfe-e174d41b4310";
    let child = "da1dc804-1c50-4401-8c3c-0898b126772f";
    // (child store record, parent store record, link expected). Lineage ids
    // are identities: a path or a whitespace-padded id never links.
    let cases = [
        (
            format!("{{\"sessionId\":\"local_b804dc1e\",\"cliSessionId\":\"{child}\",\"spawnedFrom\":{{\"sessionId\":\"local_parent\",\"sideSession\":true}}}}"),
            format!("{{\"sessionId\":\"local_parent\",\"cliSessionId\":\"{parent}\",\"spawnedFrom\":null}}"),
            true,
        ),
        (
            format!("{{\"sessionId\":\"local_b804dc1e\",\"cliSessionId\":\"{child}\",\"spawnedFrom\":{{\"sessionId\":\"local_parent\",\"sideSession\":true}}}}"),
            "{\"sessionId\":\"local_parent\",\"cliSessionId\":\"/Users/example/project\",\"spawnedFrom\":null}".to_string(),
            false,
        ),
        (
            format!("{{\"sessionId\":\"local_b804dc1e\",\"cliSessionId\":\"{child}\",\"spawnedFrom\":{{\"sessionId\":\"local_parent\",\"sideSession\":true}}}}"),
            format!("{{\"sessionId\":\"local_parent\",\"cliSessionId\":\" {parent} \",\"spawnedFrom\":null}}"),
            false,
        ),
        (
            format!("{{\"sessionId\":\"local_b804dc1e\",\"cliSessionId\":\"{child}\",\"spawnedFrom\":{{\"sessionId\":\" local_parent \",\"sideSession\":true}}}}"),
            format!("{{\"sessionId\":\"local_parent\",\"cliSessionId\":\"{parent}\",\"spawnedFrom\":null}}"),
            false,
        ),
        (
            format!("{{\"sessionId\":\"local_b804dc1e\",\"cliSessionId\":\" {child}\",\"spawnedFrom\":{{\"sessionId\":\"local_parent\",\"sideSession\":true}}}}"),
            format!("{{\"sessionId\":\"local_parent\",\"cliSessionId\":\"{parent}\",\"spawnedFrom\":null}}"),
            false,
        ),
    ];
    for (index, (child_record, parent_record, linked)) in cases.into_iter().enumerate() {
        let (home, transcript_path, projects_root) = claude_desktop_fixture(
            &format!("claude-desktop-spawned-bad-id-{index}"),
            child,
            &child_record,
            &claude_desktop_spawn_test_transcript(child),
        );
        let store_dir = home
            .join("Library")
            .join("Application Support")
            .join("Claude")
            .join("claude-code-sessions")
            .join("account-ctx")
            .join("workspace");
        fs::write(store_dir.join("local_desktop-0.json"), parent_record)
            .expect("write parent store file");
        let metadata = ClaudeTitleMetadata::load_from_roots(std::slice::from_ref(&projects_root));
        assert_eq!(
            metadata
                .spawn_lineage(child)
                .map(|lineage| lineage.parent_session_id.as_str()),
            linked.then_some(parent),
            "case {index}: {:?}",
            metadata.spawn_lineage
        );
        if !linked {
            assert!(metadata.spawn_lineage.is_empty(), "case {index}");
        }

        let item = parse_claude_code_jsonl_file_with_title_metadata(
            &transcript_path,
            "2026-10-18T10:20:00Z",
            "fp".to_string(),
            &metadata,
        )
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot");
        assert_eq!(
            item.attribution_facts
                .iter()
                .any(|fact| fact.evidence.source_version == "claude_desktop_spawn:v1"),
            linked,
            "case {index}"
        );
        assert!(item.attribution_facts.iter().all(|fact| {
            !fact.value.contains("/Users/example") && fact.value.trim() == fact.value
        }));
        assert_eq!(claude_snapshot_family_root(&item), child);
        fs::remove_dir_all(home).expect("remove fixture");
    }
}

#[test]
fn claude_desktop_store_title_applies_to_matching_session() {
    let (home, transcript_path, projects_root) = claude_desktop_fixture(
        "claude-desktop-title",
        "11111111-2222-3333-4444-555555555555",
        "{\"sessionId\":\"local_aaa\",\"cliSessionId\":\"11111111-2222-3333-4444-555555555555\",\"title\":\"Cost report export columns\",\"titleSource\":\"auto\"}",
        "{\"timestamp\":\"2026-07-10T10:01:00Z\",\"sessionId\":\"11111111-2222-3333-4444-555555555555\",\"message\":{\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":35,\"output_tokens\":8}}}\n",
    );
    let metadata = ClaudeTitleMetadata::load_from_roots(std::slice::from_ref(&projects_root));
    assert_eq!(metadata.titles.len(), 1);

    let item = parse_claude_code_jsonl_file_with_title_metadata(
        &transcript_path,
        "2026-07-10T10:04:00Z",
        "fp".to_string(),
        &metadata,
    )
    .expect("parse")
    .into_iter()
    .next()
    .expect("snapshot");

    assert_eq!(
        item.session_display_name.as_deref(),
        Some("Cost report export columns")
    );
    assert_eq!(
        item.session_display_name_source.as_deref(),
        Some("desktop_title")
    );
    let expected_hash = ottto_core::billing_identity_hash("anthropic", "account", "account-ctx")
        .expect("account hash");
    assert!(item
        .model_usage
        .iter()
        .all(|row| row.account_identifier_hash.as_deref() == Some(expected_hash.as_str())));
    assert!(item.usage_buckets.iter().all(|bucket| bucket
        .model_usage
        .iter()
        .all(|row| row.account_identifier_hash.as_deref() == Some(expected_hash.as_str()))));
    let serialized = serde_json::to_string(&item).expect("serialize snapshot");
    assert!(serialized.contains("account_identifier_hash"));
    assert!(!serialized.contains("account-ctx"));
    let mut without_account = item.clone();
    for row in &mut without_account.model_usage {
        row.account_identifier_hash = None;
    }
    for bucket in &mut without_account.usage_buckets {
        for row in &mut bucket.model_usage {
            row.account_identifier_hash = None;
        }
    }
    let with_account_components =
        snapshot_semantic_component_hashes(SnapshotSource::ClaudeCode, &item);
    let without_account_components =
        snapshot_semantic_component_hashes(SnapshotSource::ClaudeCode, &without_account);
    assert_eq!(
        policy_neutral_component_hashes(&with_account_components),
        policy_neutral_component_hashes(&without_account_components),
        "hash epoch 1 excludes the later account-identity wire field"
    );
    assert_ne!(
        snapshot_fingerprint_from_component_hashes(
            SnapshotSource::ClaudeCode,
            &item.source_session_id,
            &with_account_components,
        ),
        snapshot_fingerprint_from_component_hashes(
            SnapshotSource::ClaudeCode,
            &without_account.source_session_id,
            &without_account_components,
        ),
        "account evidence must escape semantic no-op suppression"
    );

    let _ = fs::remove_dir_all(home);
}

/// [money] ALT-only identity and conflicting profile copies preserve every token.
#[test]
fn claude_desktop_all_profiles_identity_preserves_money_and_refuses_conflicts() {
    let session = "11111111-2222-3333-4444-555555555555";
    let account = "123e4567-e89b-12d3-a456-426614174000";
    let org = "123e4567-e89b-12d3-a456-426614174001";
    let desktop = json!({"cliSessionId": session, "createdAt": "2026-07-10T10:00:00Z"});
    let transcript = json!({"timestamp": "2026-07-10T10:01:00Z", "type": "assistant",
        "sessionId": session, "entrypoint": "claude-desktop", "requestId": "request-1",
        "message": {"id": "message-1", "model": "claude-opus-4-8",
            "usage": {"input_tokens": 35, "output_tokens": 8}}});
    let (home, path, projects) = claude_desktop_fixture(
        "desktop-all-profiles-money",
        session,
        &desktop.to_string(),
        &format!("{transcript}\n"),
    );
    let support = home.join("Library/Application Support");
    let alt = support.join("Claude-ALT");
    let bucket = alt.join("claude-code-sessions").join(account).join(org);
    fs::create_dir_all(&bucket).unwrap();
    fs::write(alt.join("config.json"), "{}").unwrap();
    fs::rename(
        support.join("Claude/claude-code-sessions/account-ctx/workspace/local_desktop-1.json"),
        bucket.join("local_alt.json"),
    )
    .unwrap();
    let untagged = parse_claude_code_jsonl_file_with_title_metadata(
        &path,
        "2026-07-10T10:04:00Z",
        "fp".into(),
        &ClaudeTitleMetadata::default(),
    )
    .unwrap()
    .remove(0);
    let expected = ottto_core::billing_identity_hash("anthropic", "account", account).unwrap();
    for conflict in [false, true] {
        if conflict {
            let other = support
                .join("Claude/claude-code-sessions")
                .join("123e4567-e89b-12d3-a456-426614174002")
                .join(org);
            fs::create_dir_all(&other).unwrap();
            fs::write(other.join("local_conflict.json"), desktop.to_string()).unwrap();
        }
        let metadata = ClaudeTitleMetadata::load_from_roots(std::slice::from_ref(&projects));
        assert_eq!(
            metadata
                .session_account_evidence(session)
                .identity_disposition,
            Some(if conflict { "conflict" } else { "complete" })
        );
        let item = parse_claude_code_jsonl_file_with_title_metadata(
            &path,
            "2026-07-10T10:04:00Z",
            "fp".into(),
            &metadata,
        )
        .unwrap()
        .remove(0);
        assert_eq!(
            (item.input_tokens, item.output_tokens, item.request_count),
            (35, 8, 1)
        );
        assert_eq!(
            usage_totals_from_item(&item),
            usage_totals_from_item(&untagged)
        );
        assert!(!item.model_usage.is_empty());
        assert!(item
            .model_usage
            .iter()
            .chain(item.usage_buckets.iter().flat_map(|b| &b.model_usage))
            .all(|row| row.account_identifier_hash.as_deref()
                == (!conflict).then_some(expected.as_str())));
        let mut rows = item.model_usage;
        for row in &mut rows {
            row.account_identifier_hash = None;
        }
        assert_eq!(
            serde_json::to_value(rows).unwrap(),
            serde_json::to_value(&untagged.model_usage).unwrap()
        );
    }
    fs::remove_dir_all(home).unwrap();
}

/// [regress] The session reader skipped configured sibling Desktop profiles.
#[test]
fn claude_desktop_all_profiles_reuses_discovery_and_defers_incomplete_inventory() {
    let home = crate::test_scratch::ScratchDir::new("desktop-all-profiles-discovery");
    let support = home.join("Library/Application Support");
    let projects = home.join(".claude/projects");
    for profile in ["Claude", "Claude-ALT", "Claude-B", "Claude-unconfigured"] {
        let root = support.join(profile);
        let bucket = root
            .join("claude-code-sessions")
            .join("123e4567-e89b-12d3-a456-426614174000")
            .join("123e4567-e89b-12d3-a456-426614174001");
        fs::create_dir_all(&bucket).unwrap();
        if profile != "Claude-unconfigured" {
            fs::write(root.join("config.json"), "{}").unwrap();
        }
        fs::write(
            bucket.join("local.json"),
            json!({"cliSessionId": profile}).to_string(),
        )
        .unwrap();
    }
    let mut index = ScanIndex::default();
    let metadata = ClaudeTitleMetadata::load_from_roots_with_index(
        std::slice::from_ref(&projects),
        &mut index,
        "2026-07-10T10:04:00Z",
    );
    for root in crate::claude_desktop::discover_support_roots(&home).roots {
        let session = root.file_name().unwrap().to_str().unwrap();
        assert_eq!(
            metadata
                .session_account_evidence(session)
                .identity_disposition,
            Some("complete")
        );
    }
    assert!(!metadata
        .original_identity_evidence
        .contains_key("Claude-unconfigured"));
    // Existing byte bounds must defer the census, retain prior evidence and
    // keep it incomplete during backoff, rather than silently omit a file.
    let oversized = support.join("Claude-ALT/claude-code-sessions/oversized.json");
    fs::File::create(&oversized)
        .unwrap()
        .set_len(MAX_CLAUDE_DESKTOP_SESSION_FILE_BYTES + 1)
        .unwrap();
    for at in ["2026-07-10T10:05:00Z", "2026-07-10T10:05:01Z"] {
        let deferred = ClaudeTitleMetadata::load_from_roots_with_index(
            std::slice::from_ref(&projects),
            &mut index,
            at,
        );
        assert!(deferred.original_identity_census_incomplete);
        assert_eq!(
            deferred
                .session_account_evidence("Claude-ALT")
                .identity_disposition,
            Some("missing")
        );
        assert!(deferred
            .original_identity_evidence
            .contains_key("Claude-ALT"));
    }
}

/// [behaviour] A new profile restarts a paged census.
#[test]
fn claude_desktop_all_profiles_inventory_change_restarts_pagination() {
    let home = crate::test_scratch::ScratchDir::new("desktop-profile-pagination");
    let support = home.join("Library/Application Support");
    let projects = home.join(".claude/projects");
    let org = "123e4567-e89b-12d3-a456-426614174001";
    let bucket = support
        .join("Claude/claude-code-sessions")
        .join("123e4567-e89b-12d3-a456-426614174000")
        .join(org);
    fs::create_dir_all(&bucket).unwrap();
    for n in 0..=MAX_CLAUDE_DESKTOP_SESSION_FILES {
        fs::write(
            bucket.join(format!("{n:05}.json")),
            r#"{"cliSessionId":"shared"}"#,
        )
        .unwrap();
    }
    let mut index = ScanIndex::default();
    let first = ClaudeTitleMetadata::load_from_roots_with_index(
        std::slice::from_ref(&projects),
        &mut index,
        "2026-07-10T10:04:00Z",
    );
    assert!(first.original_identity_census_incomplete);
    // Round-trip the partial desktop inventory through save and load.
    let index_path = home.join("scan-index.json");
    index.save_fixture(&index_path).unwrap();
    index = ScanIndex::load(&index_path).unwrap();
    let complete = ClaudeTitleMetadata::load_from_roots_with_index(
        std::slice::from_ref(&projects),
        &mut index,
        "2026-07-10T10:05:00Z",
    );
    assert!(!complete.original_identity_census_incomplete);
    assert_eq!(
        complete
            .session_account_evidence("shared")
            .identity_disposition,
        Some("complete")
    );
    let refresh = ClaudeTitleMetadata::load_from_roots_with_index(
        std::slice::from_ref(&projects),
        &mut index,
        "2026-07-10T10:06:00Z",
    );
    assert!(refresh.sidecar_census_incomplete);
    index.save_fixture(&index_path).unwrap();
    index = ScanIndex::load(&index_path).unwrap();
    let alt = support.join("Claude-ALT");
    let other = alt
        .join("claude-code-sessions")
        .join("123e4567-e89b-12d3-a456-426614174002")
        .join(org);
    fs::create_dir_all(&other).unwrap();
    fs::write(alt.join("config.json"), "{}").unwrap();
    fs::write(other.join("local.json"), r#"{"cliSessionId":"shared"}"#).unwrap();
    let deferred = ClaudeTitleMetadata::load_from_roots_with_index(
        std::slice::from_ref(&projects),
        &mut index,
        "2026-07-10T10:06:01Z",
    );
    assert!(deferred.original_identity_census_incomplete);
    index.save_fixture(&index_path).unwrap();
    index = ScanIndex::load(&index_path).unwrap();
    for at in ["2026-07-10T10:07:00Z", "2026-07-10T10:09:00Z"] {
        let metadata = ClaudeTitleMetadata::load_from_roots_with_index(
            std::slice::from_ref(&projects),
            &mut index,
            at,
        );
        assert_eq!(
            metadata
                .session_account_evidence("shared")
                .identity_disposition,
            Some("conflict")
        );
        assert!(metadata.account_identifier_hash("shared").is_none());
        index.save_fixture(&index_path).unwrap();
        index = ScanIndex::load(&index_path).unwrap();
    }
    assert!(index.claude_desktop_identity_census_complete);
}

#[test]
fn late_claude_desktop_account_mapping_escapes_semantic_noop_suppression() {
    let session_id = "33333333-4444-5555-6666-777777777777";
    let home = temp_dir("claude-desktop-account-late-mapping");
    let projects_root = home.join(".claude").join("projects");
    let project_dir = projects_root.join("-Users-dev-repo");
    fs::create_dir_all(&project_dir).expect("create project dir");
    fs::write(
        project_dir.join(format!("{session_id}.jsonl")),
        format!(
            "{{\"timestamp\":\"2026-07-31T10:01:00Z\",\"sessionId\":\"{session_id}\",\"message\":{{\"model\":\"claude-opus-4-8\",\"usage\":{{\"input_tokens\":35,\"output_tokens\":8}}}}}}\n"
        ),
    )
    .expect("write transcript");

    let mut index = ScanIndex::default();
    let first = scan_source_roots(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&projects_root),
        &mut index,
        "2026-07-31T10:04:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("first scan");
    assert_eq!(first.snapshots.len(), 1);
    assert!(first.snapshots[0]
        .model_usage
        .iter()
        .all(|row| row.account_identifier_hash.is_none()));

    let store_dir = home
        .join("Library")
        .join("Application Support")
        .join("Claude")
        .join("claude-code-sessions")
        .join("account-late")
        .join("workspace");
    fs::create_dir_all(&store_dir).expect("create Desktop store");
    fs::write(
        store_dir.join("local_desktop-late.json"),
        format!("{{\"cliSessionId\":\"{session_id}\"}}"),
    )
    .expect("write late account mapping");

    let second = scan_source_roots(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&projects_root),
        &mut index,
        "2026-07-31T10:05:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("second scan");
    assert_eq!(second.scanned_file_count, 1);
    assert_eq!(second.semantic_noop_count, 0);
    assert_eq!(second.snapshots.len(), 1);
    let expected_hash = ottto_core::billing_identity_hash("anthropic", "account", "account-late")
        .expect("account hash");
    assert!(second.snapshots[0]
        .model_usage
        .iter()
        .all(|row| row.account_identifier_hash.as_deref() == Some(expected_hash.as_str())));

    let settled = scan_source_roots(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&projects_root),
        &mut index,
        "2026-07-31T10:06:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("settled scan");
    assert!(settled.snapshots.is_empty());

    let _ = fs::remove_dir_all(home);
}

#[test]
fn late_claude_otel_account_evidence_reselects_unchanged_transcript() {
    let session_id = "44444444-5555-6666-7777-888888888888";
    let home = temp_dir("claude-otel-account-late-mapping");
    let support_dir = home.join("support");
    let projects_root = home.join(".claude").join("projects");
    let project_dir = projects_root.join("-Users-dev-repo");
    fs::create_dir_all(&project_dir).expect("create project dir");
    fs::write(
        project_dir.join(format!("{session_id}.jsonl")),
        format!(
            "{{\"timestamp\":\"2026-07-31T10:01:00Z\",\"sessionId\":\"{session_id}\",\"message\":{{\"model\":\"claude-opus-4-8\",\"usage\":{{\"input_tokens\":35,\"output_tokens\":8}}}}}}\n"
        ),
    )
    .expect("write transcript");

    let mut index = ScanIndex::default();
    let mut first = scan_source_roots_with_attribution_and_claude_effort(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&projects_root),
        &mut index,
        "2026-07-31T10:04:00Z",
        BACKFILL_WINDOW_DAYS,
        None,
        Some(&support_dir),
    )
    .expect("first scan");
    assert_eq!(first.snapshots.len(), 1);
    finalize_scan_after_policy(SnapshotSource::ClaudeCode, &mut first, &mut index);

    let body = format!(
        "{{\"resourceLogs\":[{{\"scopeLogs\":[{{\"logRecords\":[{{\"timeUnixNano\":\"1785492120000000000\",\"body\":{{\"stringValue\":\"claude_code.api_request\"}},\"attributes\":[{{\"key\":\"session.id\",\"value\":{{\"stringValue\":\"{session_id}\"}}}},{{\"key\":\"user.account_uuid\",\"value\":{{\"stringValue\":\"123E4567-E89B-12D3-A456-426614174000\"}}}},{{\"key\":\"model\",\"value\":{{\"stringValue\":\"claude-opus-4-8\"}}}},{{\"key\":\"input_tokens\",\"value\":{{\"intValue\":\"35\"}}}},{{\"key\":\"output_tokens\",\"value\":{{\"intValue\":\"8\"}}}}]}}]}}]}}]}}"
    );
    assert_eq!(
        crate::claude_local_otel::capture_claude_api_request_logs(
            &support_dir,
            body.as_bytes(),
            "application/json",
        )
        .expect("capture account evidence"),
        1
    );

    let mut second = scan_source_roots_with_attribution_and_claude_effort(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&projects_root),
        &mut index,
        "2026-07-31T10:05:00Z",
        BACKFILL_WINDOW_DAYS,
        None,
        Some(&support_dir),
    )
    .expect("second scan");
    assert_eq!(second.scanned_file_count, 1);
    assert_eq!(second.semantic_noop_count, 0);
    assert_eq!(second.snapshots.len(), 1);

    let evidence = crate::claude_local_otel::load_claude_effort_evidence(
        &support_dir,
        [session_id.to_string()],
    )
    .expect("load account evidence");
    apply_claude_effort_evidence(&mut second.snapshots, &evidence);
    finalize_scan_after_policy(SnapshotSource::ClaudeCode, &mut second, &mut index);
    let expected_hash = ottto_core::billing_identity_hash(
        "anthropic",
        "account",
        "123e4567-e89b-12d3-a456-426614174000",
    )
    .expect("account hash");
    assert!(second.snapshots[0]
        .model_usage
        .iter()
        .chain(
            second.snapshots[0]
                .usage_buckets
                .iter()
                .flat_map(|bucket| bucket.model_usage.iter())
        )
        .all(|row| row.account_identifier_hash.as_deref() == Some(expected_hash.as_str())));

    let settled = scan_source_roots_with_attribution_and_claude_effort(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&projects_root),
        &mut index,
        "2026-07-31T10:06:00Z",
        BACKFILL_WINDOW_DAYS,
        None,
        Some(&support_dir),
    )
    .expect("settled scan");
    assert!(settled.snapshots.is_empty());

    let _ = fs::remove_dir_all(home);
}

#[test]
fn claude_desktop_account_identity_fails_closed_across_accounts() {
    let session_id = "22222222-3333-4444-5555-666666666666";
    let desktop_json = format!(
        "{{\"cliSessionId\":\"{session_id}\",\"title\":\"Shared session\",\"titleSource\":\"auto\"}}"
    );
    let transcript = format!(
        "{{\"timestamp\":\"2026-07-10T10:01:00Z\",\"sessionId\":\"{session_id}\",\"message\":{{\"model\":\"claude-opus-4-8\",\"usage\":{{\"input_tokens\":35,\"output_tokens\":8}}}}}}\n"
    );
    let (home, transcript_path, projects_root) = claude_desktop_fixture(
        "claude-desktop-account-ambiguity",
        session_id,
        &desktop_json,
        &transcript,
    );
    let second_store = home
        .join("Library")
        .join("Application Support")
        .join("Claude")
        .join("claude-code-sessions")
        .join("account-other")
        .join("workspace");
    fs::create_dir_all(&second_store).expect("create second account store");
    fs::write(second_store.join("local_desktop-2.json"), &desktop_json)
        .expect("write second account session");

    let ambiguous = ClaudeTitleMetadata::load_from_roots(std::slice::from_ref(&projects_root));
    assert!(ambiguous.account_identifier_hash(session_id).is_none());
    let ambiguous_fingerprint = ambiguous.session_sidecar_fingerprint(session_id);
    let item = parse_claude_code_jsonl_file_with_title_metadata(
        &transcript_path,
        "2026-07-10T10:04:00Z",
        "fp".to_string(),
        &ambiguous,
    )
    .expect("parse")
    .into_iter()
    .next()
    .expect("snapshot");
    assert!(item
        .model_usage
        .iter()
        .all(|row| row.account_identifier_hash.is_none()));

    // Negative control: removing the conflicting account makes the exact
    // mapping load-bearing and must change both selection fingerprint and
    // emitted attribution. An implementation that always matched would
    // fail the ambiguity assertions above.
    fs::remove_dir_all(
        home.join("Library")
            .join("Application Support")
            .join("Claude")
            .join("claude-code-sessions")
            .join("account-other"),
    )
    .expect("remove conflicting account");
    let exact = ClaudeTitleMetadata::load_from_roots(std::slice::from_ref(&projects_root));
    assert_ne!(
        ambiguous_fingerprint,
        exact.session_sidecar_fingerprint(session_id)
    );
    let expected_hash = ottto_core::billing_identity_hash("anthropic", "account", "account-ctx")
        .expect("account hash");
    assert_eq!(
        exact.account_identifier_hash(session_id),
        Some(expected_hash.as_str())
    );

    let _ = fs::remove_dir_all(home);
}

#[test]
fn malformed_claude_title_file_preserves_prior_title_and_marks_census_incomplete() {
    let (home, _transcript_path, projects_root) = claude_desktop_fixture(
        "claude-desktop-malformed-retain",
        "retain-session",
        "{\"cliSessionId\":\"retain-session\",\"title\":\"Known durable title\",\"titleSource\":\"user\"}",
        "{\"timestamp\":\"2026-07-10T10:01:00Z\",\"sessionId\":\"retain-session\",\"message\":{\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":5,\"output_tokens\":2}}}\n",
    );
    let store_file = home
        .join("Library")
        .join("Application Support")
        .join("Claude")
        .join("claude-code-sessions")
        .join("account-ctx")
        .join("workspace")
        .join("local_desktop-1.json");
    let mut index = ScanIndex::default();
    let first = scan_source_roots(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&projects_root),
        &mut index,
        "2026-07-10T10:04:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("seed durable title");
    assert_eq!(
        first.snapshots[0].session_display_name.as_deref(),
        Some("Known durable title")
    );

    fs::write(&store_file, b"{not valid json}").expect("corrupt title sidecar");
    let second = scan_source_roots(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&projects_root),
        &mut index,
        "2026-07-10T10:05:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("malformed title is isolated");
    assert!(!second.sidecar_census_complete);
    assert!(!second.census_complete);
    assert!(
        second.snapshots.is_empty(),
        "the retained title keeps the transcript a semantic no-op"
    );
    assert_eq!(
        index
            .claude_desktop_title_files
            .values()
            .next()
            .and_then(|entry| entry.title.as_deref()),
        Some("Known durable title")
    );

    fs::write(
        &store_file,
        "{\"cliSessionId\":\"retain-session\",\"title\":\"Recovered durable title\",\"titleSource\":\"user\"}",
    )
    .expect("repair title sidecar");
    let backed_off = scan_source_roots(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&projects_root),
        &mut index,
        "2026-07-10T10:05:30Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("sidecar retry remains bounded");
    assert!(!backed_off.sidecar_census_complete);
    assert!(backed_off.snapshots.is_empty());

    let recovered = scan_source_roots(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&projects_root),
        &mut index,
        "2026-07-10T10:06:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("sidecar retry recovers on deadline");
    assert!(recovered.sidecar_census_complete);
    assert!(recovered.census_complete);
    assert_eq!(recovered.snapshots.len(), 1);
    assert_eq!(
        recovered.snapshots[0].session_display_name.as_deref(),
        Some("Recovered durable title")
    );
    let _ = fs::remove_dir_all(home);
}

#[test]
fn one_sided_claude_title_shapes_preserve_account_only_mapping() {
    let (home, _transcript_path, projects_root) = claude_desktop_fixture(
        "claude-desktop-one-sided",
        "no-title-session",
        "{\"cliSessionId\":\"no-title-session\",\"sessionId\":\"desktop-session\"}",
        "{\"timestamp\":\"2026-07-10T10:01:00Z\",\"sessionId\":\"no-title-session\",\"message\":{\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":5,\"output_tokens\":2}}}\n",
    );
    let store_dir = home
        .join("Library")
        .join("Application Support")
        .join("Claude")
        .join("claude-code-sessions")
        .join("account-ctx")
        .join("workspace");
    fs::write(
        store_dir.join("desktop-only.json"),
        "{\"sessionId\":\"desktop-only\",\"title\":\"Desktop only title\"}",
    )
    .expect("write desktop-only title");

    let mut index = ScanIndex::default();
    let scan = scan_source_roots(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&projects_root),
        &mut index,
        "2026-07-10T10:04:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("scan one-sided optional title shapes");
    assert!(scan.sidecar_census_complete);
    assert!(scan.census_complete);
    assert_eq!(index.claude_desktop_title_files.len(), 1);
    assert_eq!(scan.snapshots.len(), 1);
    assert!(scan.snapshots[0].session_display_name.is_none());
    let expected_hash = ottto_core::billing_identity_hash("anthropic", "account", "account-ctx")
        .expect("account hash");
    assert!(scan.snapshots[0]
        .model_usage
        .iter()
        .all(|row| row.account_identifier_hash.as_deref() == Some(expected_hash.as_str())));
    let _ = fs::remove_dir_all(home);
}

#[test]
fn claude_custom_title_keeps_dated_word_slugs() {
    let title = "landing-owner-20261018T090555Z";
    assert_eq!(
        claude_custom_title_display_title(title.to_string()).as_deref(),
        Some(title),
        "transcript custom title: {title}"
    );
    assert_eq!(
        claude_registration_display_title(title.to_string()).as_deref(),
        Some(title),
        "registration custom title: {title}"
    );
    let path = temp_file("claude-dated-custom-title");
    let records = [
        serde_json::json!({
            "type": "custom-title",
            "customTitle": title,
            "sessionId": "12345678-abcd-1234-abcd-123456789abc"
        }),
        serde_json::json!({
            "timestamp": "2026-10-18T10:00:00Z",
            "sessionId": "12345678-abcd-1234-abcd-123456789abc",
            "message": {
                "model": "claude-sonnet-5",
                "usage": {"input_tokens": 5, "output_tokens": 2}
            }
        }),
    ];
    let transcript = records
        .iter()
        .map(|record| format!("{record}\n"))
        .collect::<String>();
    fs::write(&path, transcript).expect("write synthetic custom-title fixture");
    let items = parse_claude_code_jsonl_file(&path, "2026-10-18T10:04:00Z", "fp".to_string())
        .expect("parse synthetic custom-title fixture");
    fs::remove_file(path).expect("remove synthetic custom-title fixture");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].session_display_name.as_deref(), Some(title));
    assert_eq!(
        items[0].session_display_name_source.as_deref(),
        Some("transcript_title")
    );
    let title = "codex-completeness-owner-oct18";
    let source = "first_prompt";
    assert_eq!(normalize_display_title(title.to_string(), source), None);
    // A short rollout-shaped value keeps its existing non-custom behavior.
    assert_eq!(
        normalize_display_title("rollout-20261018-abc".to_string(), source).as_deref(),
        Some("rollout-20261018-abc")
    );
    assert_eq!(
        first_prompt_display_title(SnapshotSource::ClaudeCode, title.to_string()),
        None
    );
    let mut codex = SnapshotAccumulator::new(SnapshotSource::Codex);
    codex.set_title(Some(title.to_string()), "transcript_title");
    assert_eq!(codex.title, None);
    assert_eq!(codex.title_source, None);
    codex.set_title(Some("Review title policy".to_string()), "transcript_title");
    assert_eq!(codex.title.as_deref(), Some("Review title policy"));
    assert_eq!(codex.title_source.as_deref(), Some("transcript_title"));
}

#[test]
fn claude_custom_title_rejects_identifiers_and_secret_shapes() {
    let titles = [
        "12345678-abcd-1234-abcd-123456789abc".to_string(),
        "rollout-20261018-abc".to_string(),
        "ROLLOUT-20261018-abc".to_string(),
        "rollout-20261018-12345678-abcd-1234-abcd-123456789abc".to_string(),
        "session_helper_review_20261018".to_string(),
        "sess_helper_review_20261018".to_string(),
        "a1".repeat(16),
        "a1".repeat(20),
        "a1".repeat(32),
        "a".repeat(40),
        format!("ghp_{}", "a1".repeat(18)),
        format!("ghp_{}", "a".repeat(36)),
        format!("sk-ant-api03-{}", "a1".repeat(20)),
        format!("sk-ant-api03-{}", "a".repeat(40)),
        "opaque12345678901234567890".to_string(),
        "ab12-cd34-ef56-123456789012".to_string(),
        "helper-review-12345678901234567".to_string(),
    ];
    for title in titles {
        assert_eq!(claude_custom_title_display_title(title.clone()), None);
        assert_eq!(claude_registration_display_title(title), None);
    }
}

#[test]
fn claude_code_parser_preserves_speed_region_and_batch_selectors() {
    let item = parse_one_claude_jsonl(
        "claude-selectors",
        concat!(
            "{\"timestamp\":\"2026-05-19T10:00:00Z\",\"sessionId\":\"claude-selector\",\"message\":{\"model\":\"claude-opus-4-7\",\"usage\":{\"input_tokens\":100,\"output_tokens\":30,\"speed\":\"fast\",\"inference_geo\":\"us\"}}}\n",
            "{\"timestamp\":\"2026-05-19T10:05:00Z\",\"sessionId\":\"claude-selector\",\"message\":{\"model\":\"claude-opus-4-7\",\"usage\":{\"input_tokens\":200,\"output_tokens\":60,\"speed\":\"standard\",\"batch_mode\":true,\"context_bucket\":\"long\"}}}\n"
        ),
        "2026-05-19T10:10:00Z",
    );

    assert_eq!(item.model_usage.len(), 2);
    let fast = item
        .model_usage
        .iter()
        .find(|row| row.selector_context.get("speed_mode").map(String::as_str) == Some("fast"))
        .expect("fast row");
    let batch = item
        .model_usage
        .iter()
        .find(|row| row.selector_context.get("batch_mode").map(String::as_str) == Some("true"))
        .expect("batch row");
    assert_eq!(
        fast.selector_context.get("region_mode").map(String::as_str),
        Some("us")
    );
    assert_eq!(
        fast.selector_context
            .get("service_tier")
            .map(String::as_str),
        Some("fast")
    );
    assert_eq!(
        batch
            .selector_context
            .get("context_bucket")
            .map(String::as_str),
        Some("long")
    );
}

#[test]
fn claude_code_parser_extracts_ephemeral_cache_creation_split() {
    let path = temp_file("claude-ephemeral");
    fs::write(
        &path,
        concat!(
            // 1h-heavy block (mirrors the real Claude Code transcript on disk).
            "{\"timestamp\":\"2026-05-19T10:00:00Z\",\"sessionId\":\"claude-session-eph\",\"message\":{\"model\":\"claude-opus-4-7\",\"usage\":{\"input_tokens\":6,\"output_tokens\":370,\"cache_read_input_tokens\":0,\"cache_creation_input_tokens\":33383,\"cache_creation\":{\"ephemeral_5m_input_tokens\":0,\"ephemeral_1h_input_tokens\":33383}}}}\n",
            // 5m-heavy block.
            "{\"timestamp\":\"2026-05-19T10:05:00Z\",\"sessionId\":\"claude-session-eph\",\"message\":{\"model\":\"claude-opus-4-7\",\"usage\":{\"input_tokens\":4,\"output_tokens\":120,\"cache_read_input_tokens\":12,\"cache_creation_input_tokens\":2500,\"cache_creation\":{\"ephemeral_5m_input_tokens\":2500,\"ephemeral_1h_input_tokens\":0}}}}\n",
            // Mixed.
            "{\"timestamp\":\"2026-05-19T10:10:00Z\",\"sessionId\":\"claude-session-eph\",\"message\":{\"model\":\"claude-opus-4-7\",\"usage\":{\"input_tokens\":2,\"output_tokens\":60,\"cache_read_input_tokens\":40,\"cache_creation_input_tokens\":3000,\"cache_creation\":{\"ephemeral_5m_input_tokens\":1000,\"ephemeral_1h_input_tokens\":2000}}}}\n"
        ),
    )
    .expect("write fixture");

    let item = parse_claude_code_jsonl_file(
        &path,
        "2026-05-19T10:15:00Z",
        "ephemeral-fingerprint".to_string(),
    )
    .expect("parse")
    .into_iter()
    .next()
    .expect("snapshot");

    assert_eq!(item.cache_creation_5m_tokens, 3500);
    assert_eq!(item.cache_creation_1h_tokens, 35383);
    assert_eq!(item.cache_read_tokens, 52);
    // The flat `cache_creation_input_tokens` field must not be double-counted: when
    // nested values are non-zero we trust the split, never both.
    assert_eq!(
        item.cache_creation_5m_tokens + item.cache_creation_1h_tokens,
        38883
    );
    assert_eq!(item.model_usage.len(), 1);
    assert_eq!(item.model_usage[0].cache_creation_5m_tokens, 3500);
    assert_eq!(item.model_usage[0].cache_creation_1h_tokens, 35383);

    let _ = fs::remove_file(path);
}

#[test]
fn codex_usage_accepts_official_openai_input_details_shape() {
    let value = serde_json::json!({
        "total_token_usage": {
            "input_tokens": 100,
            "input_tokens_details": {
                "cached_tokens": 30,
                "cache_write_tokens": 20
            },
            "output_tokens": 5,
            "request_count": 1
        }
    });
    let usage = codex_total_usage(&value).expect("usage");
    assert_eq!(usage.input_tokens, 100);
    assert_eq!(usage.cache_read_tokens, 30);
    assert_eq!(usage.cache_creation_5m_tokens, 20);
}

#[test]
fn pi_parser_applies_selector_custom_entries_to_following_messages() {
    let path = temp_file("pi-selector");
    fs::write(
        &path,
        concat!(
            "{\"type\":\"session\",\"session_id\":\"019e2700-dddd-7000-9000-333333333333\",\"cwd\":\"/Users/example/work\",\"timestamp\":\"2026-05-19T11:00:00Z\"}\n",
            "{\"type\":\"custom\",\"customType\":\"ottto-selector\",\"data\":{\"selector_context\":{\"service_tier\":\"flex\",\"batch_mode\":true,\"context_bucket\":\"long\"}},\"timestamp\":1779234001000}\n",
            "{\"type\":\"message_end\",\"message\":{\"provider\":\"openai\",\"model\":\"gpt-5.4\",\"api\":\"responses\",\"timestamp\":1779234002000,\"usage\":{\"input\":80,\"output\":20,\"cacheRead\":0,\"cacheWrite\":0}}}\n",
            "{\"type\":\"message_end\",\"message\":{\"provider\":\"openai\",\"model\":\"gpt-5.4\",\"api\":\"responses\",\"timestamp\":1779234003000,\"usage\":{\"input\":40,\"output\":10,\"cacheRead\":0,\"cacheWrite\":0},\"speed\":\"fast\"}}\n"
        ),
    )
    .expect("write fixture");

    let item = parse_pi_jsonl_file(&path, "2026-05-19T11:05:00Z", "fp".to_string())
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot");

    assert_eq!(item.model_usage.len(), 2);
    let flex_batch = item
        .model_usage
        .iter()
        .find(|row| row.selector_context.get("service_tier").map(String::as_str) == Some("flex"))
        .expect("flex row");
    let fast = item
        .model_usage
        .iter()
        .find(|row| row.selector_context.get("speed_mode").map(String::as_str) == Some("fast"))
        .expect("fast row");
    assert_eq!(flex_batch.input_tokens, 80);
    assert_eq!(
        flex_batch
            .selector_context
            .get("batch_mode")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(fast.input_tokens, 40);
    assert_eq!(
        fast.selector_context
            .get("service_tier")
            .map(String::as_str),
        Some("fast")
    );

    let _ = fs::remove_file(path);
}

#[test]
fn pi_parser_splits_cache_write_1h_from_flat_total() {
    let path = temp_file("pi-cache-write-1h");
    fs::write(
        &path,
        concat!(
            "{\"type\":\"session\",\"session_id\":\"pi-cache-write-1h\",\"cwd\":\"/work\",\"timestamp\":\"2026-05-19T11:00:00Z\"}\n",
            "{\"type\":\"message_end\",\"message\":{\"provider\":\"anthropic\",\"model\":\"claude-opus-4-7\",\"timestamp\":1779234002000,\"usage\":{\"input\":12,\"output\":4,\"cacheRead\":20,\"cacheWrite\":15,\"cacheWrite1h\":9,\"cost\":{\"total\":0.0042,\"input\":0.001,\"output\":0.002,\"cacheRead\":0.0002,\"cacheWrite\":0.001}}}}\n"
        ),
    )
    .expect("write fixture");

    let item = parse_pi_jsonl_file(&path, "2026-05-19T11:05:00Z", "fp".to_string())
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot");

    assert_eq!(item.cache_creation_5m_tokens, 6);
    assert_eq!(item.cache_creation_1h_tokens, 9);
    assert_eq!(item.model_usage[0].cache_creation_5m_tokens, 6);
    assert_eq!(item.model_usage[0].cache_creation_1h_tokens, 9);
    assert_eq!(item.model_usage[0].cost_usd.as_deref(), Some("0.0042"));
    assert_eq!(
        item.model_usage[0].cache_creation_cost_usd.as_deref(),
        Some("0.001")
    );
    let cost = item.cost.as_ref().expect("snapshot cost");
    assert_eq!(cost.total_cost_usd.as_deref(), Some("0.0042"));
    assert_eq!(cost.cache_creation_cost_usd.as_deref(), Some("0.001"));
    assert_eq!(
        item.usage_buckets[0].model_usage[0].cost_usd,
        item.model_usage[0].cost_usd
    );

    let _ = fs::remove_file(path);
}

#[test]
fn pi_cost_parser_preserves_partial_and_invalid_field_coverage() {
    let partial = serde_json::json!({
        "cost": {
            "total": null,
            "input": "0.001",
            "output": "invalid",
            "cacheRead": -1
        }
    });
    let costs = pi_usage_costs_with_observations(&partial).0;
    assert!(costs.observed);
    assert!(costs.reported);
    assert_eq!(costs.total, None);
    assert_eq!(costs.input, Some(1_000_000_000));
    assert_eq!(costs.output, None);
    assert_eq!(costs.cache_read, None);
    let snapshot_cost = costs.snapshot_cost().expect("partial cost evidence");
    assert_eq!(snapshot_cost.total_cost_usd, None);
    assert_eq!(snapshot_cost.input_cost_usd.as_deref(), Some("0.001"));

    let invalid = pi_usage_costs_with_observations(&serde_json::json!({
        "cost": {"total": null, "input": "invalid"}
    }))
    .0;
    assert!(invalid.observed);
    assert!(!invalid.reported);
    assert_eq!(invalid.snapshot_cost(), None);

    let mut aggregate = costs.clone();
    aggregate.add(&invalid);
    assert!(!aggregate.reported);
    assert_eq!(aggregate.snapshot_cost(), None);
}

#[test]
fn pi_cost_decimal_lexemes_are_exact_and_match_realistic_numbers() {
    for (text, expected) in [
        ("0.000123456789", 123_456_789),
        ("0.1", 100_000_000_000),
        ("3", 3_000_000_000_000),
        ("+3.", 3_000_000_000_000),
        (".1", 100_000_000_000),
        ("1e-3", 1_000_000_000),
        ("2.5E2", 250_000_000_000_000),
        ("0.0042", 4_200_000_000),
        ("0.0011", 1_100_000_000),
        ("0.0006", 600_000_000),
        ("100000", PI_COST_FIELD_CEILING_PICOS),
        ("99999.999999999999", PI_COST_FIELD_CEILING_PICOS - 1),
    ] {
        assert_eq!(parse_pi_usd_picos(text), Ok((expected, false)), "{text}");
    }
    for text in ["0.000123456789", "0.1", "3", "1e-3", "2.5E2", "0.0042"] {
        let number: Value = serde_json::from_str(text).unwrap();
        assert_eq!(
            usd_picos_at(&serde_json::json!({"total": number}), &["total"]),
            usd_picos_at(&serde_json::json!({"total": text}), &["total"]),
            "{text}",
        );
    }
    for text in [
        "", "-1", "-0", "NaN", "inf", "1e", "1e+", "1e2e3", "1..2", " 1", ".",
    ] {
        assert_eq!(
            parse_pi_usd_picos(text),
            Err(PiCostParseError::Invalid),
            "{text}"
        );
    }
}

#[test]
fn pi_cost_refuses_overflow_and_ceiling_excess_in_every_field() {
    use crate::local_resource_diagnostics::cache_lifecycle;
    for field in [
        "total",
        "input",
        "output",
        "cacheRead",
        "cacheWrite",
        "cache_read",
        "cache_write",
    ] {
        for raw in [
            serde_json::json!(1e30),
            serde_json::json!("1e400"),
            serde_json::json!("340282366920938463463374607431768211456e-40"),
            serde_json::json!("100000.000000000001"),
            serde_json::json!("100000.0000000000001"),
        ] {
            let event = serde_json::json!({"type": "message_end", "message": {
                "usage": {"input": 1, "cost": {field: raw}}
            }});
            let (costs, observations) =
                pi_usage_costs_with_observations(&event["message"]["usage"]);
            assert!(!costs.reported, "{field}: {raw}");
            assert_eq!(costs.snapshot_cost(), None);
            assert_eq!(observations.refused, 1);
            assert_eq!(observations.rounded, 0);
            let (_, counts) = cache_lifecycle::observe(|| {
                // Repeated probes must not record extra observations.
                assert!(recognized_positive_usage_shape(SnapshotSource::Pi, &event));
                assert!(!recognized_usage_shape_was_dropped(
                    SnapshotSource::Pi,
                    &event
                ));
                apply_pi_line(&event, &mut SnapshotAccumulator::new(SnapshotSource::Pi));
            });
            assert_eq!(counts.pi_cost_refused_overflow, 1);
            assert_eq!(counts.pi_cost_precision_rounded, 0);
        }
        let (costs, observations) = pi_usage_costs_with_observations(&serde_json::json!({
            "cost": {field: 100_000}
        }));
        assert!(costs.reported);
        assert_eq!(observations.refused, 0);
    }
    let (partial, observations) = pi_usage_costs_with_observations(&serde_json::json!({
        "cost": {"total": "1e400", "input": "0.1"}
    }));
    assert_eq!(partial.total, None);
    assert_eq!(partial.input, Some(100_000_000_000));
    assert!(partial.reported);
    assert_eq!(observations.refused, 1);
}

#[test]
fn pi_cost_sub_pico_precision_rounds_half_to_even_and_counts_each_field() {
    use crate::local_resource_diagnostics::cache_lifecycle;
    for (text, expected) in [
        ("0.0000000000015", 2),
        ("0.0000000000025", 2),
        ("0.0000000000035", 4),
        ("15e-13", 2),
        ("25e-13", 2),
        ("0.0000000000014", 1),
        ("0.0000000000026", 3),
        ("0.0000000000020", 2),
        ("1e-400", 0),
    ] {
        assert_eq!(parse_pi_usd_picos(text), Ok((expected, true)), "{text}");
        let usage = serde_json::json!({"input": 1, "cost": {
            "total": text, "input": text, "output": text,
            "cacheRead": text, "cacheWrite": text
        }});
        let (costs, observations) = pi_usage_costs_with_observations(&usage);
        assert_eq!(
            [
                costs.total,
                costs.input,
                costs.output,
                costs.cache_read,
                costs.cache_creation
            ],
            [Some(expected); 5]
        );
        assert_eq!(observations.rounded, 5);
        let (_, counts) = cache_lifecycle::observe(|| {
            for event in [
                serde_json::json!({"type": "message_end", "message": {"usage": usage}}),
                serde_json::json!({"type": "message", "message": {"role": "assistant", "usage": usage}}),
                serde_json::json!({"type": "usage", "usage": usage}),
                serde_json::json!({"type": "compaction", "usage": usage}),
                serde_json::json!({"type": "branch_summary", "usage": usage}),
            ] {
                apply_pi_line(&event, &mut SnapshotAccumulator::new(SnapshotSource::Pi));
            }
        });
        assert_eq!(counts.pi_cost_precision_rounded, 25);
        assert_eq!(counts.pi_cost_refused_overflow, 0);
    }
}

#[test]
fn pi_summary_usage_adds_once_after_assistant_in_the_envelope_hour() {
    for entry_type in ["compaction", "branch_summary"] {
        let path = temp_file(&format!("pi-{entry_type}-usage"));
        let summary = serde_json::json!({
            "type": entry_type, "timestamp": "2026-07-22T09:00:01Z",
            "usage": {"input": 20, "output": 5, "cost": {"total": 0.002}}
        });
        fs::write(
            &path,
            format!(
                "{}\n{}\n{}\n",
                serde_json::json!({"type": "session", "id": "fixture-session",
                "timestamp": "2026-07-22T08:00:00Z"}),
                serde_json::json!({"type": "message", "message": {
                "role": "assistant", "model": "gpt-5.4", "provider": "openai",
                "responseId": "fixture-response", "timestamp": "2026-07-22T08:59:59Z",
                "usage": {"input": 12, "output": 4, "cost": {"total": 0.001}}}}),
                summary,
            ),
        )
        .expect("write summary fixture");
        let item = parse_pi_jsonl_file(&path, "2026-07-22T09:02:00Z", "fp".into())
            .expect("parse")
            .remove(0);
        assert_eq!(item.request_count, 2);
        assert_eq!(item.input_tokens, 32);
        assert_eq!(item.output_tokens, 9);
        assert_eq!(
            item.cost.as_ref().unwrap().total_cost_usd.as_deref(),
            Some("0.003")
        );
        assert_eq!(item.usage_buckets.len(), 2);
        let bucket = item
            .usage_buckets
            .iter()
            .find(|b| b.bucket_start == "2026-07-22T09:00:00Z")
            .unwrap();
        assert_eq!(bucket.model_usage.len(), 1);
        let row = &bucket.model_usage[0];
        assert_eq!(row.model, "gpt-5.4");
        assert_eq!(row.request_count, 1);
        assert_eq!(row.input_tokens, 20);
        assert_eq!(row.cost_usd.as_deref(), Some("0.002"));
        let _ = fs::remove_file(path);
    }
}

#[test]
fn pi_usage_entries_use_own_model_provider_and_count_every_kind_and_occurrence() {
    let path = temp_file("pi-usage-entry-kinds");
    let mut fixture = format!(
        "{}\n",
        serde_json::json!({
            "type": "model_change", "modelId": "gemini-2.5-pro"
        })
    );
    for kind in ["cache_warm", "future_kind", "cache_warm"] {
        let entry = serde_json::json!({
            "type": "usage", "kind": kind, "id": "fixture-entry",
            "responseId": "fixture-response", "provider": "openai", "model": "gpt-5.4",
            "timestamp": "2026-07-22T09:00:01Z",
            "usage": {"input": 10, "output": 2, "cacheRead": 3, "cacheWrite": 4,
                "cost": {"total": 0.001}}
        });
        fixture.push_str(&format!("{entry}\n"));
    }
    fs::write(&path, &fixture).expect("write usage entry fixture");
    let item = parse_pi_jsonl_file(&path, "2026-07-22T09:02:00Z", "fp".into())
        .expect("parse")
        .remove(0);
    assert_eq!(item.request_count, 3);
    assert_eq!(item.model_usage.len(), 1);
    let row = &item.model_usage[0];
    assert_eq!(row.model, "gpt-5.4");
    assert_eq!(row.model_provider.as_deref(), Some("openai"));
    assert_eq!(row.input_tokens, 30);
    assert_eq!(row.output_tokens, 6);
    assert_eq!(row.cache_read_tokens, 9);
    assert_eq!(row.cache_creation_5m_tokens, 12);
    assert_eq!(row.cost_usd.as_deref(), Some("0.003"));
    let mut accumulator = SnapshotAccumulator::new(SnapshotSource::Pi);
    for line in fixture.lines() {
        apply_pi_line(&serde_json::from_str(line).unwrap(), &mut accumulator);
    }
    assert!(accumulator.seen_pi_usage_keys.usage_keys().is_empty());
    let _ = fs::remove_file(path);
}

#[test]
fn pi_summary_without_usage_and_error_turn_keep_existing_request_counts() {
    let path = temp_file("pi-summary-without-usage-error-turn");
    let mut fixture = String::new();
    for entry in [
        serde_json::json!({"type": "session", "id": "fixture-session",
            "timestamp": "2026-07-22T08:00:00Z"}),
        serde_json::json!({"type": "model_change", "modelId": "gpt-5.4"}),
        serde_json::json!({"type": "message", "message": {"role": "assistant",
            "model": "gpt-5.4", "timestamp": "2026-07-22T08:00:01Z",
            "usage": {"input": 12, "output": 4, "cost": {"total": 0.001}}}}),
        serde_json::json!({"type": "compaction", "timestamp": "2026-07-22T08:01:00Z"}),
        serde_json::json!({"type": "branch_summary", "timestamp": "2026-07-22T08:01:01Z"}),
        serde_json::json!({"type": "message", "message": {"role": "assistant",
            "model": "gpt-5.4", "stopReason": "error", "timestamp": "2026-07-22T08:01:02Z",
            "usage": {"input": 0, "output": 0, "cost": {"total": 0}}}}),
    ] {
        assert!(!recognized_usage_shape_was_dropped(
            SnapshotSource::Pi,
            &entry
        ));
        fixture.push_str(&format!("{entry}\n"));
    }
    fs::write(&path, fixture).expect("write error turn fixture");
    let item = parse_pi_jsonl_file(&path, "2026-07-22T08:02:00Z", "fp".into())
        .expect("parse")
        .remove(0);
    assert_eq!(item.request_count, 1);
    // The all-zero error usage is parsed with request_count=1, but the
    // existing zero-token placement gate does not add it to the snapshot.
    assert_eq!(item.input_tokens, 12);
    assert_eq!(item.output_tokens, 4);
    assert_eq!(
        item.cost.as_ref().unwrap().total_cost_usd.as_deref(),
        Some("0.001")
    );
    let _ = fs::remove_file(path);
}

#[test]
fn pi_parser_sums_legacy_message_end_usage_and_extracts_session_meta() {
    let path = temp_file("pi-basic");
    fs::write(
        &path,
        concat!(
            "{\"type\":\"session\",\"session_id\":\"019e2700-aaaa-7000-9000-111111111111\",\"cwd\":\"/Users/example/work\",\"version\":\"0.42\",\"timestamp\":\"2026-05-14T22:00:00Z\"}\n",
            "{\"type\":\"message\",\"role\":\"user\",\"content\":\"Summarize the changes in the diff\",\"timestamp\":1779234001000}\n",
            "{\"type\":\"message_end\",\"message\":{\"provider\":\"google\",\"model\":\"gemini-2.5-pro\",\"api\":\"vertex\",\"timestamp\":1779234002000,\"usage\":{\"input\":100,\"output\":40,\"cacheRead\":20,\"cacheWrite\":5,\"cost\":{\"total\":0.0011,\"input\":0.0005,\"output\":0.0004,\"cacheRead\":0.0001,\"cacheWrite\":0.0001}}}}\n",
            "{\"type\":\"message_end\",\"message\":{\"provider\":\"google\",\"model\":\"gemini-2.5-pro\",\"api\":\"vertex\",\"timestamp\":1779234004000,\"usage\":{\"input\":50,\"output\":15,\"cacheRead\":10,\"cacheWrite\":0,\"cost\":{\"total\":0.0006,\"input\":0.0002,\"output\":0.0003,\"cacheRead\":0.0001,\"cacheWrite\":0.0}}}}\n"
        ),
    )
    .expect("write fixture");

    let item = parse_pi_jsonl_file(&path, "2026-05-14T22:05:00Z", "fp".to_string())
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot");

    assert_eq!(
        item.source_session_id,
        "019e2700-aaaa-7000-9000-111111111111"
    );
    assert_eq!(item.input_tokens, 150);
    assert_eq!(item.output_tokens, 55);
    assert_eq!(item.cache_read_tokens, 30);
    // Gemini-backed Pi has no 5m/1h split; flat cacheWrite routes to the 5m bucket.
    assert_eq!(item.cache_creation_5m_tokens, 5);
    assert_eq!(item.cache_creation_1h_tokens, 0);
    assert_eq!(item.request_count, 2);
    assert_eq!(item.usage_buckets.len(), 1);
    let bucket_request_count: u64 = item.usage_buckets[0]
        .model_usage
        .iter()
        .map(|r| r.request_count)
        .sum();
    assert_eq!(bucket_request_count, 2);
    assert_eq!(item.model_usage.len(), 1);
    assert_eq!(item.model_usage[0].model, "gemini-2.5-pro");
    assert_eq!(item.model_usage[0].input_tokens, 150);
    assert_eq!(item.model_usage[0].cost_usd.as_deref(), Some("0.0017"));
    assert_eq!(
        item.model_usage[0].input_cost_usd.as_deref(),
        Some("0.0007")
    );
    assert_eq!(
        item.model_usage[0].output_cost_usd.as_deref(),
        Some("0.0007")
    );
    assert_eq!(
        item.model_usage[0].cache_read_cost_usd.as_deref(),
        Some("0.0002")
    );
    assert_eq!(
        item.model_usage[0].cache_creation_cost_usd.as_deref(),
        Some("0.0001")
    );
    assert_eq!(
        item.cost
            .as_ref()
            .and_then(|cost| cost.total_cost_usd.as_deref()),
        Some("0.0017")
    );
    assert_eq!(item.provenance.collector, "pi_jsonl");
    assert_eq!(
        item.provenance.input_token_scope.as_deref(),
        Some("uncached")
    );
    assert!(item.workspace_hash.is_some());
    assert_eq!(
        item.session_display_name.as_deref(),
        Some("Summarize the changes in the diff")
    );
    assert_eq!(
        item.session_display_name_source.as_deref(),
        Some("first_prompt")
    );

    let _ = fs::remove_file(path);
}

#[test]
fn pi_usage_overflow_is_counted_and_keeps_the_file_retryable() {
    let root = temp_dir("pi-extreme-usage");
    let path = root.join("session.jsonl");
    let first = serde_json::json!({
        "type": "message_end",
        "message": {
            "model": "gpt-5.4",
            "timestamp": 1784707201000_u64,
            "usage": {"input": u64::MAX, "output": 1, "cacheRead": u64::MAX}
        }
    });
    let second = serde_json::json!({
        "type": "message_end",
        "message": {
            "model": "gpt-5.4",
            "timestamp": 1784707202000_u64,
            "usage": {"input": 1, "output": u64::MAX, "cacheRead": 1}
        }
    });
    fs::write(&path, format!("{first}\n{second}\n")).expect("write extreme usage fixture");

    let mut index = ScanIndex::default();
    let scan = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-08-03T00:05:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("overflow remains a bounded scanner outcome");
    assert_eq!(scan.snapshots.len(), 1);
    assert_eq!(
        (
            scan.snapshots[0].input_tokens,
            scan.snapshots[0].output_tokens
        ),
        (u64::MAX, 1)
    );
    assert_eq!(scan.dropped_usage_record_count, 1);
    // The exact admitted prefix progresses; the overflowing record is uncounted.
    assert!(scan.census_complete);
    assert!(index.files.contains_key(&local_index_key(&path)));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn pi_parser_reads_current_nested_message_shape() {
    let path = temp_file("pi-current-message");
    fs::write(
        &path,
        include_str!("../../../../fixtures/snapshot-audit/pi-session-current.jsonl"),
    )
    .expect("write current Pi fixture");

    let item = parse_pi_jsonl_file(&path, "2026-07-22T08:02:00Z", "fp".to_string())
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot");

    assert_eq!(
        item.source_session_id,
        "fixture-session-019e2700-1111-7000-9000-111111111111"
    );
    assert_eq!(item.input_tokens, 12);
    assert_eq!(item.output_tokens, 4);
    assert_eq!(item.request_count, 1);
    assert_eq!(item.model_usage.len(), 1);
    assert_eq!(item.model_usage[0].model, "gpt-5.4");
    assert_eq!(
        item.session_display_name.as_deref(),
        Some("Summarize the fixture change")
    );
    assert_eq!(
        item.session_display_name_source.as_deref(),
        Some("first_prompt")
    );
    assert_eq!(
        item.source_started_at.as_deref(),
        Some("2026-07-22T08:00:00Z")
    );
    assert_eq!(
        item.source_last_activity_at.as_deref(),
        Some("2026-07-22T08:00:01.000Z")
    );
    let _ = fs::remove_file(path);
}

#[test]
fn pi_transitional_pair_uses_provider_time_across_hour_boundary() {
    let path = temp_file("pi-provider-time-dedup");
    fs::write(
        &path,
        concat!(
            "{\"type\":\"session\",\"id\":\"fixture-session\",\"timestamp\":\"2026-07-22T10:00:00Z\"}\n",
            "{\"type\":\"message\",\"timestamp\":\"2026-07-22T11:00:01Z\",\"message\":{\"role\":\"assistant\",\"model\":\"gpt-5.4\",\"responseId\":\"response-1\",\"timestamp\":\"2026-07-22T10:59:59Z\",\"usage\":{\"input\":12,\"output\":4}}}\n",
            "{\"type\":\"message_end\",\"timestamp\":\"2026-07-22T11:00:02Z\",\"message\":{\"model\":\"gpt-5.4\",\"responseId\":\"response-1\",\"timestamp\":\"2026-07-22T10:59:59.000Z\",\"usage\":{\"input\":12,\"output\":4}}}\n",
        ),
    )
    .expect("write provider-time fixture");

    let item = parse_pi_jsonl_file(&path, "2026-07-22T11:02:00Z", "fp".to_string())
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot");

    assert_eq!(item.request_count, 1);
    assert_eq!(item.usage_buckets.len(), 1);
    assert_eq!(item.usage_buckets[0].bucket_start, "2026-07-22T10:00:00Z");
    assert_eq!(
        item.source_last_activity_at.as_deref(),
        Some("2026-07-22T10:59:59Z")
    );
    let _ = fs::remove_file(path);
}

#[test]
fn pi_reused_response_id_reconciles_every_cross_shape_occurrence() {
    let root = temp_dir("pi-reused-response-id-pairs");
    let path = root.join("session.jsonl");
    fs::write(
        &path,
        concat!(
            "{\"type\":\"session\",\"id\":\"fixture-session\",\"timestamp\":\"2026-07-22T08:00:00Z\"}\n",
            "{\"type\":\"message\",\"message\":{\"role\":\"assistant\",\"model\":\"gpt-5.4\",\"responseId\":\"reused-response\",\"timestamp\":\"2026-07-22T08:00:01Z\",\"usage\":{\"input\":12,\"output\":4}}}\n",
            "{\"type\":\"message\",\"message\":{\"role\":\"assistant\",\"model\":\"gpt-5.4\",\"responseId\":\"reused-response\",\"timestamp\":\"2026-07-22T08:00:02Z\",\"usage\":{\"input\":20,\"output\":5}}}\n",
            "{\"type\":\"message_end\",\"message\":{\"model\":\"gpt-5.4\",\"responseId\":\"reused-response\",\"timestamp\":\"2026-07-22T08:00:01.000Z\",\"usage\":{\"input\":12,\"output\":4}}}\n",
            "{\"type\":\"message_end\",\"message\":{\"model\":\"gpt-5.4\",\"responseId\":\"reused-response\",\"timestamp\":\"2026-07-22T08:00:02.000Z\",\"usage\":{\"input\":20,\"output\":5}}}\n",
        ),
    )
    .expect("write reused response-id fixture");

    let mut index = ScanIndex::default();
    let scan = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-22T08:03:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("scan reused response-id fixture");

    assert!(scan.census_complete);
    assert_eq!(scan.dropped_usage_record_count, 0);
    assert_eq!(scan.snapshots.len(), 1);
    assert_eq!(scan.snapshots[0].input_tokens, 32);
    assert_eq!(scan.snapshots[0].output_tokens, 9);
    assert_eq!(scan.snapshots[0].request_count, 2);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn pi_unmatched_divergence_after_exact_pair_quarantines_the_file() {
    let root = temp_dir("pi-divergent-response-id-after-pair");
    let path = root.join("session.jsonl");
    fs::write(
        &path,
        concat!(
            "{\"type\":\"session\",\"id\":\"fixture-session\",\"timestamp\":\"2026-07-22T08:00:00Z\"}\n",
            "{\"type\":\"message\",\"message\":{\"role\":\"assistant\",\"model\":\"gpt-5.4\",\"responseId\":\"response-1\",\"timestamp\":1784707201000,\"usage\":{\"input\":12,\"output\":4}}}\n",
            "{\"type\":\"message_end\",\"message\":{\"model\":\"gpt-5.4\",\"responseId\":\"response-1\",\"timestamp\":1784707201000,\"usage\":{\"input\":12,\"output\":4}}}\n",
            "{\"type\":\"message_end\",\"message\":{\"model\":\"gpt-5.4\",\"responseId\":\"response-1\",\"timestamp\":1784707202000,\"usage\":{\"input\":99,\"output\":4}}}\n",
        ),
    )
    .expect("write partially paired divergent response-id fixture");

    let mut index = ScanIndex::default();
    let scan = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-22T08:02:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("scan partially paired divergent response-id fixture");

    assert!(scan.snapshots.is_empty());
    assert_eq!(scan.dropped_usage_record_count, 1);
    // Non-progressing residue: the census completes with the loss named
    // while the file itself stays un-indexed and retryable.
    assert!(scan.census_complete);
    assert!(index.files.is_empty());

    let _ = fs::remove_dir_all(root);
}

#[test]
fn pi_repeated_identical_occurrence_survives_one_compatibility_pair() {
    let path = temp_file("pi-repeated-identical-with-pair");
    fs::write(
        &path,
        concat!(
            "{\"type\":\"session\",\"id\":\"fixture-session\",\"timestamp\":\"2026-07-22T08:00:00Z\"}\n",
            "{\"type\":\"message\",\"message\":{\"role\":\"assistant\",\"model\":\"gpt-5.4\",\"responseId\":\"response-1\",\"timestamp\":1784707201000,\"usage\":{\"input\":12,\"output\":4}}}\n",
            "{\"type\":\"message\",\"message\":{\"role\":\"assistant\",\"model\":\"gpt-5.4\",\"responseId\":\"response-1\",\"timestamp\":1784707201000,\"usage\":{\"input\":12,\"output\":4}}}\n",
            "{\"type\":\"message_end\",\"message\":{\"model\":\"gpt-5.4\",\"responseId\":\"response-1\",\"timestamp\":1784707201000,\"usage\":{\"input\":12,\"output\":4}}}\n",
        ),
    )
    .expect("write repeated identical occurrence fixture");

    let item = parse_pi_jsonl_file(&path, "2026-07-22T08:02:00Z", "fp".to_string())
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot");
    assert_eq!(item.input_tokens, 24);
    assert_eq!(item.output_tokens, 8);
    assert_eq!(item.request_count, 2);

    let _ = fs::remove_file(path);
}

#[test]
fn pi_parser_keeps_identical_usage_without_response_ids_distinct() {
    let path = temp_file("pi-no-id-distinct");
    fs::write(
        &path,
        concat!(
            "{\"type\":\"session\",\"id\":\"fixture-session\",\"timestamp\":\"2026-07-22T08:00:00Z\"}\n",
            "{\"type\":\"message\",\"timestamp\":\"2026-07-22T08:00:01Z\",\"message\":{\"role\":\"assistant\",\"provider\":\"openai\",\"model\":\"gpt-5.4\",\"timestamp\":1784707201000,\"usage\":{\"input\":12,\"output\":4}}}\n",
            "{\"type\":\"message\",\"timestamp\":\"2026-07-22T08:00:01Z\",\"message\":{\"role\":\"assistant\",\"provider\":\"openai\",\"model\":\"gpt-5.4\",\"timestamp\":1784707201000,\"usage\":{\"input\":12,\"output\":4}}}\n",
        ),
    )
    .expect("write repeated id-less fixture");

    let item = parse_pi_jsonl_file(&path, "2026-07-22T08:02:00Z", "fp".to_string())
        .expect("parse")
        .into_iter()
        .next()
        .expect("snapshot");

    assert_eq!(item.input_tokens, 24);
    assert_eq!(item.output_tokens, 8);
    assert_eq!(item.request_count, 2);

    let _ = fs::remove_file(path);
}

#[test]
fn pi_scan_settles_the_observed_populated_and_genuine_empty_mix() {
    const POPULATED: usize = 2;
    const EMPTY: usize = 2;
    let root = temp_dir("pi-observed-populated-empty-mix");
    for index in 0..POPULATED + EMPTY {
        let session_id = format!("fixture-session-{index:04}");
        let content = if index < POPULATED {
            format!(
                concat!(
                    "{{\"type\":\"session\",\"id\":\"{session_id}\",",
                    "\"timestamp\":\"2026-07-22T08:00:00Z\"}}\n",
                    "{{\"type\":\"message\",\"timestamp\":\"2026-07-22T08:00:01Z\",",
                    "\"message\":{{\"role\":\"assistant\",\"provider\":\"openai\",",
                    "\"model\":\"gpt-5.4\",\"usage\":{{\"input\":12,\"output\":4}}}}}}\n"
                ),
                session_id = session_id,
            )
        } else {
            format!(
                "{{\"type\":\"session\",\"id\":\"{session_id}\",\"timestamp\":\"2026-07-22T08:00:00Z\"}}\n"
            )
        };
        fs::write(root.join(format!("session-{index:04}.jsonl")), content)
            .expect("write observed-shape fixture");
    }
    let mut index = ScanIndex::default();

    let first = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-22T08:02:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("first scan");
    assert_eq!(first.discovered_file_count, POPULATED + EMPTY);
    assert_eq!(first.scanned_file_count, POPULATED + EMPTY);
    assert_eq!(first.scanned_session_count, POPULATED);
    assert_eq!(first.snapshots.len(), POPULATED);
    assert_eq!(first.zero_snapshot_usage_evidence_count, 0);
    assert_eq!(index.confirmed_empty_files.len(), EMPTY);
    let manifest = index.manifest(SnapshotSource::Pi, BACKFILL_WINDOW_DAYS);
    assert_eq!(manifest.entity_count, POPULATED as u64);

    let settled = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-22T08:03:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("settled scan");
    assert_eq!(settled.discovered_file_count, POPULATED + EMPTY);
    assert_eq!(settled.scanned_file_count, 0);
    assert_eq!(settled.scanned_session_count, 0);
    assert!(settled.snapshots.is_empty());
    assert_eq!(settled.zero_snapshot_usage_evidence_count, 0);
    assert_eq!(
        index.manifest(SnapshotSource::Pi, BACKFILL_WINDOW_DAYS),
        manifest
    );

    let _ = fs::remove_dir_all(root);
}

#[test]
fn parser_identity_change_that_yields_zero_clears_the_manifest_contribution() {
    let root = temp_dir("pi-parser-regression-clears-manifest");
    let path = root.join("session.jsonl");
    fs::write(
        &path,
        "{\"type\":\"session\",\"id\":\"fixture-session\",\"timestamp\":\"2026-07-22T08:00:00Z\"}\n",
    )
    .expect("write genuine empty transcript");
    let mut index = ScanIndex::default();
    let first = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-22T08:02:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("establish empty checkpoint");
    assert_eq!(first.scanned_file_count, 1);
    let key = path.to_string_lossy().to_string();
    index.confirmed_empty_files.remove(&key);
    let entry = index.files.get_mut(&key).expect("index entry");
    entry.last_snapshot_fingerprint = Some("previous-server-snapshot".to_string());
    entry.source_file_fingerprint = "previous-parser-identity".to_string();

    let reparsed = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-22T08:03:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("reparse after identity change");
    assert_eq!(reparsed.scanned_file_count, 1);
    assert_eq!(reparsed.scanned_session_count, 0);
    let entry = &index.files[&key];
    assert!(entry.last_snapshot_fingerprint.is_none());
    assert!(index.confirmed_empty_files.contains(&key));
    assert_eq!(
        index
            .manifest(SnapshotSource::Pi, BACKFILL_WINDOW_DAYS)
            .entity_count,
        0
    );

    let settled = scan_source_roots(
        SnapshotSource::Pi,
        std::slice::from_ref(&root),
        &mut index,
        "2026-07-22T08:04:00Z",
        BACKFILL_WINDOW_DAYS,
    )
    .expect("settled regression scan");
    assert_eq!(settled.scanned_file_count, 0);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn claude_code_parser_splits_mixed_provider_session_into_distinct_rows() {
    // A single Claude Code JSONL that interleaves Vertex (`msg_vrtx_*`) and
    // first-party Anthropic (`msg_01*`) turns. v6 emits ONE Item per
    // session with one model_usage row per gateway_provider so each maps
    // to its own billing identity downstream.
    let path = temp_file("claude-mixed-provider");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-05-27T14:00:00Z\",\"sessionId\":\"mixed-session\",\"summary\":\"cvon/cvoff demo\"}\n",
            "{\"timestamp\":\"2026-05-27T14:01:00Z\",\"sessionId\":\"mixed-session\",\"requestId\":\"req_vrtx_011CbTQja3ndEG6i5VSxvTMy\",\"message\":{\"id\":\"msg_vrtx_01E8CZoVChX5VsRneeXge7Xn\",\"model\":\"claude-opus-4-7\",\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}}\n",
            "{\"timestamp\":\"2026-05-27T14:05:00Z\",\"sessionId\":\"mixed-session\",\"requestId\":\"req_011CbU3R6JKp2myJL8gtuRpZ\",\"message\":{\"id\":\"msg_01VYXWshPjnW6L97x52sQbCT\",\"model\":\"claude-opus-4-7\",\"usage\":{\"input_tokens\":4,\"output_tokens\":3}}}\n"
        ),
    )
    .expect("write fixture");

    let items = parse_claude_code_jsonl_file(
        &path,
        "2026-05-27T14:10:00Z",
        "mixed-fingerprint".to_string(),
    )
    .expect("parse");
    assert_eq!(items.len(), 1, "v6 emits one item per session");
    let item = &items[0];
    assert_eq!(item.model_usage.len(), 2);
    let mut gateways: Vec<Option<String>> = item
        .model_usage
        .iter()
        .map(|row| row.gateway_provider.clone())
        .collect();
    gateways.sort();
    assert_eq!(
        gateways,
        vec![Some("anthropic".to_string()), Some("vertex".to_string())]
    );
    let vertex = item
        .model_usage
        .iter()
        .find(|row| row.gateway_provider.as_deref() == Some("vertex"))
        .expect("vertex row");
    let anthropic = item
        .model_usage
        .iter()
        .find(|row| row.gateway_provider.as_deref() == Some("anthropic"))
        .expect("anthropic row");
    assert_eq!(vertex.input_tokens, 10);
    assert_eq!(vertex.output_tokens, 5);
    assert_eq!(anthropic.input_tokens, 4);
    assert_eq!(anthropic.output_tokens, 3);
    // Item totals reconcile with the row sum.
    assert_eq!(item.input_tokens, 14);
    assert_eq!(item.output_tokens, 8);

    let _ = fs::remove_file(path);
}

fn bucket_of(row: &SnapshotModelUsage) -> Option<&str> {
    row.selector_context
        .get("context_bucket")
        .map(String::as_str)
}

/// Raw model ids the pinned price-line artifact resolves, so the backend
/// can check the daemon's raw-to-canonical keys and its no-line models
/// against the catalog.
const PROVIDER_PRICE_LINE_ALIAS_CASES: &[&str] = &[
    "gpt-5.4",
    "gpt-5.4-2026-03-05",
    "openai/gpt-5.5",
    "gpt-5.6-luna",
    "gpt-5.6-sol",
    "gpt-5.6-terra",
    "gpt-6-astra",
    "gpt-6-luna",
    "openai/gpt-6-luna-2026-09-30",
    "gpt-5.4-pro",
    "gpt-5.5-pro-2026-05-01",
    "gpt-6-sol",
    "gpt-6.1-sol",
    "gpt-6.1-sol-2026-09-30",
    "gpt-6.2-sol",
    "gpt-6.2-astra",
    "openai/gpt-6.2-sol-2026-11-17",
    "gpt-5.4-mini",
    "gpt-5.4-nano",
    "gpt-5.3-codex",
    "gpt-4.1",
    "o3",
    "claude-haiku-5-5",
    "claude-haiku-5-5-20261015",
    "claude-opus-4-8",
    "anthropic/claude-opus-4-8",
    "us.anthropic.claude-opus-4-8-v1:0",
    "claude-opus-5-5",
    "claude-sonnet-4-6",
    "claude-fable-5-1",
    "claude-opus-4-5-20251101",
    "claude-sonnet-4-5",
    "claude-haiku-4-5-20251001",
];

fn provider_price_lines_artifact() -> Value {
    let lines: Vec<Value> = PROVIDER_PRICE_LINES
        .iter()
        .map(|(model, tokens, kind)| {
            json!({"model": model, "tokens": tokens, "kind": kind.as_str()})
        })
        .collect();
    let aliases: Vec<Value> = PROVIDER_PRICE_LINE_ALIAS_CASES
        .iter()
        .map(|raw| {
            let line = provider_price_line(raw);
            json!({
                "raw_model": raw,
                "model": provider_price_line_model_key(raw),
                "tokens": line.map(|(tokens, _)| tokens),
                "kind": line.map(|(_, kind)| kind.as_str()),
            })
        })
        .collect();
    json!({
        "contract_version": "provider_price_lines:v1",
        "comparison": "long_when_prompt_tokens_greater_than_line",
        "prompt_tokens": "uncached_input_plus_cache_read_plus_cache_write",
        "lines": lines,
        "aliases": aliases,
    })
}

/// [format] Pin the model lines and aliases consumed by the catalog parity check.
#[test]
fn provider_price_lines_artifact_pins_the_table_for_the_backend_catalog_check() {
    // Regenerate with OTTTO_PROVIDER_PRICE_LINES_OUT=<path>, then copy the
    // file to the backend's tests/fixtures/daemon_contract/.
    let artifact = provider_price_lines_artifact();
    if let Ok(output) = std::env::var("OTTTO_PROVIDER_PRICE_LINES_OUT") {
        let mut body = serde_json::to_string_pretty(&artifact).unwrap();
        body.push('\n');
        std::fs::write(output, body).unwrap();
        return;
    }
    let pinned: Value = serde_json::from_slice(
        &std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/snapshot-audit/provider-price-lines-v1.json"
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(artifact, pinned, "provider price lines changed");
}

/// [behaviour] Bucket measured prompts at the catalog line without a timestamp.
#[test]
fn provider_price_lines_bucket_measured_prompts_at_the_catalog_line() {
    let tiered = ProviderPriceLineKind::Tiered;
    for (model, line) in [
        ("claude-haiku-5-5-20261015", (100_000, tiered)),
        ("gpt-5.4-2026-03-05", (272_000, tiered)),
        ("openai/gpt-6.1-sol", (272_000, tiered)),
        ("gpt-6.2-sol", (272_000, tiered)),
        ("openai/gpt-6.2-astra-2026-11-17", (272_000, tiered)),
        (
            "us.anthropic.claude-opus-4-8-v1:0",
            (200_000, ProviderPriceLineKind::Analysis),
        ),
        ("gpt-6.1-terra", (272_000, tiered)),
        ("gpt-6-rosalind", (272_000, tiered)),
    ] {
        assert_eq!(provider_price_line(model), Some(line), "{model}");
    }
    for model in [
        "gpt-5.4-mini",
        "gpt-5.4-nano",
        "gpt-5.3-codex",
        "o3",
        "claude-haiku-4-5-20251001",
        "claude-opus-4-5",
        // Non-ASCII ids resolve to no line rather than panicking.
        "éabcdefghij",
        "gpt-5.4-2026-03-0é",
        "é20260101",
    ] {
        assert_eq!(provider_price_line(model), None, "{model}");
        assert_eq!(provider_context_bucket(model, 400_000), None, "{model}");
    }
    for model in [
        "gpt-5.4",
        "gpt-6.1-sol",
        "gpt-6.1-terra",
        "gpt-6-rosalind",
        "gpt-6.2-sol",
        "gpt-6.2-astra",
    ] {
        for (prompt, bucket) in [(0, None), (272_000, Some("short")), (272_001, Some("long"))] {
            assert_eq!(
                provider_context_bucket(model, prompt),
                bucket,
                "{model} {prompt}"
            );
        }
    }
    assert_eq!(
        provider_context_bucket("claude-opus-4-8", 250_000),
        Some("long")
    );

    // The bounded revisit still selects by rollout modification time.
    let from = CODEX_CONTEXT_BUCKET_REVISIT_FROM_UNIX_NANOS;
    assert_eq!(
        candidate_scan_identity(SnapshotSource::Codex, from - 1),
        CODEX_SCAN_IDENTITY_VERSION
    );
    assert_ne!(
        candidate_scan_identity(SnapshotSource::Codex, from),
        CODEX_SCAN_IDENTITY_VERSION
    );
    assert_eq!(
        candidate_scan_identity(SnapshotSource::ClaudeCode, from),
        CLAUDE_CODE_SCAN_IDENTITY_VERSION
    );
}

/// [regress] Historical requests use both their prompt price line and requested tier.
#[test]
fn codex_historical_usage_splits_per_request_by_context_and_thread_tier() {
    // Flex selects the discounted long rate and Fast selects the priority
    // short rate. Cached input counts toward prompt length.
    let path = temp_file("codex-long-context-bucket");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-08-31T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019ee443-4c18-71c3-843e-847232f69400\"}}\n",
            "{\"timestamp\":\"2026-08-31T10:00:01Z\",\"type\":\"turn_context\",\"payload\":{\"model\":\"gpt-5.4\"}}\n",
            "{\"timestamp\":\"2026-08-31T10:00:02Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"thread_settings_applied\",\"thread_settings\":{\"service_tier\":\"flex\"}}}\n",
            "{\"timestamp\":\"2026-08-31T10:01:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":400000,\"cached_input_tokens\":0,\"output_tokens\":7},\"last_token_usage\":{\"input_tokens\":400000,\"cached_input_tokens\":0,\"output_tokens\":7}}}}\n",
            "{\"timestamp\":\"2026-10-01T10:00:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"thread_settings_applied\",\"thread_settings\":{\"service_tier\":\"default\"}}}\n",
            "{\"timestamp\":\"2026-10-01T10:01:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":700000,\"cached_input_tokens\":290000,\"output_tokens\":107},\"last_token_usage\":{\"input_tokens\":300000,\"cached_input_tokens\":290000,\"output_tokens\":100}}}}\n",
            "{\"timestamp\":\"2026-10-01T10:01:30Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"thread_settings_applied\",\"thread_settings\":{\"service_tier\":\"fast\"}}}\n",
            "{\"timestamp\":\"2026-10-01T10:02:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":972000,\"cached_input_tokens\":560000,\"output_tokens\":157},\"last_token_usage\":{\"input_tokens\":272000,\"cached_input_tokens\":270000,\"output_tokens\":50}}}}\n"
        ),
    )
    .expect("write fixture");

    let item = parse_codex_jsonl_file_with_title_metadata(
        &path,
        "2026-10-01T11:00:00Z",
        "codex-long-bucket-fingerprint".to_string(),
        &CodexTitleMetadata::default(),
    )
    .expect("parse")
    .into_iter()
    .next()
    .expect("snapshot");

    assert_eq!(item.model_usage.len(), 3, "{:?}", item.model_usage);
    let row = |bucket: &str, tier: Option<&str>| {
        item.model_usage
            .iter()
            .find(|row| {
                bucket_of(row) == Some(bucket)
                    && row.selector_context.get("service_tier").map(String::as_str) == tier
            })
            .unwrap_or_else(|| panic!("row for {bucket}, {tier:?}"))
    };
    let flex = row("long", Some("flex"));
    let long = row("long", None);
    let priority = row("short", Some("priority"));
    assert_eq!((flex.output_tokens, flex.request_count), (7, 1));
    assert_eq!((long.output_tokens, long.request_count), (100, 1));
    assert_eq!(long.cache_read_tokens, 290_000);
    assert_eq!((priority.output_tokens, priority.request_count), (50, 1));
    for row in [flex, priority] {
        assert_eq!(
            row.selector_sources.get("service_tier").map(String::as_str),
            Some("derived_from_thread_settings")
        );
    }
    for row in [flex, long, priority] {
        assert_eq!(
            row.selector_sources
                .get("context_bucket")
                .map(String::as_str),
            Some("derived_from_last_token_usage")
        );
    }

    let _ = fs::remove_file(path);
}

#[test]
fn claude_haiku_5_5_uses_its_100k_price_line_and_only_catalog_flat_models_keep_200k() {
    // Per request, before hourly aggregation: Haiku 5.5 at 100K stays
    // short, 150K and 200K are long; Opus at 150K stays short (200K
    // analysis line); Haiku 4.5 has no catalog line and no bucket.
    let line = |n: u32, model: &str, input: u64| {
        format!(
            "{{\"timestamp\":\"2026-10-01T09:0{n}:00Z\",\"sessionId\":\"haiku-tier\",\"requestId\":\"req_011CbU3R6JKp2myJL8gtuRp{n}\",\"message\":{{\"id\":\"msg_01VYXWshPjnW6L97x52sQb{n}\",\"model\":\"{model}\",\"usage\":{{\"input_tokens\":{input},\"output_tokens\":{n}}}}}}}\n"
        )
    };
    let path = temp_file("claude-haiku-price-line");
    fs::write(
        &path,
        [
            line(1, "claude-haiku-5-5", 100_000),
            line(2, "claude-haiku-5-5", 150_000),
            line(3, "claude-haiku-5-5", 200_000),
            line(4, "claude-opus-5-5", 150_000),
            line(5, "claude-haiku-4-5", 250_000),
        ]
        .concat(),
    )
    .expect("write fixture");

    let items = parse_claude_code_jsonl_file(
        &path,
        "2026-10-01T10:00:00Z",
        "haiku-price-line-fingerprint".to_string(),
    )
    .expect("parse");
    let rows = &items[0].model_usage;
    let find = |model: &str, bucket: &str| {
        rows.iter()
            .find(|row| row.model == model && bucket_of(row) == Some(bucket))
            .unwrap_or_else(|| panic!("{model} {bucket}: {rows:?}"))
    };
    let haiku_short = find("claude-haiku-5-5", "short");
    assert_eq!(
        (haiku_short.input_tokens, haiku_short.request_count),
        (100_000, 1)
    );
    let haiku_long = find("claude-haiku-5-5", "long");
    assert_eq!(
        (haiku_long.input_tokens, haiku_long.request_count),
        (350_000, 2)
    );
    let opus = find("claude-opus-5-5", "short");
    assert_eq!((opus.input_tokens, opus.request_count), (150_000, 1));
    // No catalog line: no bucket at all.
    let unlisted = rows
        .iter()
        .find(|row| row.model == "claude-haiku-4-5")
        .expect("haiku 4.5 row");
    assert_eq!(bucket_of(unlisted), None);

    let _ = fs::remove_file(path);
}

#[test]
fn claude_code_parser_splits_long_and_short_context_into_distinct_rows() {
    // Parse-stage native hours: gate on, e2::finish_page emits the hours.

    // One first-party Anthropic session (same model, same gateway, same
    // hour) whose turns differ ONLY in prompt size. The daemon derives a
    // per-turn `context_bucket` from effective input volume (input +
    // cache_read + cache_creation): the >200K turn could only have run on
    // the "(1M context)" window so it tags `long`; the boundary turn tags
    // `short`. Because context_bucket rides in selector_context (and thus
    // the RowKey/selector_hash), the otherwise-identical turns split into
    // separate model_usage rows the backend attributes independently.
    let path = temp_file("claude-context-bucket");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-05-29T09:00:00Z\",\"sessionId\":\"ctx-bucket-session\",\"summary\":\"1M context demo\"}\n",
            // short/boundary: effective == 200_000 exactly. The threshold is
            // strict `>`, so 200K is NOT long.
            "{\"timestamp\":\"2026-05-29T09:01:00Z\",\"sessionId\":\"ctx-bucket-session\",\"requestId\":\"req_011CbU3R6JKp2myJL8gtuRpZ\",\"message\":{\"id\":\"msg_01VYXWshPjnW6L97x52sQbCT\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":200000,\"output_tokens\":10}}}\n",
            // long: uncached input is only 20K, but cache_read (250K) +
            // cache_creation (5K) push effective input to 275K > 200K. Proves
            // cached tokens count toward the effective context window.
            "{\"timestamp\":\"2026-05-29T09:05:00Z\",\"sessionId\":\"ctx-bucket-session\",\"requestId\":\"req_011CbU3R6JKp2myJL8gtuRpA\",\"message\":{\"id\":\"msg_01VYXWshPjnW6L97x52sQbCU\",\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":20000,\"cache_read_input_tokens\":250000,\"cache_creation_input_tokens\":5000,\"output_tokens\":20}}}\n"
        ),
    )
    .expect("write fixture");

    let items = crate::snapshots::e2_pipeline_scan_fixture::parse_ordinary(
        &path,
        "2026-05-29T09:10:00Z",
        "context-bucket-fingerprint".to_string(),
    )
    .expect("parse");
    assert_eq!(items.len(), 1, "one item per session");
    let item = &items[0];
    assert_eq!(
        item.model_usage.len(),
        2,
        "long and short turns split into distinct rows"
    );

    let short = item
        .model_usage
        .iter()
        .find(|row| {
            row.selector_context
                .get("context_bucket")
                .map(String::as_str)
                == Some("short")
        })
        .expect("short-context row");
    let long = item
        .model_usage
        .iter()
        .find(|row| {
            row.selector_context
                .get("context_bucket")
                .map(String::as_str)
                == Some("long")
        })
        .expect("long-context row");

    // Boundary: effective == 200_000 stays short (strict `>`).
    assert_eq!(short.input_tokens, 200_000);
    assert_eq!(short.output_tokens, 10);
    assert_eq!(short.cache_read_tokens, 0);
    assert_eq!(short.cache_creation_5m_tokens, 0);
    // Long: cached tokens are what cross the threshold (input alone is 20K).
    assert_eq!(long.input_tokens, 20_000);
    assert_eq!(long.cache_read_tokens, 250_000);
    assert_eq!(long.cache_creation_5m_tokens, 5_000);
    assert_eq!(long.output_tokens, 20);

    // Both rows record the derivation source and share model + gateway, so
    // the ONLY dimension that split them is the context_bucket.
    for row in [short, long] {
        assert_eq!(
            row.selector_sources
                .get("context_bucket")
                .map(String::as_str),
            Some("derived_from_effective_input_volume")
        );
        assert_eq!(row.model, "claude-opus-4-8");
        assert_eq!(row.gateway_provider.as_deref(), Some("anthropic"));
        assert_eq!(row.model_provider.as_deref(), Some("anthropic"));
    }

    // Item totals reconcile with the row sum across both buckets.
    assert_eq!(item.input_tokens, 220_000);
    assert_eq!(item.output_tokens, 30);
    assert_eq!(item.cache_read_tokens, 250_000);
    assert_eq!(item.cache_creation_5m_tokens, 5_000);

    // The single 09:00 hour bucket carries the same split, so the backend
    // sees long/short separated per hour, not merged into one row.
    assert_eq!(item.usage_buckets.len(), 1);
    assert_eq!(item.usage_buckets[0].model_usage.len(), 2);

    // Message usage sums across responses, the summary names the session,
    // a flat cache write without a nested split defaults to the 5m bucket
    // (Anthropic's default TTL), and the hour spans both responses.
    assert_eq!(item.source_session_id, "ctx-bucket-session");
    assert_eq!(
        item.session_display_name.as_deref(),
        Some("1M context demo")
    );
    assert_eq!(item.cache_creation_1h_tokens, 0);
    assert_eq!(item.request_count, 2);
    let bucket = &item.usage_buckets[0];
    assert_eq!(bucket.bucket_start, "2026-05-29T09:00:00Z");
    assert_eq!(
        bucket.first_activity_at.as_deref(),
        Some("2026-05-29T09:01:00Z")
    );
    assert_eq!(
        bucket.last_activity_at.as_deref(),
        Some("2026-05-29T09:05:00Z")
    );
    let bucket_request_count: u64 = bucket.model_usage.iter().map(|r| r.request_count).sum();
    assert_eq!(bucket_request_count, 2);
    assert_eq!(
        item.provenance.input_token_scope.as_deref(),
        Some("uncached")
    );

    let _ = fs::remove_file(path);

    // Responses on either side of an hour boundary land in distinct
    // hourly buckets, each with its own first activity and one request.
    let path = temp_file("claude-activity-buckets");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-05-06T10:59:59Z\",\"sessionId\":\"claude-session-buckets\",\"message\":{\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}}\n",
            "{\"timestamp\":\"2026-05-06T11:00:01Z\",\"sessionId\":\"claude-session-buckets\",\"message\":{\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":7,\"output_tokens\":9}}}\n"
        ),
    )
    .expect("write fixture");

    let item = crate::snapshots::e2_pipeline_scan_fixture::parse_ordinary(
        &path,
        "2026-05-06T11:04:00Z",
        "file-fingerprint".to_string(),
    )
    .expect("parse")
    .into_iter()
    .next()
    .expect("snapshot");

    assert_eq!(item.usage_buckets.len(), 2);
    assert_eq!(item.usage_buckets[0].bucket_start, "2026-05-06T10:00:00Z");
    assert_eq!(
        item.usage_buckets[0].first_activity_at.as_deref(),
        Some("2026-05-06T10:59:59Z")
    );
    assert_eq!(item.usage_buckets[0].model_usage[0].request_count, 1);
    assert_eq!(item.usage_buckets[1].bucket_start, "2026-05-06T11:00:00Z");
    assert_eq!(
        item.usage_buckets[1].first_activity_at.as_deref(),
        Some("2026-05-06T11:00:01Z")
    );
    assert_eq!(item.usage_buckets[1].model_usage[0].request_count, 1);

    let _ = fs::remove_file(path);
}

#[test]
fn codex_pro_and_team_subscription_products_produce_distinct_fingerprints() {
    // Sanity check: pro and team plans produce distinct row-level
    // subscription_product values and distinct snapshot fingerprints
    // across two separate sessions.
    let pro_path = temp_file("codex-pro-vs-team-1");
    let team_path = temp_file("codex-pro-vs-team-2");
    fs::write(
        &pro_path,
        "{\"timestamp\":\"2026-05-21T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019dfb9a-codex-pro-vs-team-1\"}}\n{\"timestamp\":\"2026-05-21T10:01:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":1,\"output_tokens\":1,\"request_count\":1},\"model\":\"gpt-5.5\"},\"rate_limits\":{\"plan_type\":\"pro\",\"secondary\":{\"resets_at\":1780206326}}}}\n",
    )
    .expect("write pro");
    fs::write(
        &team_path,
        "{\"timestamp\":\"2026-05-27T14:34:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"019dfb9a-codex-pro-vs-team-2\"}}\n{\"timestamp\":\"2026-05-27T14:35:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":1,\"output_tokens\":1,\"request_count\":1},\"model\":\"gpt-5.5\"},\"rate_limits\":{\"plan_type\":\"team\",\"secondary\":{\"resets_at\":1780484936}}}}\n",
    )
    .expect("write team");

    let pro_item = parse_codex_jsonl_file(&pro_path, "2026-05-21T10:05:00Z", "p".to_string())
        .expect("parse pro")
        .into_iter()
        .next()
        .expect("pro snapshot");
    let team_item = parse_codex_jsonl_file(&team_path, "2026-05-27T14:40:00Z", "t".to_string())
        .expect("parse team")
        .into_iter()
        .next()
        .expect("team snapshot");
    assert_eq!(
        pro_item.model_usage[0].subscription_product.as_deref(),
        Some("pro")
    );
    assert_eq!(
        team_item.model_usage[0].subscription_product.as_deref(),
        Some("team")
    );
    assert_ne!(
        pro_item.snapshot_fingerprint,
        team_item.snapshot_fingerprint
    );

    let _ = fs::remove_file(pro_path);
    let _ = fs::remove_file(team_path);
}

#[test]
fn pi_parser_emits_one_row_per_gateway_in_multi_provider_session() {
    // Pi can route per-turn to different providers within a single
    // session. v6 emits ONE Item with one model_usage row per gateway.
    let path = temp_file("pi-multi-provider");
    fs::write(
        &path,
        concat!(
            "{\"type\":\"session\",\"timestamp\":\"2026-05-20T09:00:00Z\",\"sessionId\":\"pi-multi\",\"cwd\":\"/work\"}\n",
            "{\"type\":\"message_end\",\"timestamp\":1747731600000,\"gatewayProvider\":\"anthropic\",\"modelProvider\":\"anthropic\",\"message\":{\"model\":\"claude-opus-4-7\",\"usage\":{\"input\":12,\"output\":4}}}\n",
            "{\"type\":\"message_end\",\"timestamp\":1747735200000,\"gatewayProvider\":\"openai\",\"modelProvider\":\"openai\",\"message\":{\"model\":\"gpt-5.5\",\"usage\":{\"input\":8,\"output\":6}}}\n",
            "{\"type\":\"message_end\",\"timestamp\":1747738800000,\"gatewayProvider\":\"google\",\"modelProvider\":\"google\",\"message\":{\"model\":\"gemini-2.5\",\"usage\":{\"input\":3,\"output\":7}}}\n"
        ),
    )
    .expect("write fixture");

    let items = parse_pi_jsonl_file(
        &path,
        "2026-05-20T09:05:00Z",
        "pi-multi-fingerprint".to_string(),
    )
    .expect("parse");
    assert_eq!(items.len(), 1, "v6 collapses to one item per session");
    let item = &items[0];
    assert_eq!(item.source_session_id, "pi-multi");
    assert_eq!(item.model_usage.len(), 3);
    let mut gateways: Vec<Option<String>> = item
        .model_usage
        .iter()
        .map(|row| row.gateway_provider.clone())
        .collect();
    gateways.sort();
    assert_eq!(
        gateways,
        vec![
            Some("anthropic".to_string()),
            Some("google".to_string()),
            Some("openai".to_string()),
        ]
    );
    for row in &item.model_usage {
        assert!(row.subscription_product.is_none());
    }
    assert_eq!(
        item.usage_buckets
            .iter()
            .map(|bucket| bucket.bucket_start.as_str())
            .collect::<Vec<_>>(),
        [
            "2025-05-20T09:00:00Z",
            "2025-05-20T10:00:00Z",
            "2025-05-20T11:00:00Z",
        ]
    );

    let _ = fs::remove_file(path);
}

#[test]
fn detect_claude_gateway_provider_recognizes_known_prefixes() {
    assert_eq!(
        detect_claude_gateway_provider(&serde_json::json!({
            "message": { "id": "msg_vrtx_01E8CZoVChX5VsRneeXge7Xn" }
        })),
        Some("vertex".to_string())
    );
    assert_eq!(
        detect_claude_gateway_provider(&serde_json::json!({
            "requestId": "req_bdrk_011CbV4T"
        })),
        Some("bedrock".to_string())
    );
    assert_eq!(
        detect_claude_gateway_provider(&serde_json::json!({
            "message": { "id": "msg_01VYXWshPjnW6L97x52sQbCT" }
        })),
        Some("anthropic".to_string())
    );
    assert_eq!(
        detect_claude_gateway_provider(&serde_json::json!({
            "message": { "id": "" }
        })),
        None
    );
    assert_eq!(detect_claude_gateway_provider(&serde_json::json!({})), None);
}

fn codex_test_token_line(
    timestamp: &str,
    ordinal: Option<u64>,
    total: (u64, u64, u64, u64),
    last: Option<(u64, u64, u64, u64)>,
) -> Value {
    let mut value = json!({
        "timestamp": timestamp,
        "type": "event_msg",
        "payload": {
            "type": "token_count",
            "info": {
                "total_token_usage": {
                    "input_tokens": total.0,
                    "cached_input_tokens": total.1,
                    "output_tokens": total.2,
                    "reasoning_output_tokens": total.3,
                },
                "model": "gpt-5.6-sol"
            }
        }
    });
    if let Some(ordinal) = ordinal {
        value["ordinal"] = json!(ordinal);
    }
    if let Some(last) = last {
        value["payload"]["info"]["last_token_usage"] = json!({
            "input_tokens": last.0,
            "cached_input_tokens": last.1,
            "output_tokens": last.2,
            "reasoning_output_tokens": last.3,
        });
    }
    value
}

fn write_codex_test_values(name: &str, values: &[Value]) -> PathBuf {
    let path = temp_file(name);
    let mut body = values
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    body.push('\n');
    fs::write(&path, body).expect("write Codex fixture");
    path
}

fn parse_codex_test(path: &Path) -> ParsedJsonlFile {
    parse_codex_test_with_metadata(path, &CodexTitleMetadata::default())
}

fn parse_codex_test_with_metadata(path: &Path, metadata: &CodexTitleMetadata) -> ParsedJsonlFile {
    let mut file = File::open(path).expect("open Codex fixture");
    let identity =
        opened_object_identity(SnapshotSource::Codex, &mut file).expect("identify Codex fixture");
    parse_opened_jsonl_file(
        file,
        &identity,
        path,
        "2026-08-02T09:00:00Z",
        "fp".to_string(),
        SnapshotSource::Codex,
        Some(metadata),
        None,
        None,
    )
    .expect("parse Codex fixture")
}

fn scan_codex_test_root(root: &Path) -> (SourceScanResult, ScanIndex) {
    let mut index = ScanIndex::default();
    let scan = scan_source_roots_with_limit_and_attribution(
        SnapshotSource::Codex,
        std::slice::from_ref(&root.to_path_buf()),
        &mut index,
        "2026-08-29T12:30:00Z",
        BACKFILL_WINDOW_DAYS,
        MAX_BACKFILL_FILES_PER_SOURCE,
        None,
        None,
        &[],
        false,
    )
    .expect("scan Codex production-path fixture");
    (scan, index)
}

fn parse_trusted_created_thread_test(
    name: &str,
    child_id: &str,
    parent_id: &str,
    child_values: &[Value],
) -> (PathBuf, ParsedJsonlFile) {
    parse_trusted_created_thread_test_with_extent(name, child_id, parent_id, child_values, None)
}

fn parse_trusted_created_thread_test_with_extent(
    name: &str,
    child_id: &str,
    parent_id: &str,
    child_values: &[Value],
    projected_next_ordinal: Option<u64>,
) -> (PathBuf, ParsedJsonlFile) {
    let root = temp_dir(name);
    let path = root.join(format!("rollout-{child_id}.jsonl"));
    let mut body = child_values
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    body.push('\n');
    fs::write(&path, body).expect("write trusted created-thread fixture");

    let mut metadata = CodexTitleMetadata::default();
    metadata.state_created_threads.insert(child_id.to_string());
    metadata
        .spawn_parents
        .insert(child_id.to_string(), parent_id.to_string());
    metadata.state_threads.insert(
        child_id.to_string(),
        CodexStateThread {
            tokens_used: 1,
            created_at: child_values.first().and_then(|value| {
                codex_session_meta_payload(value)
                    .and_then(|meta| string_at(meta, &["timestamp"]))
                    .or_else(|| string_at(value, &["timestamp"]))
            }),
            ..CodexStateThread::default()
        }
        .into(),
    );
    if let Some(next_ordinal) = projected_next_ordinal {
        metadata.rollout_extents.insert(
            child_id.to_string(),
            CodexRolloutExtent {
                next_byte_offset: fs::metadata(&path)
                    .expect("stat trusted created-thread fixture")
                    .len(),
                next_ordinal,
            },
        );
    }
    let parsed = parse_codex_test_with_metadata(&path, &metadata);
    (root, parsed)
}

#[test]
fn codex_legacy_full_fork_excludes_inherited_usage_activity_and_posture() {
    let values = vec![
        json!({
            "timestamp":"2026-08-02T06:00:00Z", "type":"session_meta",
            "payload": {
                "id":"child-full", "forked_from_id":"root",
                "thread_source":"subagent",
                "source":{"subagent":{"thread_spawn":{"parent_thread_id":"root"}}}
            }
        }),
        codex_test_token_line(
            "2026-08-02T06:00:01Z",
            None,
            (1_000, 800, 100, 20),
            Some((1_000, 800, 100, 20)),
        ),
        json!({"timestamp":"2026-08-02T06:00:02Z","type":"compacted","payload":{"replacement_history":[]}}),
        json!({"timestamp":"2026-08-02T06:00:03Z","type":"response_item","payload":{"type":"function_call","name":"exec_command","call_id":"inherited"}}),
        json!({"timestamp":"2026-08-02T06:00:04Z","type":"event_msg","payload":{"type":"task_complete","duration_ms":900,"time_to_first_token_ms":90}}),
        // A copied parent header must not overwrite the first physical child envelope.
        json!({"timestamp":"2026-08-02T06:00:05Z","type":"session_meta","payload":{"id":"root","thread_source":"user"}}),
        json!({"timestamp":"2026-08-02T06:00:58Z","type":"event_msg","payload":{"type":"task_started"}}),
        json!({"timestamp":"2026-08-02T06:00:59Z","type":"turn_context","payload":{"model":"gpt-5.6-sol","turn_id":"owned-turn","effort":"high"}}),
        json!({"timestamp":"2026-08-02T06:01:00Z","type":"inter_agent_communication_metadata","payload":{"trigger_turn":true}}),
        codex_test_token_line(
            "2026-08-02T06:01:02Z",
            None,
            (1_100, 880, 110, 22),
            Some((100, 80, 10, 2)),
        ),
        json!({"timestamp":"2026-08-02T06:01:03Z","type":"compacted","payload":{"replacement_history":[]}}),
        json!({"timestamp":"2026-08-02T06:01:04Z","type":"response_item","payload":{"type":"function_call","name":"exec_command","call_id":"owned"}}),
        json!({"timestamp":"2026-08-02T06:01:05Z","type":"event_msg","payload":{"type":"task_complete","duration_ms":100,"time_to_first_token_ms":10}}),
    ];
    let path = write_codex_test_values("codex-legacy-full-exclusive", &values);
    let item = parse_codex_jsonl_file(&path, "2026-08-02T06:02:00Z", "fp".to_string())
        .expect("parse")
        .into_iter()
        .next()
        .expect("exclusive snapshot");

    assert_eq!(item.source_session_id, "child-full");
    assert_eq!(
        item.origin
            .as_ref()
            .and_then(|o| o.parent_session_ref.as_deref()),
        Some("root")
    );
    assert_eq!(
        item.usage_accounting_contract.as_deref(),
        Some("session_exclusive_reported_usage:v1")
    );
    let serialized = serde_json::to_value(&item).expect("serialize exclusive snapshot");
    assert_eq!(
        serialized
            .get("usage_accounting_contract")
            .and_then(Value::as_str),
        Some("session_exclusive_reported_usage:v1")
    );
    let mut legacy_hash_shape = item.clone();
    legacy_hash_shape.usage_accounting_contract = None;
    assert!(serde_json::to_value(&legacy_hash_shape)
        .expect("serialize legacy hash shape")
        .get("usage_accounting_contract")
        .is_none());
    assert_ne!(
        snapshot_semantic_component_hashes(SnapshotSource::Codex, &item).get("usage_accounting"),
        snapshot_semantic_component_hashes(SnapshotSource::Codex, &legacy_hash_shape)
            .get("usage_accounting")
    );
    assert_eq!(
        (
            item.input_tokens,
            item.cache_read_tokens,
            item.output_tokens,
            item.reasoning_output_tokens,
            item.request_count
        ),
        (100, 80, 10, 2, 1)
    );
    assert_eq!(item.first_turn_context_tokens, Some(100));
    assert_eq!(item.peak_context_fill_tokens, Some(100));
    assert_eq!(item.compaction_count, Some(1));
    // The inherited-prefix marker is no event, and the owned marker's
    // `before` is the owned request, never the inherited 1,000.
    assert_eq!(
        item.compaction_events,
        [SnapshotCompactionEvent {
            at: "2026-08-02T06:01:03Z".to_string(),
            before: Some(100),
            after: None,
            request_index: Some(1),
            trigger: None,
        }]
    );
    assert_eq!(
        item.model_usage[0].reasoning_effort.as_deref(),
        Some("high")
    );
    assert_eq!(item.avg_duration_ms, Some(100));
    assert_eq!(item.avg_time_to_first_token_ms, Some(10));
    assert_eq!(
        item.activity_summary
            .as_ref()
            .map(|summary| summary.shell_commands),
        Some(1)
    );
    let _ = fs::remove_file(path);
}

#[test]
fn codex_native_ordinal_boundary_is_exact_and_incomplete_prefix_fails_closed() {
    let values = vec![
        json!({"timestamp":"2026-08-02T08:00:00Z","ordinal":0,"type":"session_meta","payload":{"id":"child-ordinal","forked_from_id":"root","thread_source":"subagent","history_mode":"paginated","subagent_history_start_ordinal":3}}),
        codex_test_token_line(
            "2026-08-02T08:00:01Z",
            Some(1),
            (100, 80, 10, 2),
            Some((100, 80, 10, 2)),
        ),
        json!({"timestamp":"2026-08-02T08:00:02Z","ordinal":2,"type":"compacted","payload":{"replacement_history":[]}}),
        codex_test_token_line(
            "2026-08-02T08:00:03Z",
            Some(3),
            (140, 110, 18, 3),
            Some((40, 30, 8, 1)),
        ),
        json!({"timestamp":"2026-08-02T08:00:04Z","ordinal":4,"type":"compacted","payload":{"replacement_history":[]}}),
    ];
    let path = write_codex_test_values("codex-ordinal-exclusive", &values);
    let item = parse_codex_jsonl_file(&path, "2026-08-02T08:01:00Z", "fp".to_string())
        .expect("parse ordinal")
        .remove(0);
    assert_eq!(
        (
            item.input_tokens,
            item.cache_read_tokens,
            item.output_tokens,
            item.reasoning_output_tokens
        ),
        (40, 30, 8, 1)
    );
    assert_eq!(item.compaction_count, Some(1));

    let incomplete_path = write_codex_test_values(
        "codex-ordinal-incomplete",
        &[
            json!({"timestamp":"2026-08-02T08:10:00Z","ordinal":0,"type":"session_meta","payload":{"id":"child-incomplete","forked_from_id":"root","thread_source":"subagent","history_mode":"paginated","subagent_history_start_ordinal":3}}),
            codex_test_token_line(
                "2026-08-02T08:10:01Z",
                Some(1),
                (100, 80, 10, 2),
                Some((100, 80, 10, 2)),
            ),
            codex_test_token_line(
                "2026-08-02T08:10:03Z",
                Some(3),
                (140, 110, 18, 3),
                Some((40, 30, 8, 1)),
            ),
        ],
    );
    assert!(
        parse_codex_jsonl_file(&incomplete_path, "2026-08-02T08:11:00Z", "fp".to_string())
            .expect("parse incomplete")
            .is_empty()
    );

    // `start == next ordinal` means the child-owned suffix has not been
    // observed yet. The file may still be live/partially flushed, so it is
    // retryable rather than authoritative confirmed-empty.
    let zero_owned_path = write_codex_test_values(
        "codex-ordinal-zero-owned",
        &[
            json!({"timestamp":"2026-08-02T08:20:00Z","ordinal":0,"type":"session_meta","payload":{"id":"child-zero-owned","forked_from_id":"root","thread_source":"subagent","subagent_history_start_ordinal":3}}),
            codex_test_token_line(
                "2026-08-02T08:20:01Z",
                Some(1),
                (100, 80, 10, 2),
                Some((100, 80, 10, 2)),
            ),
            json!({"timestamp":"2026-08-02T08:20:02Z","ordinal":2,"type":"compacted","payload":{"replacement_history":[]}}),
        ],
    );
    assert!(
        parse_codex_jsonl_file(&zero_owned_path, "2026-08-02T08:21:00Z", "fp".to_string())
            .expect("parse zero-owned suffix")
            .is_empty()
    );
    // Its closed-archive twin is confirmed-empty; the plain file stays held.
    let held = parse_codex_test(&zero_owned_path);
    assert_eq!(held.ownership_incomplete_file_count, 1);
    assert!(held.non_progressing_residue());
    let _ = fs::remove_file(path);
    let _ = fs::remove_file(incomplete_path);
    let _ = fs::remove_file(zero_owned_path);
}

#[test]
fn codex_created_thread_five_native_corpus_shapes_admit_exactly_once() {
    let parent_id = "01a03e96-dd4c-7ad1-b516-9c09fea4732b";

    let shapes = [
        ("01a03e97-49cf-7460-9fd7-f7dbfd2f05e4", 18_u64, 958_u64),
        ("01a03eee-dd5b-7851-a3c6-18caedfc2dfb", 17, 106),
        ("01a03eee-dd5b-7851-a3c6-18e36157f193", 17, 115),
        ("01a03eee-dd5b-7851-a3c6-190c38e68ce8", 16, 59),
        ("01a03f0e-a60a-76e3-9d2b-e612b4488dd8", 17, 139),
    ];
    let mut admitted_records = 0_u64;
    for (child_id, first_usage_ordinal, record_count) in shapes {
        let turn_id = format!("{}-7000-8000-8000-000000000001", &child_id[..8]);
        let mut child = vec![
            json!({"timestamp":"2026-08-26T16:37:18.114Z","ordinal":0,"type":"session_meta","payload":{"id":child_id,"session_id":child_id,"timestamp":"2026-08-26T16:37:17.011Z","thread_source":"agent_created_thread","history_mode":"paginated","source":"vscode"}}),
            json!({"timestamp":"2026-08-26T16:37:18.115Z","ordinal":1,"type":"event_msg","payload":{"type":"task_started","turn_id":turn_id,"trace_id":"0123456789abcdef0123456789abcdef","started_at":1_787_762_237_u64}}),
        ];
        while child.len() < 7 {
            let ordinal = child.len() as u64;
            child.push(json!({"timestamp":"2026-08-26T16:37:19Z","ordinal":ordinal,"type":"response_item","payload":{"type":"message","id":format!("msg-{ordinal}"),"role":"developer","content":[]}}));
        }
        child.push(json!({"timestamp":"2026-08-26T16:37:20Z","ordinal":7,"type":"turn_context","payload":{"turn_id":turn_id,"model":"gpt-5.6-sol"}}));
        while (child.len() as u64) < first_usage_ordinal {
            let ordinal = child.len() as u64;
            child.push(json!({"timestamp":"2026-08-26T16:37:21Z","ordinal":ordinal,"type":"event_msg","payload":{"type":"item_completed","turn_id":turn_id}}));
        }
        for index in 1..=record_count {
            child.push(codex_test_token_line(
                "2026-08-26T16:37:22Z",
                Some(first_usage_ordinal + index - 1),
                (index * 10, index * 8, index * 2, index),
                Some((10, 8, 2, 1)),
            ));
        }
        child.push(
            json!({"timestamp":"2026-08-26T16:37:23Z", "ordinal":first_usage_ordinal+record_count,
            "type":"event_msg","payload":{"type":"task_complete","turn_id":turn_id}}),
        );
        let (root, parsed) = parse_trusted_created_thread_test(
            "codex-five-native-shapes",
            child_id,
            parent_id,
            &child,
        );
        assert!(parsed.progress_complete(), "{child_id}: {parsed:#?}");
        assert_eq!(parsed.snapshots.len(), 1, "{child_id}");
        assert_eq!(parsed.snapshots[0].input_tokens, record_count * 10);
        assert!(parsed.snapshots[0].context_curve.is_none());
        assert_eq!(parsed.recognized_usage_drop_count, 0);
        assert_eq!(parsed.ownership_incomplete_file_count, 0);
        admitted_records += record_count;
        let _ = fs::remove_dir_all(root);
    }
    assert_eq!(admitted_records, 1_377);
}

#[test]
fn codex_created_thread_no_marker_internal_parent_omission_never_uses_legacy_prefix() {
    let parent_id = "01a02589-5e24-7f10-8a93-a0c1968d8a3a";
    let child_id = "01a03e98-49cf-7460-9fd7-f7dbfd2f05e4";
    let parent = [
        json!({"timestamp":"2026-08-02T08:00:00Z","type":"session_meta","payload":{"id":parent_id,"thread_source":"user"}}),
        json!({"timestamp":"2026-08-02T08:00:01Z","type":"turn_context","payload":{"turn_id":"parent-first-turn","model":"gpt-5.6-sol"}}),
        codex_test_token_line(
            "2026-08-02T08:00:02Z",
            None,
            (100, 80, 10, 2),
            Some((100, 80, 10, 2)),
        ),
        json!({"timestamp":"2026-08-02T08:10:01Z","type":"turn_context","payload":{"turn_id":"parent-later-turn","model":"gpt-5.6-sol"}}),
        codex_test_token_line(
            "2026-08-02T08:10:02Z",
            None,
            (150, 115, 18, 3),
            Some((50, 35, 8, 1)),
        ),
    ];
    let child = vec![
        json!({
            "timestamp":"2026-08-02T08:20:00Z",
            "type":"session_meta",
            "payload":{"id":child_id,"thread_source":"agent_created_thread","source":"vscode"}
        }),
        parent[1].clone(),
        // Omit parent[2], then copy the later parent turn and usage. The
        // legacy prefix machine used to treat parent[3] as divergence and
        // admit parent[4] as child-owned while later ledger entries existed.
        parent[3].clone(),
        parent[4].clone(),
    ];

    let (root, parsed) = parse_trusted_created_thread_test(
        "codex-created-thread-internal-parent-omission",
        child_id,
        parent_id,
        &child,
    );
    assert!(parsed.snapshots.is_empty(), "{parsed:#?}");
    assert!(parsed.zero_snapshot_usage_evidence);
    assert_eq!(parsed.recognized_usage_drop_count, 1);
    assert_eq!(parsed.ownership_incomplete_file_count, 1);
    assert_eq!(parsed.dropped_usage_record_count, 1);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn codex_created_thread_native_witness_breaks_fail_the_whole_file_closed() {
    let parent_id = "01a02589-5e24-7f10-8a93-a0c1968d8a3a";
    let child_id = "01a03e99-49cf-7460-9fd7-f7dbfd2f05e4";
    let turn_id = "01a03e99-5000-7000-8000-000000000001";

    let valid = vec![
        json!({"timestamp":"2026-08-02T08:20:00.500Z","ordinal":0,"type":"session_meta","payload":{"id":child_id,"session_id":child_id,"timestamp":"2026-08-02T08:20:00Z","thread_source":"agent_created_thread","history_mode":"paginated","source":"vscode"}}),
        json!({"timestamp":"2026-08-02T08:20:00.501Z","ordinal":1,"type":"event_msg","payload":{"type":"task_started","turn_id":turn_id,"trace_id":"0123456789abcdef0123456789abcdef","started_at":1_785_658_800_u64}}),
        json!({"timestamp":"2026-08-02T08:20:01Z","ordinal":2,"type":"turn_context","payload":{"turn_id":turn_id,"model":"gpt-5.6-sol"}}),
        codex_test_token_line(
            "2026-08-02T08:20:03Z",
            Some(3),
            (12, 8, 2, 1),
            Some((12, 8, 2, 1)),
        ),
    ];

    for (name, mut child) in [
        ("native-ordinal-gap", valid.clone()),
        ("native-ordinal-restart", valid.clone()),
        ("native-retrograde-time", valid.clone()),
        ("native-turn-mismatch", valid.clone()),
        ("native-spawn-delay", valid.clone()),
    ] {
        match name {
            "native-ordinal-gap" => child[3]["ordinal"] = json!(4),
            "native-ordinal-restart" => child[3]["ordinal"] = json!(2),
            "native-retrograde-time" => child[3]["timestamp"] = json!("2026-08-02T08:19:59Z"),
            "native-turn-mismatch" => {
                child[2]["payload"]["turn_id"] = json!("01a03e99-5000-7000-8000-000000000002")
            }
            "native-spawn-delay" => child[0]["timestamp"] = json!("2026-08-02T08:20:10.500Z"),
            _ => unreachable!(),
        }
        let (root, parsed) = parse_trusted_created_thread_test(name, child_id, parent_id, &child);
        assert!(parsed.snapshots.is_empty(), "{name}: {parsed:#?}");
        assert!(parsed.report.complete(), "{name}");
        assert!(!parsed.progress_complete(), "{name}");
        assert!(parsed.zero_snapshot_usage_evidence, "{name}");
        assert_eq!(parsed.recognized_usage_drop_count, 1, "{name}");
        assert_eq!(parsed.ownership_incomplete_file_count, 1, "{name}");
        assert_eq!(parsed.dropped_usage_record_count, 1, "{name}");
        let _ = fs::remove_dir_all(root);
    }
}

#[test]
fn codex_created_thread_malformed_crash_tail_keeps_valid_sibling_usage() {
    let parent_id = "01a02589-5e24-7f10-8a93-a0c1968d8a3a";
    let child_id = "01a03e99-49cf-7460-9fd7-f7dbfd2f05e4";
    let turn_id = "01a03e99-5000-7000-8000-000000000001";
    let child = [
        json!({"timestamp":"2026-08-02T08:20:00.500Z","ordinal":0,"type":"session_meta","payload":{"id":child_id,"session_id":child_id,"timestamp":"2026-08-02T08:20:00Z","thread_source":"agent_created_thread","history_mode":"paginated","source":"vscode"}}),
        json!({"timestamp":"2026-08-02T08:20:00.501Z","ordinal":1,"type":"event_msg","payload":{"type":"task_started","turn_id":turn_id,"trace_id":"0123456789abcdef0123456789abcdef","started_at":1_785_658_800_u64}}),
        json!({"timestamp":"2026-08-02T08:20:01Z","ordinal":2,"type":"turn_context","payload":{"turn_id":turn_id,"model":"gpt-5.6-sol"}}),
        codex_test_token_line(
            "2026-08-02T08:20:03Z",
            Some(3),
            (12, 8, 2, 1),
            Some((12, 8, 2, 1)),
        ),
    ];

    let mut child = child.to_vec();
    child.push(json!({"timestamp":"2026-08-02T08:20:04Z","ordinal":4,"type":"event_msg","payload":{"type":"task_complete","turn_id":turn_id}}));
    let root = temp_dir("codex-created-thread-malformed-crash-tail");
    let path = root.join(format!("rollout-{child_id}.jsonl"));
    let mut body = child
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    body.push_str("\n{");
    fs::write(&path, body).expect("write malformed crash-tail fixture");

    let mut metadata = CodexTitleMetadata::default();
    metadata.state_created_threads.insert(child_id.to_string());
    metadata
        .spawn_parents
        .insert(child_id.to_string(), parent_id.to_string());
    metadata.state_threads.insert(
        child_id.to_string(),
        CodexStateThread {
            tokens_used: 1,
            created_at: Some("2026-08-02T08:20:00Z".to_string()),
            ..CodexStateThread::default()
        }
        .into(),
    );
    let parsed = parse_codex_test_with_metadata(&path, &metadata);
    assert!(parsed.report.complete());
    assert!(parsed.progress_complete());
    assert_eq!(parsed.snapshots.len(), 1);
    assert_eq!(
        (
            parsed.snapshots[0].input_tokens,
            parsed.snapshots[0].output_tokens,
            parsed.snapshots[0].cache_read_tokens,
            parsed.snapshots[0].request_count
        ),
        (12, 2, 8, 1)
    );
    assert_eq!(parsed.report.malformed_json_line_count, 0);
    assert!(parsed.terminal_loss().is_none());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn codex_created_thread_state_classification_dodge_fails_closed() {
    let home = temp_dir("codex-created-thread-state-classification-dodge");
    let codex_dir = home.join(".codex");
    let sessions_dir = codex_dir.join("sessions");
    fs::create_dir_all(&sessions_dir).expect("create Codex sessions fixture");
    let parent_id = "01a02589-5e24-7f10-8a93-a0c1968d8a3a";
    let state_parent_id = parent_id.to_ascii_uppercase();
    let cases = [
        (
            "01A03E99-49CF-7460-9FD7-F7DBFD2F05E4",
            "01a03e99-49cf-7460-9fd7-f7dbfd2f05e4",
            "marker-absent",
            None,
        ),
        (
            "01A03E9A-49CF-7460-9FD7-F7DBFD2F05E4",
            "01a03e9a-49cf-7460-9fd7-f7dbfd2f05e4",
            "marker-conflicting",
            Some(json!("user")),
        ),
        (
            "01A03E9B-49CF-7460-9FD7-F7DBFD2F05E4",
            "01a03e9b-49cf-7460-9fd7-f7dbfd2f05e4",
            "marker-malformed",
            Some(json!({"forged":"agent_created_thread"})),
        ),
        (
            "01a03e9c-49cf-7460-9fd7-f7dbfd2f05e4",
            "01A03e9C-49cF-7460-9fD7-f7DbFd2F05e4",
            "reverse-mixed-case-marker",
            None,
        ),
    ];
    let database = Connection::open(codex_dir.join("state_5.sqlite"))
        .expect("open state classification fixture");
    database
        .execute_batch(
            "CREATE TABLE threads (\
                    id TEXT NOT NULL, title TEXT, tokens_used INTEGER NOT NULL,\
                    thread_source TEXT, first_user_message TEXT\
                );",
        )
        .expect("create state classification table");
    database
        .execute(
            "INSERT INTO threads VALUES (?1, 'Parent', 10, 'user', 'parent')",
            [state_parent_id.as_str()],
        )
        .expect("seed classification parent");
    for (state_child_id, rollout_child_id, _, thread_source) in &cases {
        let wrapper = format!(
            "<codex_delegation>\n  <source_thread_id>{state_parent_id}</source_thread_id>\n  <input>Created task.</input>\n</codex_delegation>"
        );
        database
            .execute(
                "INSERT INTO threads VALUES (?1, 'Child', 1, 'agent_created_thread', ?2)",
                rusqlite::params![state_child_id, wrapper],
            )
            .expect("seed state-created child");

        let mut header = json!({
            "timestamp":"2026-08-02T08:20:00Z",
            "type":"session_meta",
            "payload":{
                "id":rollout_child_id,
                "session_id":rollout_child_id,
                "history_mode":"paginated",
                "history_base":{"cursor":"file-controlled"},
                "source":"cli"
            }
        });
        if let Some(thread_source) = thread_source.clone() {
            header["payload"]["thread_source"] = thread_source;
        }
        let values = [
            header,
            json!({"timestamp":"2026-08-02T08:20:01Z","type":"turn_context","payload":{"turn_id":"forged-turn","model":"gpt-5.6-sol"}}),
            codex_test_token_line(
                "2026-08-02T08:20:02Z",
                None,
                (30, 8, 12, 1),
                Some((30, 8, 12, 1)),
            ),
        ];
        fs::write(
            sessions_dir.join(format!("rollout-{rollout_child_id}.jsonl")),
            values
                .iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("\n")
                + "\n",
        )
        .expect("write classification-dodge rollout");
    }
    drop(database);

    let metadata = CodexTitleMetadata::load_from_roots(std::slice::from_ref(&sessions_dir));
    assert!(!metadata.state_census_incomplete);
    assert!(!metadata.sidecar_census_incomplete);
    for (state_child_id, rollout_child_id, name, _) in &cases {
        let child_id = resolve_codex_identity(rollout_child_id);
        assert!(
            metadata.state_created_threads.contains(child_id.as_str()),
            "{name}"
        );
        if child_id != *state_child_id {
            assert!(
                !metadata.state_created_threads.contains(*state_child_id),
                "raw state casing must not survive: {name}"
            );
        }
        assert_eq!(
            metadata
                .family_position(rollout_child_id)
                .map(|(parent, _, _)| parent),
            Some(parent_id.to_string()),
            "{name}"
        );
        assert_eq!(
            metadata.session_sidecar_fingerprint(state_child_id),
            metadata.session_sidecar_fingerprint(rollout_child_id),
            "{name}"
        );
        let path = sessions_dir.join(format!("rollout-{rollout_child_id}.jsonl"));
        let parsed = parse_codex_test_with_metadata(&path, &metadata);
        assert!(parsed.snapshots.is_empty(), "{name}: {parsed:#?}");
        assert!(parsed.report.complete(), "{name}");
        assert!(!parsed.progress_complete(), "{name}");
        assert!(parsed.zero_snapshot_usage_evidence, "{name}");
        assert_eq!(parsed.recognized_usage_drop_count, 1, "{name}");
        assert_eq!(parsed.ownership_incomplete_file_count, 1, "{name}");
        assert_eq!(parsed.dropped_usage_record_count, 1, "{name}");
    }
    let _ = fs::remove_dir_all(home);
}

#[test]
fn codex_created_thread_near_and_non_uuid_production_join_fails_closed() {
    let uuid = "01A03E99-49CF-7460-9FD7-F7DBFD2F05E4";
    let cases = [
        ("35-char", uuid[..35].to_string()),
        ("37-char-leading", format!("x{uuid}")),
        ("37-char-trailing", format!("{uuid}x")),
        ("missing-hyphens", uuid.replace('-', "")),
        ("braced", format!("{{{uuid}}}")),
        ("urn", format!("urn:uuid:{uuid}")),
        ("trailing-space", format!("{uuid} ")),
        ("trailing-newline", format!("{uuid}\n")),
        ("unicode", "Session-İ-Σ-東京".to_string()),
        ("plain", "Provider-Session-Case-Sensitive".to_string()),
    ];

    for (name, raw_id) in cases {
        let home = temp_dir(format!("codex-created-thread-identity-{name}").as_str());
        let codex_dir = home.join(".codex");
        let sessions_dir = codex_dir.join("sessions");
        fs::create_dir_all(&sessions_dir).expect("create identity fixture sessions");
        let database = Connection::open(codex_dir.join("state_5.sqlite"))
            .expect("open identity fixture state");
        database
            .execute_batch(
                "CREATE TABLE threads (\
                        id TEXT NOT NULL, title TEXT, tokens_used INTEGER NOT NULL,\
                        thread_source TEXT, first_user_message TEXT\
                    );",
            )
            .expect("create identity fixture table");
        database
            .execute(
                "INSERT INTO threads VALUES (?1, 'Created', 1, 'agent_created_thread', NULL)",
                [raw_id.as_str()],
            )
            .expect("insert state-created identity");

        let path = sessions_dir.join(format!("rollout-{raw_id}.jsonl"));
        let values = [
            json!({"timestamp":"2026-08-29T12:00:00Z","type":"session_meta","payload":{"id":raw_id,"session_id":raw_id,"history_mode":"paginated","history_base":{"cursor":"file-controlled"},"source":"cli"}}),
            json!({"timestamp":"2026-08-29T12:00:01Z","type":"turn_context","payload":{"turn_id":"identity-turn","model":"gpt-5.6-sol"}}),
            codex_test_token_line(
                "2026-08-29T12:00:02Z",
                None,
                (30, 8, 12, 1),
                Some((30, 8, 12, 1)),
            ),
        ];
        fs::write(
            &path,
            values
                .iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("\n")
                + "\n",
        )
        .expect("write identity rollout");

        let expected_key = resolve_codex_identity(raw_id.as_str());
        assert_eq!(
            codex_session_id_from_path(&path),
            Some(expected_key.clone())
        );
        let (scan, _) = scan_codex_test_root(&sessions_dir);
        assert_eq!(scan.discovered_file_count, 1, "{name}");
        assert_eq!(scan.scanned_file_count, 1, "{name}");
        assert_eq!(scan.scanned_session_count, 0, "{name}");
        assert!(scan.snapshots.is_empty(), "{name}: {scan:#?}");
        assert!(scan.state_census_complete, "{name}");
        assert!(scan.sidecar_census_complete, "{name}");
        assert_eq!(scan.recognized_usage_drop_count, 1, "{name}");
        assert_eq!(scan.ownership_incomplete_file_count, 1, "{name}");
        assert_eq!(scan.dropped_usage_record_count, 1, "{name}");

        database
            .execute(
                "UPDATE threads SET thread_source = 'user' WHERE id = ?1",
                [raw_id.as_str()],
            )
            .expect("turn identity into ordinary control");
        drop(database);
        let (scan, _) = scan_codex_test_root(&sessions_dir);
        assert!(scan.census_complete, "{name}: {scan:#?}");
        assert_eq!(scan.scanned_session_count, 1, "{name}");
        assert_eq!(scan.snapshots.len(), 1, "{name}");
        assert_eq!(scan.snapshots[0].source_session_id, raw_id, "{name}");
        assert_eq!(scan.snapshots[0].input_tokens, 30, "{name}");
        assert_eq!(scan.snapshots[0].cache_read_tokens, 8, "{name}");
        assert_eq!(scan.snapshots[0].output_tokens, 12, "{name}");
        assert_eq!(scan.snapshots[0].reasoning_output_tokens, 1, "{name}");
        assert_eq!(scan.snapshots[0].request_count, 1, "{name}");
        assert_eq!(scan.recognized_usage_drop_count, 0, "{name}");
        assert_eq!(scan.ownership_incomplete_file_count, 0, "{name}");
        assert_eq!(scan.dropped_usage_record_count, 0, "{name}");
        let _ = fs::remove_dir_all(home);
    }
}

#[test]
fn codex_created_thread_collision_production_join_is_scoped_and_fail_closed() {
    let home = temp_dir("codex-created-thread-collision-production");
    let codex_dir = home.join(".codex");
    let collision_root = codex_dir.join("collision-sessions");
    let control_root = codex_dir.join("control-sessions");
    fs::create_dir_all(&collision_root).expect("create collision root");
    fs::create_dir_all(&control_root).expect("create control root");
    let collided = "01a03e99-49cf-7460-9fd7-f7dbfd2f05e4";
    let collided_alias = collided.to_ascii_uppercase();
    let healthy_created = "01a03e9a-49cf-7460-9fd7-f7dbfd2f05e4";
    let ordinary = "01a03e9b-49cf-7460-9fd7-f7dbfd2f05e4";
    let database =
        Connection::open(codex_dir.join("state_5.sqlite")).expect("open collision state");
    database
        .execute_batch(
            "CREATE TABLE threads (\
                    id TEXT NOT NULL, title TEXT, tokens_used INTEGER NOT NULL,\
                    thread_source TEXT, first_user_message TEXT\
                );",
        )
        .expect("create collision table");
    for (id, title, source) in [
        (collided, "Collision Lower", "agent_created_thread"),
        (
            collided_alias.as_str(),
            "Collision Upper",
            "agent_created_thread",
        ),
        (healthy_created, "Healthy Created", "agent_created_thread"),
        (ordinary, "Ordinary", "user"),
    ] {
        database
            .execute(
                "INSERT INTO threads VALUES (?1, ?2, 1, ?3, NULL)",
                rusqlite::params![id, title, source],
            )
            .expect("insert collision census row");
    }
    drop(database);

    let rollout_body = |id: &str, input_tokens: u64| {
        [
            json!({"timestamp":"2026-08-29T12:00:00Z","type":"session_meta","payload":{"id":id,"session_id":id,"history_mode":"paginated","history_base":{"cursor":"file-controlled"},"source":"cli"}}),
            json!({"timestamp":"2026-08-29T12:00:01Z","type":"turn_context","payload":{"turn_id":format!("turn-{id}"),"model":"gpt-5.6-sol"}}),
            codex_test_token_line(
                "2026-08-29T12:00:02Z",
                None,
                (input_tokens, 8, 12, 1),
                Some((input_tokens, 8, 12, 1)),
            ),
        ]
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
            + "\n"
    };
    fs::write(
        collision_root.join(format!("rollout-{collided}.jsonl")),
        rollout_body(collided, 30),
    )
    .expect("write collided rollout");
    fs::write(
        control_root.join(format!("rollout-{healthy_created}.jsonl")),
        rollout_body(healthy_created, 40),
    )
    .expect("write healthy created rollout");
    fs::write(
        control_root.join(format!("rollout-{ordinary}.jsonl")),
        rollout_body(ordinary, 12),
    )
    .expect("write ordinary rollout");

    let metadata = CodexTitleMetadata::load_from_roots(std::slice::from_ref(&collision_root));
    assert!(metadata.state_census_incomplete);
    assert!(metadata.sidecar_census_incomplete);
    assert!(!metadata.state_census_unscoped_incomplete);
    assert!(!metadata.sidecar_census_unscoped_incomplete);
    assert_eq!(
        metadata.identity_conflicts,
        BTreeSet::from([collided.to_string()])
    );
    assert!(metadata.state_created_threads.contains(healthy_created));
    assert!(metadata.state_threads.contains_key(healthy_created));
    assert!(metadata.state_threads.contains_key(ordinary));

    let (collision_scan, _) = scan_codex_test_root(&collision_root);
    assert_eq!(collision_scan.discovered_file_count, 1);
    assert_eq!(collision_scan.scanned_file_count, 1);
    assert_eq!(collision_scan.scanned_session_count, 0);
    assert!(collision_scan.snapshots.is_empty());
    assert!(!collision_scan.census_complete);
    assert!(!collision_scan.state_census_complete);
    assert!(!collision_scan.sidecar_census_complete);
    assert_eq!(collision_scan.recognized_usage_drop_count, 1);
    assert_eq!(collision_scan.ownership_incomplete_file_count, 1);
    assert_eq!(collision_scan.dropped_usage_record_count, 1);

    let (control_scan, _) = scan_codex_test_root(&control_root);
    assert_eq!(control_scan.discovered_file_count, 2);
    assert_eq!(control_scan.scanned_file_count, 2);
    assert_eq!(control_scan.scanned_session_count, 1);
    assert_eq!(control_scan.snapshots.len(), 1);
    assert_eq!(control_scan.snapshots[0].source_session_id, ordinary);
    assert_eq!(control_scan.snapshots[0].input_tokens, 12);
    assert_eq!(control_scan.recognized_usage_drop_count, 1);
    assert_eq!(control_scan.ownership_incomplete_file_count, 1);
    assert_eq!(control_scan.dropped_usage_record_count, 1);
    let _ = fs::remove_dir_all(home);
}

#[test]
fn codex_created_thread_unscoped_classification_census_failure_fails_closed() {
    let home = temp_dir("codex-created-thread-unscoped-census-failure");
    let codex_dir = home.join(".codex");
    let sessions_dir = codex_dir.join("sessions");
    fs::create_dir_all(&sessions_dir).expect("create unscoped census root");
    fs::write(codex_dir.join("state_5.sqlite"), b"not a sqlite database")
        .expect("write corrupt classification census");
    let session_id = "01a03e99-49cf-7460-9fd7-f7dbfd2f05e4";
    let values = [
        json!({"timestamp":"2026-08-29T12:00:00Z","type":"session_meta","payload":{"id":session_id,"session_id":session_id,"history_mode":"paginated","history_base":{"cursor":"file-controlled"},"source":"cli"}}),
        json!({"timestamp":"2026-08-29T12:00:01Z","type":"turn_context","payload":{"turn_id":"unscoped-turn","model":"gpt-5.6-sol"}}),
        codex_test_token_line(
            "2026-08-29T12:00:02Z",
            None,
            (30, 8, 12, 1),
            Some((30, 8, 12, 1)),
        ),
    ];
    fs::write(
        sessions_dir.join(format!("rollout-{session_id}.jsonl")),
        values
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n")
            + "\n",
    )
    .expect("write unscoped census rollout");

    let metadata = CodexTitleMetadata::load_from_roots(std::slice::from_ref(&sessions_dir));
    assert!(!metadata.created_thread_census_failed_homes.is_empty());
    let (scan, _) = scan_codex_test_root(&sessions_dir);
    assert_eq!(scan.discovered_file_count, 1);
    assert_eq!(scan.scanned_file_count, 1);
    assert_eq!(scan.scanned_session_count, 0);
    assert!(scan.snapshots.is_empty());
    assert!(!scan.state_census_complete);
    assert!(!scan.sidecar_census_complete);
    assert_eq!(scan.recognized_usage_drop_count, 1);
    assert_eq!(scan.ownership_incomplete_file_count, 1);
    assert_eq!(scan.dropped_usage_record_count, 1);
    let _ = fs::remove_dir_all(home);
}

fn sqlite_cantopen() -> anyhow::Error {
    anyhow::Error::new(rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(14),
        None,
    ))
    .context(crate::codex_scan_diagnostics::LoaderStage::Prepare)
}

/// [behaviour] An open that fails once with SQLITE_CANTOPEN and
/// then succeeds counts its root complete, with the retry counted; any
/// other failure is not retried.
#[test]
fn codex_sidecar_open_retry_counts_root_complete_after_transient_cantopen() {
    let mut failures = 1;
    let mut retries = 0;
    let result = retry_transient_sqlite(&mut retries, || {
        if failures > 0 {
            failures -= 1;
            return Err(sqlite_cantopen());
        }
        Ok(())
    });
    let mut evidence = crate::codex_scan_diagnostics::LoaderEvidence::default();
    let open = SidecarOpenCounts {
        retries,
        snapshots: 0,
    };
    evidence.observe_root(&result, open, false, "codex root");
    assert_eq!((evidence.completed_roots, evidence.failed_roots), (1, 0));
    assert_eq!(evidence.transient_retries, 1);
    assert_eq!(evidence.completed_after_retry, 1);

    let mut attempts = 0;
    let mut retries = 0;
    let not_a_database: Result<()> = retry_transient_sqlite(&mut retries, || {
        attempts += 1;
        Err(anyhow::Error::new(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(26),
            None,
        )))
    });
    assert!(not_a_database.is_err());
    assert_eq!((attempts, retries), (1, 0));
}

/// [behaviour] A state database that keeps failing SQLITE_CANTOPEN
/// still fails each state loader's root after the bounded retries, with
/// main's stage, native code and created-thread ambiguity. An unreadable
/// file models a persistent failure; the observed persistent CANTOPEN, an
/// idle WAL database without its `-wal`, now reads as a snapshot (below).
#[cfg(unix)]
#[test]
fn codex_state_loaders_keep_failing_root_after_bounded_cantopen_retries() {
    use std::os::unix::fs::PermissionsExt;
    let home = temp_dir("codex-state-persistent-cantopen");
    let codex_dir = home.join(".codex");
    let sessions_dir = codex_dir.join("sessions");
    fs::create_dir_all(&sessions_dir).expect("create state fixture root");
    let state_path = codex_dir.join("state_5.sqlite");
    Connection::open(&state_path)
        .expect("open state fixture")
        .execute_batch(
            "CREATE TABLE threads (id TEXT, title TEXT, tokens_used INTEGER, \
                 thread_source TEXT, first_user_message TEXT);",
        )
        .expect("create state fixture schema");
    fs::set_permissions(&state_path, fs::Permissions::from_mode(0o000)).unwrap();

    let metadata = CodexTitleMetadata::load_from_roots(std::slice::from_ref(&sessions_dir));
    fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600)).unwrap();
    let diagnostics = metadata.local_diagnostics;
    for evidence in [
        diagnostics.state_titles,
        diagnostics.state_threads,
        diagnostics.spawn_edges,
    ] {
        assert_eq!((evidence.completed_roots, evidence.failed_roots), (0, 1));
        assert_eq!(evidence.transient_retries, CODEX_SIDECAR_OPEN_RETRIES);
        assert_eq!(evidence.completed_after_retry, 0);
        assert_eq!(
            evidence.first_failure_stage,
            Some(crate::codex_scan_diagnostics::LoaderStage::Open)
        );
        assert_eq!(evidence.sqlite_extended_code, Some(14));
    }
    assert!(metadata.state_census_incomplete);
    assert!(!metadata.created_thread_census_failed_homes.is_empty());
}

/// An idle WAL-mode thread-history database: one extent row, written
/// and cleanly closed, so SQLite removed its `-wal` and `-shm`.
fn codex_idle_wal_history(codex_dir: &Path, thread_id: &str) -> PathBuf {
    let path = codex_dir.join("thread_history_1.sqlite");
    let connection = Connection::open(&path).expect("open history fixture");
    connection
        .execute_batch(
            "PRAGMA journal_mode=WAL;\
                 CREATE TABLE thread_history_projection_state (\
                    thread_id TEXT NOT NULL, next_rollout_byte_offset INTEGER NOT NULL,\
                    next_rollout_ordinal INTEGER NOT NULL\
                 );",
        )
        .expect("create history fixture schema");
    connection
        .execute(
            "INSERT INTO thread_history_projection_state VALUES (?1, 120, 3)",
            [thread_id],
        )
        .expect("seed history fixture extent");
    drop(connection);
    path
}

fn sqlite_wal_and_shm_exist(path: &Path) -> [bool; 2] {
    ["-wal", "-shm"].map(|suffix| state_v2::sidecar(path, suffix).exists())
}

fn rollout_ordinal(path: &Path) -> (Result<Option<u64>>, SidecarOpenCounts) {
    let mut open = SidecarOpenCounts::default();
    let mut extents = BTreeMap::new();
    let result = load_codex_rollout_extents(path, &mut open, &mut extents, &mut BTreeSet::new());
    let ordinal = result.map(|()| extents.into_values().next().map(|e| e.next_ordinal));
    (ordinal, open)
}

/// [regress] An idle WAL-mode Codex database (no `-wal`) in a home the
/// daemon may not write failed every read-only open at its first
/// statement, so its root never completed. It now reads as a verified
/// snapshot of the main file and creates no `-wal` or `-shm`.
#[cfg(unix)]
#[test]
fn codex_idle_wal_sidecar_reads_as_snapshot_without_writing_beside_it() {
    use std::os::unix::fs::PermissionsExt;
    let home = temp_dir("codex-idle-wal-snapshot");
    let codex_dir = home.join(".codex");
    let sessions_dir = codex_dir.join("sessions");
    fs::create_dir_all(&sessions_dir).expect("create history fixture root");
    let thread_id = "01a04e21-49cf-7460-9fd7-f7dbfd2f05e4";
    let history_path = codex_idle_wal_history(&codex_dir, thread_id);
    assert_eq!(sqlite_wal_and_shm_exist(&history_path), [false, false]);
    fs::set_permissions(&codex_dir, fs::Permissions::from_mode(0o555)).unwrap();

    let metadata = CodexTitleMetadata::load_from_roots(std::slice::from_ref(&sessions_dir));
    let created = sqlite_wal_and_shm_exist(&history_path);
    fs::set_permissions(&codex_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let evidence = metadata.local_diagnostics.rollout_extents;
    assert_eq!((evidence.completed_roots, evidence.failed_roots), (1, 0));
    assert_eq!(evidence.snapshot_fallbacks, 1);
    assert_eq!(evidence.transient_retries, 0);
    assert_eq!(
        metadata.rollout_extents.get(thread_id),
        Some(&CodexRolloutExtent {
            next_byte_offset: 120,
            next_ordinal: 3,
        })
    );
    assert!(!metadata.sidecar_census_incomplete);
    assert_eq!(created, [false, false]);
    let _ = fs::remove_dir_all(home);
}

/// [behaviour] Routing by name. A link added after a snapshot was taken
/// fails that snapshot's rows as busy. An idle database reached
/// through a symlink is read as a snapshot of its target. A database with
/// a `-wal` takes the plain open: with no connection attached, its frames
/// are read through a private index, also through a symlink, and an
/// existing `-shm` keeps its bytes; a `-wal` without its `-shm` fails
/// closed (CANTOPEN, retried) with no file created. SQLite keeps one
/// `-shm` mapping per file per process, so a `-shm` that this process's
/// writer opened read-write is refused rather than marked, and the live
/// reads use copies made while that writer was attached.
#[cfg(unix)]
#[test]
fn codex_sidecar_plain_open_reads_live_wal_without_writing_beside_it() {
    let home = temp_dir("codex-live-wal-plain-open");
    let codex_dir = home.join(".codex");
    let [indexed, bare] = ["indexed", "bare"].map(|name| home.join(name));
    for dir in [&codex_dir, &indexed, &bare] {
        fs::create_dir_all(dir).expect("create history fixture root");
    }
    let history_path = codex_idle_wal_history(&codex_dir, "01a04e22-49cf-7460-9fd7-f7dbfd2f05e4");
    let alias_path = codex_dir.join("alias.sqlite");
    std::os::unix::fs::symlink(&history_path, &alias_path).expect("link history fixture");
    let (ordinal, open) = rollout_ordinal(&alias_path);
    assert_eq!(
        ordinal.expect("read idle database through symlink"),
        Some(3)
    );
    assert_eq!(open.snapshots, 1);
    assert_eq!(sqlite_wal_and_shm_exist(&history_path), [false, false]);

    let other_name = codex_dir.join("other.sqlite");
    let snapshot = codex_sqlite_read::CodexSqliteRead::open(
        &history_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY,
        CODEX_SIDECAR_BUSY_TIMEOUT,
    )
    .expect("open idle snapshot");
    assert!(snapshot.is_snapshot());
    fs::hard_link(&history_path, &other_name).expect("hard-link after the snapshot");
    let other_writer = Connection::open(&other_name).expect("open writer by other name");
    other_writer
        .execute_batch(
            "PRAGMA wal_autocheckpoint=0;\
                 UPDATE thread_history_projection_state SET next_rollout_ordinal = 9;",
        )
        .expect("write beside the other name");
    let stale = snapshot.read(|connection| {
        Ok(connection.query_row(
            "SELECT next_rollout_ordinal FROM thread_history_projection_state",
            [],
            |row| row.get::<_, i64>(0),
        )?)
    });
    assert!(matches!(
        stale.expect_err("old snapshot row").downcast_ref::<rusqlite::Error>(),
        Some(rusqlite::Error::SqliteFailure(failure, _))
            if failure.code == rusqlite::ErrorCode::DatabaseBusy
    ));
    drop(snapshot);
    drop(other_writer);
    fs::remove_file(&other_name).expect("unlink other name");

    let writer = Connection::open(&history_path).expect("open history writer");
    writer
        .execute_batch(
            "PRAGMA wal_autocheckpoint=0;\
                 UPDATE thread_history_projection_state SET next_rollout_ordinal = 4;",
        )
        .expect("write an uncheckpointed frame");
    let (ordinal, open) = rollout_ordinal(&history_path);
    assert!(ordinal.is_err(), "writable -shm mapping refused");
    assert_eq!(open.snapshots, 0);
    let copies = [(&indexed, true), (&bare, false)].map(|(dir, with_shm)| {
        let copy = dir.join("thread_history_1.sqlite");
        fs::copy(&history_path, &copy).expect("copy main file");
        let suffixes: &[&str] = if with_shm {
            &["-wal", "-shm"]
        } else {
            &["-wal"]
        };
        let bytes = suffixes
            .iter()
            .map(|suffix| {
                let bytes =
                    fs::read(state_v2::sidecar(&history_path, suffix)).expect("read live sidecar");
                let sidecar = state_v2::sidecar(&copy, suffix);
                fs::write(&sidecar, &bytes).expect("copy sidecar");
                // The guard refuses a sidecar whose mode differs from
                // the main file's.
                let main = fs::metadata(&copy).expect("stat main copy");
                fs::set_permissions(&sidecar, main.permissions()).expect("match sidecar mode");
                (*suffix, bytes)
            })
            .collect::<Vec<_>>();
        (copy, bytes)
    });
    drop(writer);

    let [(indexed_path, indexed_bytes), (bare_path, bare_bytes)] = copies;
    let indexed_alias = home.join("indexed-alias.sqlite");
    std::os::unix::fs::symlink(&indexed_path, &indexed_alias).expect("link live copy");
    for path in [&indexed_path, &indexed_alias] {
        let (ordinal, open) = rollout_ordinal(path);
        assert_eq!(ordinal.expect("read copied WAL with -shm"), Some(4));
        assert_eq!(open.snapshots, 0);
    }
    assert_eq!(sqlite_wal_and_shm_exist(&indexed_alias), [false, false]);
    let (ordinal, open) = rollout_ordinal(&bare_path);
    assert!(matches!(
        ordinal.expect_err("-wal without -shm").downcast_ref::<rusqlite::Error>(),
        Some(rusqlite::Error::SqliteFailure(failure, _))
            if failure.code == rusqlite::ErrorCode::CannotOpen
    ));
    assert!(open.retries > 0);
    assert_eq!(open.snapshots, 0);
    assert_eq!(sqlite_wal_and_shm_exist(&bare_path), [true, false]);
    for (path, bytes) in [(&indexed_path, &indexed_bytes), (&bare_path, &bare_bytes)] {
        for (suffix, before) in bytes {
            let after = fs::read(state_v2::sidecar(path, suffix)).expect("reread sidecar");
            assert_eq!(&after, before, "{suffix} changed");
        }
    }
    let _ = fs::remove_dir_all(home);
}

/// [behaviour] A snapshot is used only while the database stays idle: a
/// writer that is still open (its `-wal` back), or one that grew the main
/// file and closed (`-wal` gone again), fails the read as busy, whatever
/// the read itself returned.
#[cfg(unix)]
#[test]
fn codex_sidecar_snapshot_fails_busy_once_the_database_moves() {
    let home = temp_dir("codex-idle-wal-snapshot-moves");
    let codex_dir = home.join(".codex");
    fs::create_dir_all(&codex_dir).expect("create history fixture root");
    let history_path = codex_idle_wal_history(&codex_dir, "01a04e23-49cf-7460-9fd7-f7dbfd2f05e4");
    let is_busy = |error: anyhow::Error| {
        matches!(
            error.downcast_ref::<rusqlite::Error>(),
            Some(rusqlite::Error::SqliteFailure(failure, _))
                if failure.code == rusqlite::ErrorCode::DatabaseBusy
        )
    };
    let open_snapshot = || {
        let snapshot = codex_sqlite_read::CodexSqliteRead::open(
            &history_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY,
            CODEX_SIDECAR_BUSY_TIMEOUT,
        )
        .expect("open idle snapshot");
        assert!(snapshot.is_snapshot());
        snapshot
    };

    let snapshot = open_snapshot();
    let writer = Connection::open(&history_path).expect("open history writer");
    writer
        .execute_batch("UPDATE thread_history_projection_state SET next_rollout_ordinal = 5;")
        .expect("write past the snapshot");
    assert!(is_busy(
        snapshot.read(|_| Ok(())).expect_err("-wal is back")
    ));
    drop(writer);
    drop(snapshot);

    assert_eq!(sqlite_wal_and_shm_exist(&history_path), [false, false]);
    let snapshot = open_snapshot();
    let len = fs::metadata(&history_path).expect("stat history").len();
    Connection::open(&history_path)
        .expect("open growing writer")
        .execute_batch(
            "CREATE TABLE filler (body BLOB);\
                 WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 64)\
                 INSERT INTO filler SELECT randomblob(4096) FROM n;",
        )
        .expect("grow the main file");
    assert_eq!(sqlite_wal_and_shm_exist(&history_path), [false, false]);
    assert!(fs::metadata(&history_path).expect("restat history").len() > len);
    let moved = snapshot
        .read(|_| -> Result<()> { Err(anyhow::Error::new(IncompleteShape)) })
        .expect_err("main file grew");
    assert!(is_busy(moved));
    let _ = fs::remove_dir_all(home);
}

/// [money] One home's created-thread census
/// fails. A rollout whose proof comes only from another, healthy home is
/// not held, nor is its spawned child. A rollout that might depend on two
/// homes (a copy of its id in the failing home), its spawned descendants, one
/// with no own-home row and one inside the failing home stay held, and
/// nothing is scoped until discovery has walked the failing home's roots
/// without loss.
#[test]
fn codex_created_thread_census_failure_holds_only_files_of_the_failing_home() {
    let base = temp_dir("codex-created-thread-scoped-failure");
    let failing = base.join(".codex");
    let healthy = base.join("slot").join("home");
    let [own, copied, rowless, inside, own_child, copied_child, grandchild] = [
        "01a03e99-49cf-7460-9fd7-f7dbfd2f0a01",
        "01a03e99-49cf-7460-9fd7-f7dbfd2f0a02",
        "01a03e99-49cf-7460-9fd7-f7dbfd2f0a03",
        "01a03e99-49cf-7460-9fd7-f7dbfd2f0a04",
        "01a03e99-49cf-7460-9fd7-f7dbfd2f0a05",
        "01a03e99-49cf-7460-9fd7-f7dbfd2f0a06",
        "01a03e99-49cf-7460-9fd7-f7dbfd2f0a07",
    ];
    let rollout = |home: &Path, id: &str| {
        let path = home
            .join("sessions")
            .join(format!("rollout-2026-10-30T10-00-00-{id}.jsonl"));
        fs::create_dir_all(path.parent().unwrap()).expect("create scoped fixture root");
        fs::write(&path, b"{}\n").expect("write scoped fixture rollout");
        path
    };
    let [own_path, copied_path, rowless_path] =
        [own, copied, rowless].map(|id| rollout(&healthy, id));
    let [own_child_path, copied_child_path, grandchild_path] =
        [own_child, copied_child, grandchild].map(|id| rollout(&healthy, id));
    let [inside_path, copy_in_failing] = [inside, copied].map(|id| rollout(&failing, id));
    fs::write(failing.join("state_5.sqlite"), b"not a sqlite database")
        .expect("write failing classification census");
    let state = Connection::open(healthy.join("state_5.sqlite")).expect("open healthy state");
    state
        .execute_batch(
            "CREATE TABLE threads (id TEXT, title TEXT, tokens_used INTEGER, \
                 thread_source TEXT, first_user_message TEXT, rollout_path TEXT); \
                 CREATE TABLE thread_spawn_edges (parent_thread_id TEXT, child_thread_id TEXT);",
        )
        .expect("create healthy state schema");
    for (parent, child) in [
        (own, own_child),
        (copied, copied_child),
        (copied_child, grandchild),
    ] {
        state
            .execute(
                "INSERT INTO thread_spawn_edges VALUES (?1, ?2)",
                rusqlite::params![parent, child],
            )
            .expect("insert healthy spawn edge");
    }
    for (id, path) in [
        (own, &own_path),
        (copied, &copied_path),
        (own_child, &own_child_path),
        (copied_child, &copied_child_path),
        (grandchild, &grandchild_path),
    ] {
        state
            .execute(
                "INSERT INTO threads VALUES (?1, NULL, 5, 'user', NULL, ?2)",
                rusqlite::params![id, path.to_string_lossy()],
            )
            .expect("insert healthy state row");
    }
    drop(state);
    let roots = [failing.join("sessions"), healthy.join("sessions")];
    let walked = json!({
        "context_fingerprint": "context",
        "census_window_end": "2026-10-31T10:00:00Z",
        "scan_roots": roots,
        "pending_directories": [],
        "pending_candidates": [],
        "observed_index_keys": [],
        "codex_rollout_paths": [local_index_key(&copy_in_failing)],
        "reconciliation_upper_bound": null,
        "reconciliation_after": null,
        "reconciliation_started": false,
        "counts": {}
    });
    let scoped = |traversal: Option<&Value>| {
        let index = ScanIndex {
            traversal: traversal
                .map(|traversal| serde_json::from_value(traversal.clone()).unwrap()),
            ..ScanIndex::default()
        };
        let mut metadata = CodexTitleMetadata::load_from_roots(&roots);
        metadata.scope_created_thread_census(&index, &roots);
        metadata
    };
    let ambiguous = |metadata: &CodexTitleMetadata, path: &Path| {
        let mut accumulator = SnapshotAccumulator::new(SnapshotSource::Codex);
        accumulator.seed_codex_sidecar_parent(
            path,
            &fs::metadata(path).expect("fixture metadata"),
            metadata,
        );
        accumulator.codex_sidecar_identity_ambiguous
    };

    let metadata = scoped(Some(&walked));
    assert_eq!(
        metadata.created_thread_census_failed_homes,
        BTreeSet::from([failing.clone()])
    );
    assert!(
        !ambiguous(&metadata, &own_path),
        "own-home proof is not held"
    );
    assert!(
        !ambiguous(&metadata, &own_child_path),
        "child of an own-home parent is not held"
    );
    assert!(
        ambiguous(&metadata, &copied_path),
        "copy in the failing home"
    );
    assert!(
        ambiguous(&metadata, &copied_child_path),
        "child of a held parent"
    );
    assert!(
        ambiguous(&metadata, &grandchild_path),
        "grandchild of a held parent"
    );
    assert!(ambiguous(&metadata, &rowless_path), "no own-home row");
    assert!(
        ambiguous(&metadata, &inside_path),
        "inside the failing home"
    );
    assert_eq!(metadata.local_diagnostics.created_thread_scoped_rollouts, 2);

    // Until discovery has fully walked the failing home, nothing is scoped.
    let mut pending = walked.clone();
    pending["pending_directories"] =
        json!([{"scan_root": roots[0], "path": failing.join("sessions")}]);
    let mut lossy = walked.clone();
    lossy["counts"] = json!({"symlink_rejected_count": 1});
    let mut unwalked_root = walked.clone();
    unwalked_root["scan_roots"] = json!([roots[1]]);
    for (name, traversal) in [
        ("pending directory", Some(&pending)),
        ("namespace loss", Some(&lossy)),
        ("root not walked", Some(&unwalked_root)),
        ("no traversal", None),
    ] {
        let metadata = scoped(traversal);
        assert!(ambiguous(&metadata, &own_path), "{name}");
        assert_eq!(
            metadata.local_diagnostics.created_thread_scoped_rollouts, 0,
            "{name}"
        );
    }
}

#[test]
fn codex_created_thread_schema_deficiency_is_unscoped_and_additive_growth_is_safe() {
    let session_id = "01a03e99-49cf-7460-9fd7-f7dbfd2f05e4";
    let rollout = [
        json!({"timestamp":"2026-08-29T12:00:00Z","type":"session_meta","payload":{"id":session_id,"session_id":session_id,"history_mode":"paginated","history_base":{"cursor":"file-controlled"},"source":"cli"}}),
        json!({"timestamp":"2026-08-29T12:00:01Z","type":"turn_context","payload":{"turn_id":"schema-turn","model":"gpt-5.6-sol"}}),
        codex_test_token_line(
            "2026-08-29T12:00:02Z",
            None,
            (30, 8, 12, 1),
            Some((30, 8, 12, 1)),
        ),
    ]
    .iter()
    .map(Value::to_string)
    .collect::<Vec<_>>()
    .join("\n")
        + "\n";
    let deficient_schemas = [
        ("missing-threads", "CREATE TABLE unrelated (id TEXT);"),
        (
            "missing-thread-source",
            "CREATE TABLE threads (id TEXT, title TEXT, tokens_used INTEGER, first_user_message TEXT);",
        ),
        (
            "missing-first-user-message",
            "CREATE TABLE threads (id TEXT, title TEXT, tokens_used INTEGER, thread_source TEXT);",
        ),
        (
            "row-decode-failure",
            "CREATE TABLE threads (id TEXT, title TEXT, tokens_used INTEGER, thread_source TEXT, first_user_message TEXT); \
                 INSERT INTO threads VALUES (X'FF', 'Created', 1, 'agent_created_thread', NULL);",
        ),
    ];
    for (name, schema) in deficient_schemas {
        let home = temp_dir(format!("codex-created-thread-schema-{name}").as_str());
        let codex_dir = home.join(".codex");
        let sessions_dir = codex_dir.join("sessions");
        fs::create_dir_all(&sessions_dir).expect("create schema fixture root");
        let database =
            Connection::open(codex_dir.join("state_5.sqlite")).expect("open schema fixture state");
        database
            .execute_batch(schema)
            .expect("create deficient schema");
        drop(database);
        fs::write(
            sessions_dir.join(format!("rollout-{session_id}.jsonl")),
            rollout.as_bytes(),
        )
        .expect("write schema fixture rollout");

        let metadata = CodexTitleMetadata::load_from_roots(std::slice::from_ref(&sessions_dir));
        assert!(
            !metadata.created_thread_census_failed_homes.is_empty(),
            "{name}"
        );
        let (scan, _) = scan_codex_test_root(&sessions_dir);
        assert_eq!(scan.discovered_file_count, 1, "{name}");
        assert_eq!(scan.scanned_file_count, 1, "{name}");
        assert_eq!(scan.scanned_session_count, 0, "{name}");
        assert!(scan.snapshots.is_empty(), "{name}: {scan:#?}");
        assert!(!scan.state_census_complete, "{name}");
        assert!(!scan.sidecar_census_complete, "{name}");
        assert_eq!(scan.recognized_usage_drop_count, 1, "{name}");
        assert_eq!(scan.ownership_incomplete_file_count, 1, "{name}");
        assert_eq!(scan.dropped_usage_record_count, 1, "{name}");
        let _ = fs::remove_dir_all(home);
    }

    let home = temp_dir("codex-created-thread-schema-future-column");
    let codex_dir = home.join(".codex");
    let sessions_dir = codex_dir.join("sessions");
    fs::create_dir_all(&sessions_dir).expect("create additive schema root");
    let database =
        Connection::open(codex_dir.join("state_5.sqlite")).expect("open additive schema state");
    database
        .execute_batch(
            "CREATE TABLE threads (\
                    id TEXT, title TEXT, tokens_used INTEGER, thread_source TEXT,\
                    first_user_message TEXT, future_provider_column TEXT\
                );",
        )
        .expect("create additive schema");
    database
        .execute(
            "INSERT INTO threads VALUES (?1, 'Ordinary', 1, 'user', NULL, 'future')",
            [session_id],
        )
        .expect("insert additive schema control");
    drop(database);
    fs::write(
        sessions_dir.join(format!("rollout-{session_id}.jsonl")),
        rollout,
    )
    .expect("write additive schema rollout");
    let metadata = CodexTitleMetadata::load_from_roots(std::slice::from_ref(&sessions_dir));
    assert!(metadata.created_thread_census_failed_homes.is_empty());
    let (scan, _) = scan_codex_test_root(&sessions_dir);
    assert!(scan.state_census_complete, "{scan:#?}");
    assert!(scan.sidecar_census_complete, "{scan:#?}");
    assert_eq!(scan.scanned_session_count, 1);
    assert_eq!(scan.snapshots.len(), 1);
    assert_eq!(scan.snapshots[0].input_tokens, 30);
    assert_eq!(scan.snapshots[0].cache_read_tokens, 8);
    assert_eq!(scan.snapshots[0].output_tokens, 12);
    assert_eq!(scan.snapshots[0].reasoning_output_tokens, 1);
    assert_eq!(scan.snapshots[0].request_count, 1);
    assert_eq!(scan.recognized_usage_drop_count, 0);
    assert_eq!(scan.ownership_incomplete_file_count, 0);
    assert_eq!(scan.dropped_usage_record_count, 0);
    let _ = fs::remove_dir_all(home);
}

#[test]
fn codex_created_thread_timestamp_prefixed_legacy_identity_uses_evidence_not_guessing() {
    let home = temp_dir("codex-created-thread-timestamp-prefixed-legacy");
    let codex_dir = home.join(".codex");
    let sessions_dir = codex_dir.join("sessions");
    fs::create_dir_all(&sessions_dir).expect("create timestamp identity root");
    let legacy = "2026-08-29T12-00-00-x01A03E99-49CF-7460-9FD7-F7DBFD2F05E4";
    let modern = "01a03e9a-49cf-7460-9fd7-f7dbfd2f05e4";
    let database =
        Connection::open(codex_dir.join("state_5.sqlite")).expect("open timestamp identity state");
    database
        .execute_batch(
            "CREATE TABLE threads (\
                    id TEXT, title TEXT, tokens_used INTEGER,\
                    thread_source TEXT, first_user_message TEXT\
                );",
        )
        .expect("create timestamp identity schema");
    for (id, source) in [(legacy, "agent_created_thread"), (modern, "user")] {
        database
            .execute(
                "INSERT INTO threads VALUES (?1, 'Identity', 1, ?2, NULL)",
                rusqlite::params![id, source],
            )
            .expect("insert timestamp identity state row");
    }
    drop(database);
    let rollout = |id: &str, input_tokens: u64| {
        [
            json!({"timestamp":"2026-08-29T12:00:00Z","type":"session_meta","payload":{"id":id,"session_id":id,"history_mode":"paginated","history_base":{"cursor":"file-controlled"},"source":"cli"}}),
            json!({"timestamp":"2026-08-29T12:00:01Z","type":"turn_context","payload":{"turn_id":format!("turn-{id}"),"model":"gpt-5.6-sol"}}),
            codex_test_token_line(
                "2026-08-29T12:00:02Z",
                None,
                (input_tokens, 8, 12, 1),
                Some((input_tokens, 8, 12, 1)),
            ),
        ]
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
            + "\n"
    };
    let legacy_path = sessions_dir.join(format!("rollout-{legacy}.jsonl"));
    let modern_path = sessions_dir.join(format!("rollout-2026-08-29T12-00-00-{modern}.jsonl"));
    fs::write(&legacy_path, rollout(legacy, 30)).expect("write legacy identity rollout");
    fs::write(&modern_path, rollout(modern, 12)).expect("write modern identity control");

    assert_eq!(
        codex_session_id_candidates_from_path(&legacy_path),
        vec![legacy.to_string(), legacy[20..].to_string()]
    );
    assert_eq!(
        codex_session_id_candidates_from_path(&modern_path),
        vec![format!("2026-08-29T12-00-00-{modern}"), modern.to_string()]
    );
    let metadata = CodexTitleMetadata::load_from_roots(std::slice::from_ref(&sessions_dir));
    assert_eq!(
        metadata
            .identity_from_path_evidence(&legacy_path)
            .as_deref(),
        Some(legacy)
    );
    assert_eq!(
        metadata
            .identity_from_path_evidence(&modern_path)
            .as_deref(),
        Some(modern)
    );
    let (scan, _) = scan_codex_test_root(&sessions_dir);
    assert_eq!(scan.discovered_file_count, 2);
    assert_eq!(scan.scanned_file_count, 2);
    assert_eq!(scan.scanned_session_count, 1);
    assert_eq!(scan.snapshots.len(), 1, "{scan:#?}");
    assert_eq!(scan.snapshots[0].source_session_id, modern);
    assert_eq!(scan.snapshots[0].input_tokens, 12);
    assert_eq!(scan.snapshots[0].cache_read_tokens, 8);
    assert_eq!(scan.snapshots[0].output_tokens, 12);
    assert_eq!(scan.snapshots[0].reasoning_output_tokens, 1);
    assert_eq!(scan.snapshots[0].request_count, 1);
    assert_eq!(scan.recognized_usage_drop_count, 1);
    assert_eq!(scan.ownership_incomplete_file_count, 1);
    assert_eq!(scan.dropped_usage_record_count, 1);
    let _ = fs::remove_dir_all(home);
}

const PARENTLESS_CHILD: &str = "01a04e10-49cf-7460-9fd7-f7dbfd2f05e4";

/// Parentless fixtures must agree with the rollout file's real birth time,
/// so every timestamp is derived from one whole-second base near now.
struct ParentlessClock {
    base_ms: i64,
}

impl ParentlessClock {
    fn now() -> Self {
        let ms = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_millis(),
        )
        .expect("fixture time");
        Self {
            base_ms: ms - ms % 1_000,
        }
    }

    fn at(&self, offset_ms: i64) -> String {
        bounded_rfc3339_millis(self.base_ms + offset_ms).expect("fixture timestamp")
    }

    fn second(&self, offset_seconds: i64) -> u64 {
        u64::try_from(self.base_ms / 1_000 + offset_seconds).expect("fixture second")
    }
}

fn parentless_turn(child_id: &str, turn: u64) -> String {
    format!("{}-5000-7000-8000-{turn:012}", &child_id[..8])
}

fn parentless_task_started(
    clock: &ParentlessClock,
    child_id: &str,
    turn: u64,
    at_ms: i64,
) -> Value {
    json!({"timestamp":clock.at(at_ms),"type":"event_msg","payload":{"type":"task_started","turn_id":parentless_turn(child_id, turn),"started_at":clock.second(at_ms / 1_000)}})
}

fn parentless_turn_context(
    clock: &ParentlessClock,
    child_id: &str,
    turn: u64,
    at_ms: i64,
) -> Value {
    json!({"timestamp":clock.at(at_ms),"type":"turn_context","payload":{"turn_id":parentless_turn(child_id, turn),"model":"gpt-5.6-sol"}})
}

fn renumber(values: &mut [Value]) {
    for (ordinal, value) in values.iter_mut().enumerate() {
        value["ordinal"] = json!(ordinal);
    }
}

/// Mirrors report §A in the dominant real shape: a long-lived Desktop created
/// thread with no recorded parent, no `history_base`, no `trace_id`, a
/// compaction and a counter reset. The closed first turn publishes (120, 100, 6, 2);
/// the second turn remains open, with its 80-token UI usage pending.
fn parentless_created_thread_values(clock: &ParentlessClock, child_id: &str) -> Vec<Value> {
    let mut values = vec![
        json!({"timestamp":clock.at(500),"type":"session_meta","payload":{"id":child_id,"session_id":child_id,"timestamp":clock.at(0),"history_mode":"paginated","thread_source":"agent_created_thread","source":"vscode","originator":"Codex Desktop","creator_user_id":"synthetic-user","creator_account_id":"synthetic-workspace"}}),
        parentless_task_started(clock, child_id, 1, 501),
        parentless_turn_context(clock, child_id, 1, 1_000),
        codex_test_token_line(
            &clock.at(2_000),
            None,
            (120, 100, 6, 2),
            Some((120, 100, 6, 2)),
        ),
        json!({"timestamp":clock.at(3_000),"type":"compacted","payload":{"replacement_history":[]}}),
        json!({"timestamp":clock.at(3_500),"type":"event_msg","payload":{"type":"task_complete","turn_id":parentless_turn(child_id, 1)}}),
        parentless_task_started(clock, child_id, 2, 4_000),
        parentless_turn_context(clock, child_id, 2, 4_100),
        codex_test_token_line(&clock.at(5_000), None, (50, 40, 3, 1), Some((50, 40, 3, 1))),
        codex_test_token_line(&clock.at(6_000), None, (80, 60, 5, 1), Some((30, 20, 2, 0))),
    ];
    renumber(&mut values);
    values
}

fn jsonl_body(values: &[Value]) -> String {
    values
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

/// Parses through the production file parser with a trusted state row that
/// declares the thread created, binds this rollout path and its complete
/// thread-history extent, and records no lineage at all.
fn parse_parentless_created_thread(
    name: &str,
    child_id: &str,
    clock: &ParentlessClock,
    body: &str,
    configure: impl FnOnce(&mut CodexTitleMetadata, &Path),
) -> ParsedJsonlFile {
    let root = temp_dir(name);
    let path = root.join(format!("rollout-{child_id}.jsonl"));
    fs::write(&path, body).expect("write parentless created-thread fixture");
    let mut metadata = parentless_metadata(&path, child_id, clock, body);
    configure(&mut metadata, &path);
    let mut file = File::open(&path).expect("open parentless fixture");
    let identity =
        opened_object_identity(SnapshotSource::Codex, &mut file).expect("identify fixture");
    let parsed = parse_opened_jsonl_file(
        file,
        &identity,
        &path,
        &clock.at(3_600_000),
        "fp".to_string(),
        SnapshotSource::Codex,
        Some(&metadata),
        None,
        None,
    )
    .expect("parse parentless created-thread fixture");
    let _ = fs::remove_dir_all(root);
    parsed
}

/// Trusted state row declaring the thread created, bound to `path`, with the
/// complete thread-history extent of `body` and no lineage at all.
fn parentless_metadata(
    path: &Path,
    child_id: &str,
    clock: &ParentlessClock,
    body: &str,
) -> CodexTitleMetadata {
    let next_ordinal = body
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter_map(|value| u64_at(&value, &["ordinal"]))
        .max()
        .map_or(0, |ordinal| ordinal + 1);
    let key = resolve_codex_identity(child_id);
    let mut metadata = CodexTitleMetadata::default();
    metadata.state_created_threads.insert(key.clone());
    metadata.state_threads.insert(
        key.clone(),
        CodexStateThread {
            tokens_used: 1,
            created_at: Some(clock.at(0)),
            rollout_path: Some(path.to_string_lossy().into_owned()),
            ..CodexStateThread::default()
        }
        .into(),
    );
    metadata.rollout_extents.insert(
        key,
        CodexRolloutExtent {
            next_byte_offset: fs::metadata(path).expect("stat fixture").len(),
            next_ordinal,
        },
    );
    metadata
}

fn assert_parentless_admitted(parsed: &ParsedJsonlFile, tokens: (u64, u64, u64, u64, u64)) {
    assert!(parsed.progress_complete(), "{parsed:#?}");
    assert_eq!(parsed.ownership_incomplete_file_count, 0);
    let item = parsed.snapshots.first().expect("parentless snapshot");
    assert_eq!(
        (
            item.input_tokens,
            item.cache_read_tokens,
            item.output_tokens,
            item.reasoning_output_tokens,
            item.request_count,
        ),
        tokens
    );
    let origin = item.origin.as_ref().expect("origin");
    // No lineage is invented for a thread without a trusted parent.
    assert_eq!(origin.parent_session_ref, None);
    assert_eq!(
        origin.thread_source.as_deref(),
        Some("agent_created_thread")
    );
}

fn assert_parentless_held(parsed: &ParsedJsonlFile, case: &str) {
    assert!(parsed.snapshots.is_empty(), "{case}: {parsed:#?}");
    assert_eq!(parsed.ownership_incomplete_file_count, 1, "{case}");
}

#[test]
fn codex_created_thread_parentless_admits_only_its_own_proven_history() {
    let clock = ParentlessClock::now();
    let values = parentless_created_thread_values(&clock, PARENTLESS_CHILD);
    let parsed = parse_parentless_created_thread(
        "codex-parentless-admit",
        PARENTLESS_CHILD,
        &clock,
        &jsonl_body(&values),
        |_, _| {},
    );
    assert_parentless_admitted(&parsed, (120, 100, 6, 2, 1));
    let item = &parsed.snapshots[0];
    assert_eq!(item.compaction_count, Some(1));
    assert!(
        item.session_account_evidence.is_some(),
        "native own creator"
    );

    // First-request equality ignores the parser-defaulted request count.
    let mut request_count_only = values.clone();
    request_count_only[3]["payload"]["info"]["total_token_usage"]["request_count"] = json!(5);
    // An all-zero context estimate before the first request is not a request.
    let mut zero_first = values.clone();
    zero_first.insert(
        3,
        codex_test_token_line(&clock.at(1_500), None, (0, 0, 0, 0), Some((0, 0, 0, 0))),
    );
    renumber(&mut zero_first);
    // An absent `trace_id` is the dominant real shape; a present one must be
    // well formed and is admitted the same way.
    let mut trace_id_present = values.clone();
    trace_id_present[1]["payload"]["trace_id"] = json!("0123456789abcdef0123456789abcdef");
    for (case, values) in [
        ("request-count", request_count_only),
        ("zero-first", zero_first),
        ("trace-id-present", trace_id_present),
    ] {
        let parsed = parse_parentless_created_thread(
            format!("codex-parentless-admit-{case}").as_str(),
            PARENTLESS_CHILD,
            &clock,
            &jsonl_body(&values),
            |_, _| {},
        );
        assert_parentless_admitted(&parsed, (120, 100, 6, 2, 1));
    }

    // A grown file, re-parsed in full, keeps the proof; a re-emitted header
    // does not.
    let mut grown = values.clone();
    grown.push(parentless_task_started(&clock, PARENTLESS_CHILD, 3, 7_000));
    grown.push(parentless_turn_context(&clock, PARENTLESS_CHILD, 3, 7_100));
    grown.push(codex_test_token_line(
        &clock.at(8_000),
        None,
        (90, 66, 7, 2),
        Some((10, 6, 2, 1)),
    ));
    renumber(&mut grown);
    let parsed = parse_parentless_created_thread(
        "codex-parentless-grown-file-reparse",
        PARENTLESS_CHILD,
        &clock,
        &jsonl_body(&grown),
        |_, _| {},
    );
    assert_parentless_admitted(&parsed, (200, 160, 11, 3, 3));
    let mut reheader = grown;
    let header = reheader[0].clone();
    reheader.push(header);
    renumber(&mut reheader);
    let parsed = parse_parentless_created_thread(
        "codex-parentless-grown-file-reheader",
        PARENTLESS_CHILD,
        &clock,
        &jsonl_body(&reheader),
        |_, _| {},
    );
    assert_parentless_held(&parsed, "appended header");
}

#[test]
fn codex_created_thread_parentless_lineage_marking_never_removes_a_parent() {
    let parent = "01a02589-5e24-7f10-8a93-a0c1968d8a3a";
    let child = "01a03e99-49cf-7460-9fd7-f7dbfd2f05e4";
    let grandchild = "01a03e9a-49cf-7460-9fd7-f7dbfd2f05e4";
    let seed = |codex_dir: &Path, message: Option<&str>, edges: Option<&[(&str, &str)]>| {
        fs::create_dir_all(codex_dir.join("sessions")).expect("create sessions");
        let database = Connection::open(codex_dir.join("state_5.sqlite")).expect("open state db");
        database
            .execute_batch(
                "CREATE TABLE threads (\
                        id TEXT NOT NULL, title TEXT, tokens_used INTEGER NOT NULL,\
                        thread_source TEXT, first_user_message TEXT\
                    );",
            )
            .expect("create threads");
        database
            .execute(
                "INSERT INTO threads VALUES (?1, 'Child', 0, 'agent_created_thread', ?2)",
                rusqlite::params![child, message],
            )
            .expect("seed child");
        if let Some(edges) = edges {
            database
                .execute_batch(
                    "CREATE TABLE thread_spawn_edges (\
                            parent_thread_id TEXT NOT NULL, child_thread_id TEXT NOT NULL\
                        );",
                )
                .expect("create edges");
            for (parent, child) in edges {
                database
                    .execute(
                        "INSERT INTO thread_spawn_edges VALUES (?1, ?2)",
                        rusqlite::params![parent, child],
                    )
                    .expect("seed edge");
            }
        }
    };

    // (i) Delegation text the strict parser refuses does not discard a valid
    // edge from the same database.
    let home = temp_dir("codex-parentless-marking-same-db");
    let codex_dir = home.join(".codex");
    seed(
        &codex_dir,
        Some("Context first <CODEX_DELEGATION> malformed"),
        Some(&[(parent, child)]),
    );
    let metadata =
        CodexTitleMetadata::load_from_roots(std::slice::from_ref(&codex_dir.join("sessions")));
    assert_eq!(
        metadata
            .family_position(child)
            .map(|(parent, _, _)| parent)
            .as_deref(),
        Some(parent)
    );
    assert!(!metadata.spawn_parent_conflicts.contains(child));
    let _ = fs::remove_dir_all(home);

    // (ii) A home without an edge table never removes a parent recorded by
    // another home, whichever home loads first.
    for (edgeless, with_edge) in [("a-home", "b-home"), ("b-home", "a-home")] {
        let home = temp_dir("codex-parentless-marking-two-homes");
        seed(
            &home.join(edgeless).join(".codex"),
            Some("plain prompt"),
            None,
        );
        seed(
            &home.join(with_edge).join(".codex"),
            Some("plain prompt"),
            Some(&[(parent, child), (child, grandchild)]),
        );
        let roots = [
            home.join("a-home/.codex/sessions"),
            home.join("b-home/.codex/sessions"),
        ];
        let metadata = CodexTitleMetadata::load_from_roots(&roots);
        assert_eq!(
            metadata
                .family_position(child)
                .map(|(parent, _, _)| parent)
                .as_deref(),
            Some(parent),
            "{edgeless}"
        );
        assert_eq!(
            metadata
                .family_position(grandchild)
                .map(|(_, root, depth)| (root, depth)),
            Some((parent.to_string(), 2)),
            "{edgeless}"
        );
        assert!(
            !metadata.spawn_parent_conflicts.contains(child),
            "{edgeless}"
        );
        let _ = fs::remove_dir_all(home);
    }

    // A marked parentless id keeps its descendants' lineage, and broken or
    // unknown lineage marks only the created thread itself.
    let descendant = [(child, grandchild)];
    let self_edge = [(child, child), (child, grandchild)];
    let empty_parent = [("", child), (child, grandchild)];
    type Edges<'a> = &'a [(&'a str, &'a str)];
    let cases: [(&str, Option<&str>, Option<Edges<'_>>); 4] = [
        ("no-edge-table", Some("plain prompt"), None),
        ("null-message", None, Some(&descendant)),
        ("self-edge", Some("plain prompt"), Some(&self_edge)),
        (
            "empty-parent-edge",
            Some("plain prompt"),
            Some(&empty_parent),
        ),
    ];
    for (case, message, edges) in cases {
        let home = temp_dir("codex-parentless-marking-descendants");
        let codex_dir = home.join(".codex");
        seed(&codex_dir, message, edges);
        let metadata =
            CodexTitleMetadata::load_from_roots(std::slice::from_ref(&codex_dir.join("sessions")));
        assert!(metadata.spawn_parent_conflicts.contains(child), "{case}");
        if edges.is_some() {
            assert_eq!(
                metadata.family_position(grandchild),
                Some((child.to_string(), child.to_string(), 1)),
                "{case}"
            );
        }
        let _ = fs::remove_dir_all(home);
    }

    // An edge whose ancestor chain cannot be resolved changes the sidecar
    // fingerprint, so an indexed parentless rollout is reselected.
    let mut unresolved = CodexTitleMetadata::default();
    unresolved.state_created_threads.insert(child.to_string());
    let without_edge = unresolved.session_sidecar_fingerprint(child);
    unresolved
        .spawn_parents
        .insert(child.to_string(), parent.to_string());
    unresolved
        .spawn_parents
        .insert(parent.to_string(), grandchild.to_string());
    unresolved.spawn_parent_conflicts.insert(parent.to_string());
    assert_eq!(unresolved.family_position(child), None);
    assert_ne!(unresolved.session_sidecar_fingerprint(child), without_edge);

    // An ordinary session never takes the parentless path, so the same
    // unresolved edge leaves its fingerprint unchanged.
    let mut ordinary = CodexTitleMetadata::default();
    let ordinary_without_edge = ordinary.session_sidecar_fingerprint(child);
    ordinary
        .spawn_parents
        .insert(child.to_string(), parent.to_string());
    ordinary
        .spawn_parents
        .insert(parent.to_string(), grandchild.to_string());
    ordinary.spawn_parent_conflicts.insert(parent.to_string());
    assert_eq!(
        ordinary.session_sidecar_fingerprint(child),
        ordinary_without_edge
    );
}

#[test]
fn codex_created_thread_parentless_production_lineage_controls() {
    let home = temp_dir("codex-parentless-production");
    let codex_dir = home.join(".codex");
    let sessions_dir = codex_dir.join("sessions");
    fs::create_dir_all(&sessions_dir).expect("create sessions");
    let clock = ParentlessClock::now();
    // Keep birth-time proof real while the owning header predates the test epoch.

    let parent = "01a02589-5e24-7f10-8a93-a0c1968d8a3a";
    let admitted = "01a04e11-49cf-7460-9fd7-f7dbfd2f05e4";
    let wrapped = "01a04e12-49cf-7460-9fd7-f7dbfd2f05e4";
    let unknown = "01a04e13-49cf-7460-9fd7-f7dbfd2f05e4";
    let ordinary = "01a04e14-49cf-7460-9fd7-f7dbfd2f05e4";
    let state = Connection::open(codex_dir.join("state_5.sqlite")).expect("open state db");
    state
        .execute_batch(
            "CREATE TABLE threads (\
                    id TEXT NOT NULL, title TEXT, tokens_used INTEGER NOT NULL,\
                    thread_source TEXT, first_user_message TEXT, created_at_ms INTEGER,\
                    rollout_path TEXT\
                );\
                CREATE TABLE thread_spawn_edges (\
                    parent_thread_id TEXT NOT NULL, child_thread_id TEXT NOT NULL\
                );",
        )
        .expect("create state schema");
    let history =
        Connection::open(codex_dir.join("thread_history_1.sqlite")).expect("open history db");
    history
        .execute_batch(
            "CREATE TABLE thread_history_projection_state (\
                    thread_id TEXT NOT NULL, next_rollout_byte_offset INTEGER NOT NULL,\
                    next_rollout_ordinal INTEGER NOT NULL\
                );",
        )
        .expect("create history schema");
    let write = |id: &str, values: &[Value], source: &str, message: Option<&str>| {
        let path = sessions_dir.join(format!("rollout-{id}.jsonl"));
        fs::write(&path, jsonl_body(values)).expect("write rollout");
        state
            .execute(
                "INSERT INTO threads VALUES (?1, 'Thread', 1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    id,
                    source,
                    message,
                    clock.base_ms,
                    path.to_string_lossy().into_owned()
                ],
            )
            .expect("seed thread row");
        history
            .execute(
                "INSERT INTO thread_history_projection_state VALUES (?1, ?2, ?3)",
                rusqlite::params![
                    id,
                    i64::try_from(fs::metadata(&path).expect("stat").len()).expect("len"),
                    i64::try_from(values.len()).expect("ordinals")
                ],
            )
            .expect("seed extent");
    };
    for (id, message) in [
        (admitted, Some("Build the weekly report")),
        (
            wrapped,
            Some("Note: <Codex_Delegation> header was rewritten"),
        ),
        (unknown, None),
    ] {
        // The parented path still requires a well-formed `trace_id`; the
        // later parent edge below re-derives this thread through it.
        let mut values = parentless_created_thread_values(&clock, id);
        values[1]["payload"]["trace_id"] = json!("0123456789abcdef0123456789abcdef");
        write(id, &values, "agent_created_thread", message);
    }
    let mut ordinary_values = parentless_created_thread_values(&clock, ordinary);
    ordinary_values[0]["payload"]["thread_source"] = json!("user");
    write(ordinary, &ordinary_values, "user", Some("plain prompt"));

    let scan = |label: &str| {
        let mut index = ScanIndex::default();
        let scan = scan_source_roots(
            SnapshotSource::Codex,
            std::slice::from_ref(&sessions_dir),
            &mut index,
            &clock.at(3_600_000),
            BACKFILL_WINDOW_DAYS,
        )
        .unwrap_or_else(|error| panic!("{label}: {error:#}"));
        (scan, index)
    };
    let item = |scan: &SourceScanResult, id: &str| {
        scan.snapshots
            .iter()
            .find(|item| item.source_session_id == id)
            .cloned()
    };

    let (first, _) = scan("first");
    let admitted_item = item(&first, admitted).expect("parentless snapshot");
    assert_eq!(
        (admitted_item.input_tokens, admitted_item.request_count),
        (120, 1)
    );
    assert_eq!(
        admitted_item
            .origin
            .as_ref()
            .and_then(|origin| origin.parent_session_ref.clone()),
        None
    );
    assert!(item(&first, ordinary).is_some());
    for held in [wrapped, unknown] {
        assert!(item(&first, held).is_none(), "{held}");
    }
    assert_eq!(first.ownership_incomplete_file_count, 2);

    // A parent recorded later re-derives the same usage under real lineage.
    state
        .execute(
            "INSERT INTO thread_spawn_edges VALUES (?1, ?2)",
            rusqlite::params![parent, admitted],
        )
        .expect("record later parent");
    let (second, _) = scan("parent-arrives");
    let parented = item(&second, admitted).expect("parented snapshot");
    assert_eq!(
        (parented.input_tokens, parented.request_count),
        (admitted_item.input_tokens, admitted_item.request_count)
    );
    let origin = parented.origin.as_ref().expect("origin");
    assert_eq!(origin.parent_session_ref.as_deref(), Some(parent));
    assert_eq!(origin.thread_source.as_deref(), Some("subagent"));

    // Without an edge table, absence of an edge is unknown: created threads
    // hold while the ordinary thread in the same database is unaffected.
    state
        .execute_batch("DROP TABLE thread_spawn_edges;")
        .expect("drop edge table");
    let (third, _) = scan("edge-table-missing");
    assert!(item(&third, admitted).is_none());
    assert!(item(&third, ordinary).is_some());
    drop(state);
    drop(history);
    let _ = fs::remove_dir_all(home);
}

#[test]
fn codex_created_thread_parentless_segments_stay_held_until_joined_proof() {
    let clock = ParentlessClock::now();
    let values = parentless_created_thread_values(&clock, PARENTLESS_CHILD);
    for (case, second_member) in [
        ("continuation", values[6..].to_vec()),
        ("complete-copy", values.clone()),
    ] {
        let home = temp_dir("codex-parentless-segments");
        let sessions_dir = home.join(".codex").join("sessions");
        fs::create_dir_all(&sessions_dir).expect("create sessions");
        let first = sessions_dir.join(format!("rollout-{PARENTLESS_CHILD}.jsonl"));
        let segment = sessions_dir.join("rollout-01a04e1f-49cf-7460-9fd7-f7dbfd2f05e4.jsonl");
        let mut continuation = vec![values[0].clone()];
        continuation.extend(second_member);
        fs::write(&first, jsonl_body(&values[..6])).expect("write first segment");
        // The first segment alone satisfies every parentless conjunct.
        let state = Connection::open(home.join(".codex/state_5.sqlite")).expect("state db");
        state
            .execute_batch(
                "CREATE TABLE threads (\
                        id TEXT NOT NULL, title TEXT, tokens_used INTEGER NOT NULL,\
                        thread_source TEXT, first_user_message TEXT, created_at_ms INTEGER,\
                        rollout_path TEXT\
                    );\
                    CREATE TABLE thread_spawn_edges (\
                        parent_thread_id TEXT NOT NULL, child_thread_id TEXT NOT NULL\
                    );",
            )
            .expect("create state schema");
        state
            .execute(
                "INSERT INTO threads VALUES (?1, 'Thread', 1, 'agent_created_thread', 'Plan', ?2, ?3)",
                rusqlite::params![
                    PARENTLESS_CHILD,
                    clock.base_ms,
                    first.to_string_lossy().into_owned()
                ],
            )
            .expect("seed state row");
        let history =
            Connection::open(home.join(".codex/thread_history_1.sqlite")).expect("history db");
        history
            .execute_batch(
                "CREATE TABLE thread_history_projection_state (\
                        thread_id TEXT NOT NULL, next_rollout_byte_offset INTEGER NOT NULL,\
                        next_rollout_ordinal INTEGER NOT NULL\
                    );",
            )
            .expect("create history schema");
        history
            .execute(
                "INSERT INTO thread_history_projection_state VALUES (?1, ?2, 6)",
                rusqlite::params![
                    PARENTLESS_CHILD,
                    i64::try_from(fs::metadata(&first).expect("stat").len()).expect("len")
                ],
            )
            .expect("seed extent");
        drop(state);
        drop(history);
        fs::write(
            &segment,
            jsonl_body(if case == "complete-copy" {
                &values[..6]
            } else {
                &continuation
            }),
        )
        .expect("write second segment");
        let mut index = ScanIndex::default();
        let scan = scan_source_roots(
            SnapshotSource::Codex,
            std::slice::from_ref(&sessions_dir),
            &mut index,
            &clock.at(3_600_000),
            BACKFILL_WINDOW_DAYS,
        )
        .expect("scan segmented parentless thread");
        assert!(
            scan.snapshots
                .iter()
                .all(|item| item.source_session_id != PARENTLESS_CHILD),
            "{case}: {scan:#?}"
        );
        // The join refuses the ordinal-bearing group and holds both members.
        assert_eq!(scan.ownership_incomplete_file_count, 2, "{case}: {scan:#?}");
        let _ = fs::remove_dir_all(home);
    }
}

#[test]
fn codex_ordinary_resume_ignores_generic_edge_and_unrelated_created_state_row() {
    let root = temp_dir("codex-ordinary-resume-unrelated-created-state");
    let ordinary_id = "01a03e9c-49cf-7460-9fd7-f7dbfd2f05e4";
    let parent_id = "01a02589-5e24-7f10-8a93-a0c1968d8a3a";
    let unrelated_created_id = "01a03e9d-49cf-7460-9fd7-f7dbfd2f05e4";
    let path = root.join(format!("rollout-{ordinary_id}.jsonl"));
    let values = [
        json!({"timestamp":"2026-08-02T08:20:00Z","type":"session_meta","payload":{"id":ordinary_id,"forked_from_id":parent_id,"thread_source":"user","history_mode":"paginated","history_base":{"cursor":"provider"},"source":"cli"}}),
        json!({"timestamp":"2026-08-02T08:20:01Z","type":"turn_context","payload":{"turn_id":"ordinary-turn","model":"gpt-5.6-sol"}}),
        codex_test_token_line(
            "2026-08-02T08:20:02Z",
            None,
            (12, 8, 2, 1),
            Some((12, 8, 2, 1)),
        ),
    ];
    fs::write(
        &path,
        values
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n")
            + "\n",
    )
    .expect("write ordinary resume fixture");

    let mut metadata = CodexTitleMetadata::default();
    metadata
        .spawn_parents
        .insert(ordinary_id.to_string(), parent_id.to_string());
    metadata
        .state_created_threads
        .insert(unrelated_created_id.to_string());
    assert_eq!(
        metadata
            .family_position(ordinary_id)
            .map(|(parent, _, _)| parent),
        Some(parent_id.to_string())
    );
    assert!(!metadata.state_created_threads.contains(ordinary_id));

    let parsed = parse_codex_test_with_metadata(&path, &metadata);
    assert!(parsed.progress_complete(), "{parsed:#?}");
    assert_eq!(parsed.snapshots.len(), 1);
    assert_eq!(parsed.snapshots[0].source_session_id, ordinary_id);
    assert_eq!(parsed.snapshots[0].input_tokens, 12);
    assert!(parsed.snapshots[0].context_curve.is_none());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn codex_same_id_resume_conserves_usage() {
    let same_id = write_codex_test_values(
        "codex-same-id-resume",
        &[
            json!({"timestamp":"2026-08-02T09:00:00Z","type":"session_meta","payload":{"id":"same-id-resume","thread_source":"user"}}),
            codex_test_token_line(
                "2026-08-02T09:00:01Z",
                None,
                (40, 30, 5, 1),
                Some((40, 30, 5, 1)),
            ),
            codex_test_token_line(
                "2026-08-02T09:10:01Z",
                None,
                (20, 15, 3, 1),
                Some((20, 15, 3, 1)),
            ),
        ],
    );
    let same_id_item = parse_codex_jsonl_file(&same_id, "2026-08-02T09:11:00Z", "fp".to_string())
        .expect("parse same-id resume")
        .remove(0);
    assert_eq!(
        (
            same_id_item.input_tokens,
            same_id_item.output_tokens,
            same_id_item.request_count
        ),
        (60, 8, 2)
    );
    let _ = fs::remove_file(same_id);
}

/// [regress] Unfunded archive inventory finishes within a bounded number
/// of steps even with power allowed, preserving the plain fork child's
/// exact body and complete parent census through paged restart. Fresh
/// unfunded censuses sample zero archive bytes, even with a saved header.
#[test]
fn codex_archive_inventory_preserves_plain_usage_through_paged_restart() {
    let _lock = codex_compressed_input::tests::DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let root = temp_dir("codex-archive-paged");
    let child_id = "019fc428-0000-7000-8000-000000000001";
    let parent_id = "019fc428-0000-7000-8000-000000000002";
    let parent_turn = json!({"timestamp":"2026-08-02T08:00:01Z","type":"turn_context","payload":{"turn_id":"paged-parent-turn","model":"gpt-5.6-sol"}});
    let parent_usage = codex_test_token_line(
        "2026-08-02T08:00:02Z",
        None,
        (100, 80, 10, 2),
        Some((100, 80, 10, 2)),
    );
    let parent_later_turn = json!({"timestamp":"2026-08-02T08:30:01Z","type":"turn_context","payload":{"turn_id":"paged-parent-later","model":"gpt-5.6-sol"}});
    let parent_later_usage = codex_test_token_line(
        "2026-08-02T08:30:02Z",
        None,
        (150, 115, 18, 3),
        Some((50, 35, 8, 1)),
    );
    fs::write(
        root.join(format!(
            "rollout-2026-08-02T08-00-00-{child_id}.jsonl"
        )),
        [
            json!({"timestamp":"2026-08-02T08:20:00Z","type":"session_meta","payload":{"id":child_id,"forked_from_id":parent_id,"thread_source":"user"}}),
            parent_turn.clone(),
            parent_usage.clone(),
            json!({"timestamp":"2026-08-02T08:20:01Z","type":"turn_context","payload":{"turn_id":"paged-child-turn","model":"gpt-5.6-sol"}}),
            codex_test_token_line("2026-08-02T08:20:02Z",None,(125,98,14,3),Some((25,18,4,1))),
        ]
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
            + "\n",
    )
    .expect("write paged child");
    fs::write(
        root.join(format!(
            "rollout-2026-08-02T08-10-00-{parent_id}.jsonl"
        )),
        [
            json!({"timestamp":"2026-08-02T08:00:00Z","type":"session_meta","payload":{"id":parent_id,"thread_source":"user"}}),
            parent_turn,
            parent_usage,
            parent_later_turn,
            parent_later_usage,
        ]
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
            + "\n",
    )
    .expect("write paged parent");

    let mut control = None;
    for with_archive in [false, true] {
        if with_archive {
            let archive = root.join("zz-held.jsonl.zst");
            let header = json!({"timestamp":"2026-08-02T08:00:00Z", "type":"session_meta", "payload":{"id":"independent-compressed-session"}});
            let usage = codex_test_token_line(
                "2026-08-02T08:00:02Z",
                None,
                (100, 80, 10, 2),
                Some((100, 80, 10, 2)),
            );
            let bytes = format!("{header}\n{usage}\n");
            fs::write(
                &archive,
                zstd::stream::encode_all(bytes.as_bytes(), 1).unwrap(),
            )
            .unwrap();
        }
        let checkpoint = root.join("scan-index.json");
        if checkpoint.exists() {
            state_v2::erase_published(&checkpoint);
        }
        let mut index = ScanIndex::default();
        let mut child_snapshot = None;
        for cycle in 0..8 {
            let mut state = OwnedSourceScan::new(
                SnapshotSource::Codex,
                std::slice::from_ref(&root),
                std::mem::take(&mut index),
                &format!("2026-08-02T09:{cycle:02}:00Z"),
                BACKFILL_WINDOW_DAYS,
                1,
                None,
                &[],
                false,
            );
            state = state.with_sampled_acquisition(
                Arc::new(sampled_scan::SharedCache::default()),
                crate::transcript_acquisition::Scope("paged-encoding-fixture".into()),
            );
            let mut completed = None;
            for _ in 0..256 {
                // Reproduce the permitting macOS gate on every platform;
                // no cache or reservation-save owner exists on this route.
                match state.step(None) {
                    OwnedSourceScanStep::Pending(next) => state = next,
                    OwnedSourceScanStep::Complete {
                        index: next, scan, ..
                    } => {
                        index = next;
                        completed = Some(scan);
                        break;
                    }
                }
            }
            let mut scan = completed.expect("paged archive scan makes bounded progress");
            child_snapshot = scan
                .snapshots
                .iter()
                .find(|snapshot| snapshot.source_session_id == child_id)
                .cloned();
            finalize_scan_after_policy(SnapshotSource::Codex, &mut scan, &mut index);
            index
                .save_fixture_for_source(&checkpoint, SnapshotSource::Codex)
                .expect("persist paged scan");
            index = ScanIndex::load(&checkpoint).expect("reload paged scan");
            if child_snapshot.is_some() {
                break;
            }
        }
        let child = child_snapshot.expect("paged child converges");
        // Two available usage events: the copied prefix and the child's suffix.
        assert_eq!(
            (child.input_tokens, child.output_tokens, child.request_count),
            (125, 14, 2)
        );
        let body = snapshot_upload_body_witness(&child);
        if let Some(expected) = control.as_ref() {
            assert_eq!(
                &body, expected,
                "held archive must not alter plain child body"
            );
        } else {
            control = Some(body);
        }
    }
    // Isolate physical archive samples from the plain parent/child reads.
    let archive_root = root.join("unfunded");
    fs::create_dir(&archive_root).unwrap();
    let archive = archive_root.join("unfunded.jsonl.zst");
    let header = json!({"timestamp":"2026-08-02T08:00:00Z","type":"session_meta","payload":{"id":"unfunded-session","thread_source":"user"}}).to_string() + "\n";
    let mut bytes = zstd::stream::encode_all(header.as_bytes(), 1).unwrap();
    bytes.resize(8192, 0); // Both physical identity sample windows exist.
    fs::write(&archive, bytes).unwrap();
    let samples = || START_IDENTITY_SAMPLE_FOR_TEST.with(std::cell::Cell::get);
    let before = samples();
    opened_object_identity_and_stat_retained(
        SnapshotSource::Codex,
        &mut File::open(&archive).unwrap(),
        None,
        false,
        true,
    )
    .unwrap();
    assert_eq!(
        samples().1 - before.1,
        8192,
        "physical-read seam observes head and tail"
    );
    fs::write(
        &archive,
        zstd::stream::encode_all(header.as_bytes(), 1).unwrap(),
    )
    .unwrap();
    for retired_header in [false, true] {
        let checkpoint = root.join(format!("ordinary-index-{retired_header}.json"));
        let mut legacy = serde_json::to_value(ScanIndex::default()).unwrap();
        if retired_header {
            legacy["archives"] = json!({local_index_key(&archive): {"owner":"unfunded-session", "disposition":{"Held":{"cause":"CompressedAdmissionRefused", "quiet":false}}, "work":{"header":{"owner":"unfunded-session"},"attempts":1}}});
        }
        e2_pipeline_scan_fixture::bind_source_for_test(&checkpoint, SnapshotSource::Codex);
        let seed = serde_json::from_value(legacy).unwrap();
        let index = e2_pipeline_scan_fixture::seed_index_for_test(&seed, &checkpoint);
        assert!(index.decode_holds.is_empty());
        assert!(serde_json::to_value(&index)
            .unwrap()
            .get("archives")
            .is_none());
        let mut state = OwnedSourceScan::new(
            SnapshotSource::Codex,
            std::slice::from_ref(&archive_root),
            index,
            "2026-08-02T10:00:00Z",
            BACKFILL_WINDOW_DAYS,
            10,
            None,
            &[],
            false,
        )
        .with_sampled_acquisition(
            Arc::new(sampled_scan::SharedCache::default()),
            crate::transcript_acquisition::Scope("ordinary-encoding-fixture".into()),
        );
        let mut completed = None;
        for _ in 0..1024 {
            match state.step(None) {
                OwnedSourceScanStep::Pending(next) => state = next,
                OwnedSourceScanStep::Complete {
                    mut index,
                    mut scan,
                    ..
                } => {
                    assert!(scan.snapshots.is_empty(), "header-only input has no money");
                    assert!(index.accepted_snapshot_fingerprints.is_empty());
                    finalize_scan_after_policy(SnapshotSource::Codex, &mut scan, &mut index);
                    index
                        .save_fixture_for_source(&checkpoint, SnapshotSource::Codex)
                        .unwrap();
                    completed = Some(index);
                    break;
                }
            }
        }
        assert!(
            completed.is_some(),
            "ordinary encoded input makes bounded progress"
        );
    }
    let _ = fs::remove_dir_all(root);
}

#[test]
fn codex_north_star_sized_legacy_prefix_emits_only_child_responses() {
    const INHERITED_TURNS: u64 = 15_359;
    const OWN_TURNS: u64 = 156;
    const OWN_INPUT: u64 = 20_681_755;
    const OWN_CACHED: u64 = 20_253_696;
    const OWN_OUTPUT: u64 = 36_892;
    const OWN_REASONING: u64 = 13_359;

    let mut values = Vec::with_capacity((INHERITED_TURNS + OWN_TURNS + 2) as usize);
    values.push(json!({"timestamp":"2026-08-02T09:00:00Z","type":"session_meta","payload":{"id":"sanitized-north-star-child","forked_from_id":"sanitized-root","thread_source":"subagent","source":{"subagent":{"thread_spawn":{"parent_thread_id":"sanitized-root"}}}}}));
    let mut total = (0, 0, 0, 0);
    for _ in 0..INHERITED_TURNS {
        total.0 += 1_000;
        total.1 += 900;
        total.2 += 100;
        total.3 += 10;
        values.push(codex_test_token_line(
            "2026-08-02T09:00:01Z",
            None,
            total,
            Some((1_000, 900, 100, 10)),
        ));
    }
    values.push(json!({"timestamp":"2026-08-02T09:01:00Z","type":"inter_agent_communication_metadata","payload":{"trigger_turn":true}}));
    for turn in 0..OWN_TURNS {
        let remaining = OWN_TURNS - turn;
        let delta = (
            (OWN_INPUT - (total.0 - INHERITED_TURNS * 1_000)) / remaining,
            (OWN_CACHED - (total.1 - INHERITED_TURNS * 900)) / remaining,
            (OWN_OUTPUT - (total.2 - INHERITED_TURNS * 100)) / remaining,
            (OWN_REASONING - (total.3 - INHERITED_TURNS * 10)) / remaining,
        );
        total.0 += delta.0;
        total.1 += delta.1;
        total.2 += delta.2;
        total.3 += delta.3;
        values.push(codex_test_token_line(
            "2026-08-02T09:01:01Z",
            None,
            total,
            Some(delta),
        ));
    }
    let path = write_codex_test_values("codex-north-star-sized-exclusive", &values);
    let item = parse_codex_jsonl_file(&path, "2026-08-02T09:02:00Z", "fp".to_string())
        .expect("parse North Star-sized fixture")
        .remove(0);
    assert_eq!(
        (
            item.input_tokens,
            item.cache_read_tokens,
            item.output_tokens,
            item.reasoning_output_tokens,
            item.request_count
        ),
        (OWN_INPUT, OWN_CACHED, OWN_OUTPUT, OWN_REASONING, OWN_TURNS)
    );
    let _ = fs::remove_file(path);
}

#[test]
fn codex_cumulative_split_across_plan_window_rollover_buckets_correctly() {
    // Regression: a single Codex session that crosses a `secondary.resets_at`
    // day-boundary must not double-count the cumulative. Cumulative
    // 100/40 → 130/55 is monotonic, so no session restart; the delta is
    // 30/15. In v6 the two deltas land in two hour buckets (23:00 and
    // 00:00) under the same RowKey (plan_window_bucket is stripped, so
    // the row identity collapses). Top-level totals: 130/55.
    let path = temp_file("codex-rollover");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-05-31T23:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"codex-rollover-session\"}}\n",
            "{\"timestamp\":\"2026-05-31T23:30:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":100,\"output_tokens\":40,\"request_count\":1},\"model\":\"gpt-5.5\"},\"rate_limits\":{\"plan_type\":\"pro\",\"secondary\":{\"resets_at\":1780123199}}}}\n",
            "{\"timestamp\":\"2026-06-01T00:30:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":130,\"output_tokens\":55,\"request_count\":2},\"model\":\"gpt-5.5\"},\"rate_limits\":{\"plan_type\":\"pro\",\"secondary\":{\"resets_at\":1780209599}}}}\n"
        ),
    )
    .expect("write fixture");

    let items = parse_codex_jsonl_file(
        &path,
        "2026-06-01T00:35:00Z",
        "rollover-fingerprint".to_string(),
    )
    .expect("parse");
    assert_eq!(items.len(), 1);
    let item = &items[0];
    // Top-level totals match the latest cumulative.
    assert_eq!(item.input_tokens, 130);
    assert_eq!(item.output_tokens, 55);
    // Two hour buckets, each with the right per-hour delta.
    assert_eq!(item.usage_buckets.len(), 2);
    let pre = item
        .usage_buckets
        .iter()
        .find(|b| b.bucket_start == "2026-05-31T23:00:00Z")
        .expect("pre-rollover bucket");
    let post = item
        .usage_buckets
        .iter()
        .find(|b| b.bucket_start == "2026-06-01T00:00:00Z")
        .expect("post-rollover bucket");
    assert_eq!(pre.model_usage[0].input_tokens, 100);
    assert_eq!(pre.model_usage[0].output_tokens, 40);
    assert_eq!(
        post.model_usage[0].input_tokens, 30,
        "post-rollover gets only the delta"
    );
    assert_eq!(post.model_usage[0].output_tokens, 15);

    let _ = fs::remove_file(path);
}

#[test]
fn codex_cumulative_restart_keeps_prior_epoch_and_adds_restarted_epoch() {
    let path = temp_file("codex-cumulative-restart");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-05-31T23:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"codex-restart-session\"}}\n",
            "{\"timestamp\":\"2026-05-31T23:30:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":100,\"output_tokens\":40,\"request_count\":2},\"model\":\"gpt-5.5\"}}}\n",
            "{\"timestamp\":\"2026-06-01T00:30:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":20,\"output_tokens\":8,\"request_count\":1},\"model\":\"gpt-5.5\"}}}\n"
        ),
    )
    .expect("write fixture");

    let items = parse_codex_jsonl_file(
        &path,
        "2026-06-01T00:35:00Z",
        "restart-fingerprint".to_string(),
    )
    .expect("parse");
    assert_eq!(items.len(), 1);
    let item = &items[0];
    assert_eq!(item.input_tokens, 120);
    assert_eq!(item.output_tokens, 48);
    assert_eq!(item.request_count, 3);
    assert_eq!(item.usage_buckets.len(), 2);
    let request = SnapshotBatchRequest {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        source: SnapshotSource::Codex.api_slug().to_string(),
        machine_id: "otm_test".to_string(),
        collector_version: Some(collector_version()),
        snapshots: items,
        upload_policy: SnapshotUploadPolicy::default(),
        client_report: crate::client_report::ClientReport::empty(),
    };
    validate_snapshot_batch_request(&request)
        .expect("additive cumulative epochs and buckets remain preflight-consistent");

    let _ = fs::remove_file(path);
}

#[test]
fn codex_last_usage_remains_exact_across_cumulative_reset() {
    let path = write_codex_test_values(
        "codex-last-usage-reset",
        &[
            json!({"timestamp":"2026-06-01T01:00:00Z","type":"session_meta","payload":{"id":"codex-last-reset"}}),
            codex_test_token_line(
                "2026-06-01T01:01:00Z",
                None,
                (100, 80, 40, 10),
                Some((100, 80, 40, 10)),
            ),
            codex_test_token_line(
                "2026-06-01T02:01:00Z",
                None,
                (20, 8, 8, 2),
                Some((20, 8, 8, 2)),
            ),
        ],
    );
    let item = parse_codex_jsonl_file(&path, "2026-06-01T02:05:00Z", "fp".to_string())
        .expect("parse reset")
        .remove(0);
    assert_eq!(
        (
            item.input_tokens,
            item.cache_read_tokens,
            item.output_tokens,
            item.reasoning_output_tokens,
            item.request_count,
        ),
        (120, 88, 48, 12, 2)
    );
    assert_eq!(item.usage_buckets.len(), 2);
    let _ = fs::remove_file(path);
}

#[test]
fn codex_exact_usage_event_dedup_does_not_drop_equal_total_restart() {
    let first = codex_test_token_line(
        "2026-06-01T03:01:00Z",
        None,
        (100, 80, 40, 10),
        Some((100, 80, 40, 10)),
    );
    let equal_total_after_restart = codex_test_token_line(
        "2026-06-01T04:01:00Z",
        None,
        (100, 80, 40, 10),
        Some((100, 80, 40, 10)),
    );
    let path = write_codex_test_values(
        "codex-equal-total-restart",
        &[
            json!({"timestamp":"2026-06-01T03:00:00Z","type":"session_meta","payload":{"id":"codex-equal-total-restart"}}),
            first.clone(),
            first,                     // exact repeated physical checkpoint: one occurrence
            equal_total_after_restart, // new event identity: new occurrence
        ],
    );
    let item = parse_codex_jsonl_file(&path, "2026-06-01T04:05:00Z", "fp".to_string())
        .expect("parse equal-total restart")
        .remove(0);
    assert_eq!(
        (
            item.input_tokens,
            item.cache_read_tokens,
            item.output_tokens,
            item.reasoning_output_tokens,
            item.request_count,
        ),
        (200, 160, 80, 20, 2)
    );
    assert_eq!(item.usage_buckets.len(), 2);
    let _ = fs::remove_file(path);
}

#[test]
fn codex_fractional_timestamps_keep_chronological_lifecycle_and_bucket_extrema() {
    let item = parse_one_codex_jsonl(
        "codex-fractional-timestamp-order",
        concat!(
            "{\"timestamp\":\"2026-05-31T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"codex-fractional-session\"}}\n",
            "{\"timestamp\":\"2026-05-31T10:00:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":10,\"output_tokens\":4,\"request_count\":1},\"model\":\"gpt-5.5\"}}}\n",
            "{\"timestamp\":\"2026-05-31T10:00:00.900Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":20,\"output_tokens\":8,\"request_count\":2},\"model\":\"gpt-5.5\"}}}\n"
        ),
        "2026-05-31T10:01:00Z",
        "fractional-fingerprint".to_string(),
    );
    assert_eq!(
        item.source_started_at.as_deref(),
        Some("2026-05-31T10:00:00Z")
    );
    assert_eq!(
        item.source_last_activity_at.as_deref(),
        Some("2026-05-31T10:00:00.900Z")
    );
    let bucket = &item.usage_buckets[0];
    let first = OffsetDateTime::parse(
        bucket.first_activity_at.as_deref().expect("first activity"),
        &Rfc3339,
    )
    .expect("parse first activity");
    let last = OffsetDateTime::parse(
        bucket.last_activity_at.as_deref().expect("last activity"),
        &Rfc3339,
    )
    .expect("parse last activity");
    assert!(first < last);
}

#[test]
fn pi_unlabeled_turn_lands_in_distinct_row_from_labeled_turn() {
    // Regression: a Pi turn that omits gatewayProvider must NOT inherit
    // the gateway_provider key from a prior labeled turn into its row
    // identity. The unlabeled turn becomes a row with gateway_provider=None
    // rather than mis-attributing to anthropic. Pi message_end events
    // don't update current_selector, so each line's gateway is line-local.
    let path = temp_file("pi-partition-isolation");
    fs::write(
        &path,
        concat!(
            "{\"type\":\"session\",\"timestamp\":\"2026-05-20T09:00:00Z\",\"sessionId\":\"pi-iso\",\"cwd\":\"/work\"}\n",
            "{\"type\":\"message_end\",\"timestamp\":1747731600000,\"gatewayProvider\":\"anthropic\",\"modelProvider\":\"anthropic\",\"message\":{\"model\":\"claude-opus-4-7\",\"usage\":{\"input\":10,\"output\":5}}}\n",
            "{\"type\":\"message_end\",\"timestamp\":1747731660000,\"message\":{\"model\":\"claude-opus-4-7\",\"usage\":{\"input\":7,\"output\":3}}}\n"
        ),
    )
    .expect("write fixture");

    let items = parse_pi_jsonl_file(&path, "2026-05-20T09:05:00Z", "iso-fingerprint".to_string())
        .expect("parse");
    assert_eq!(items.len(), 1);
    let item = &items[0];
    assert_eq!(item.model_usage.len(), 2);
    let labeled = item
        .model_usage
        .iter()
        .find(|row| row.gateway_provider.as_deref() == Some("anthropic"))
        .expect("anthropic row");
    let unlabeled = item
        .model_usage
        .iter()
        .find(|row| row.gateway_provider.is_none())
        .expect("unlabeled row");
    assert_eq!(labeled.input_tokens, 10);
    assert_eq!(labeled.output_tokens, 5);
    assert_eq!(unlabeled.input_tokens, 7);
    assert_eq!(unlabeled.output_tokens, 3);

    let _ = fs::remove_file(path);
}

#[test]
fn v6_snapshot_batch_matches_backend_contract() {
    // The receiver's matching contract test validates the canonical payload
    // from this serializer against AgentSessionSnapshotBatchRequest. The v5->v6
    // break shipped silent because the then-current contract forbade
    // unknown fields and no
    // cross-language test existed: the daemon emitted item-level
    // gateway_provider / plan_fingerprint / backfill_source while the backend
    // forbade them, so every batch 422'd. Keep the two tests in lockstep:
    // when the snapshot schema changes, update the field sets below AND the
    // backend fixture/model together.

    // Registered fields from the receiver's AgentSessionSnapshotItem model.
    // The current ingest model is forward-tolerant. Keeping this registry
    // synchronized prevents older receivers from silently ignoring new fields.
    // Pi emits `cost`; the other collectors omit it.
    const ALLOWED_ITEM_FIELDS: &[&str] = &[
        "source_session_id",
        "snapshot_fingerprint",
        "semantic_envelope",
        "status",
        "input_tokens",
        "output_tokens",
        "cache_read_tokens",
        "cache_creation_5m_tokens",
        "cache_creation_1h_tokens",
        "reasoning_output_tokens",
        "unattributed_total_tokens",
        "request_count",
        "usage_accounting_contract",
        "peak_context_fill_tokens",
        "first_turn_context_tokens",
        "last_turn_context_tokens",
        "context_request_count",
        "first_turn_context_window_tokens",
        "peak_context_fill_window_tokens",
        "last_turn_context_window_tokens",
        "compaction_count",
        "compaction_timestamps",
        "compaction_events",
        "compaction_total_pre_tokens",
        "compaction_total_post_tokens",
        "compaction_total_cumulative_dropped_tokens",
        "compaction_total_duration_ms",
        "context_curve",
        "activity_summary",
        "tool_usage",
        "tool_usage_truncated",
        "session_start",
        "model_usage",
        "usage_buckets",
        "cost",
        "session_display_name",
        "session_display_name_source",
        "source_started_at",
        "source_ended_at",
        "source_last_activity_at",
        "collected_at",
        "workspace_hash",
        "workspace_display_label",
        "workspace_label_source",
        "repository_hash",
        "repository_label",
        "repository_label_source",
        "repository_identity_source",
        "workspace_kind",
        "source_file_fingerprint",
        "session_artifacts",
        "provenance",
        "origin",
    ];
    // Allowed AgentSessionSnapshotModelUsage fields (extra="forbid").
    const ALLOWED_ROW_FIELDS: &[&str] = &[
        "model",
        "input_tokens",
        "output_tokens",
        "cache_read_tokens",
        "cache_creation_5m_tokens",
        "cache_creation_1h_tokens",
        "reasoning_output_tokens",
        "reasoning_effort",
        "unattributed_total_tokens",
        "request_count",
        "selector_context",
        "selector_sources",
        "billing_provider",
        "model_provider",
        "billing_channel",
        "auth_mode",
        "gateway_provider",
        "subscription_product",
        "account_identifier_hash",
        "cost_usd",
        "input_cost_usd",
        "output_cost_usd",
        "cache_read_cost_usd",
        "cache_creation_cost_usd",
    ];
    // The exact v5 item-level attribution keys the backend now forbids — the
    // shape that produced the 422. A daemon regression that re-adds any of
    // these to the item is caught here, not in prod.
    const FORBIDDEN_ITEM_FIELDS: &[&str] =
        &["gateway_provider", "plan_fingerprint", "backfill_source"];

    // One Vertex Claude row (mirrors the backend's snapshot_batch_v6.json),
    // carried both as the item-level aggregate and inside the hour bucket.
    let vertex_row = SnapshotModelUsage {
        evidence_ref: None,
        identity_parts: None,
        model: "claude-opus-4-7".to_string(),
        input_tokens: 100,
        output_tokens: 40,
        cache_read_tokens: 10,
        cache_creation_5m_tokens: 5,
        cache_creation_1h_tokens: 0,
        reasoning_output_tokens: 0,
        reasoning_effort: None,
        unattributed_total_tokens: 0,
        request_count: 1,
        selector_context: BTreeMap::from([
            ("service_tier".to_string(), "standard".to_string()),
            // v8: the 1M-context attribution bucket rides INSIDE
            // selector_context (a free-form JsonObject on the row), so it
            // adds no new top-level row key and stays within the backend's
            // extra="forbid" AgentSessionSnapshotModelUsage field set. The
            // backend's normalize_selector_context recognizes it
            // (SELECTOR_FIELDS / source key `context_bucket`).
            ("context_bucket".to_string(), "long".to_string()),
            (
                "attribution_subagent".to_string(),
                "general-purpose".to_string(),
            ),
            ("attribution_skill".to_string(), "design-sync".to_string()),
            (
                "attribution_plugin".to_string(),
                "anthropic-skills".to_string(),
            ),
            (
                "attribution_mcp_server".to_string(),
                "claude-in-chrome".to_string(),
            ),
            (
                "attribution_mcp_tool".to_string(),
                "tabs_context_mcp".to_string(),
            ),
        ]),
        selector_sources: BTreeMap::from([
            (
                "service_tier".to_string(),
                "message.usage.service_tier".to_string(),
            ),
            (
                "context_bucket".to_string(),
                "derived_from_effective_input_volume".to_string(),
            ),
            (
                "attribution_subagent".to_string(),
                "claude_code_attribution_field".to_string(),
            ),
            (
                "attribution_skill".to_string(),
                "claude_code_attribution_field".to_string(),
            ),
            (
                "attribution_plugin".to_string(),
                "claude_code_attribution_field".to_string(),
            ),
            (
                "attribution_mcp_server".to_string(),
                "claude_code_attribution_field".to_string(),
            ),
            (
                "attribution_mcp_tool".to_string(),
                "claude_code_attribution_field".to_string(),
            ),
        ]),
        auth_mode: Some("service_account_oauth".to_string()),
        billing_channel: Some("cloud".to_string()),
        billing_provider: Some("google_cloud".to_string()),
        gateway_provider: Some("vertex".to_string()),
        model_provider: Some("anthropic".to_string()),
        subscription_product: None,
        account_identifier_hash: None,
        cost_usd: None,
        input_cost_usd: None,
        output_cost_usd: None,
        cache_read_cost_usd: None,
        cache_creation_cost_usd: None,
    };
    let mut item = SnapshotItem {
        evidence_basis: None,
        request_evidence: Vec::new(),
        request_identity_refusals: 0,
        claude_org_markers: None,
        claude_account_withheld_reason: None,
        claude_account_display: None,
        source_session_id: "claude-vertex-session-1".to_string(),
        snapshot_fingerprint: "a".repeat(32),
        status: "final".to_string(),
        input_tokens: 100,
        output_tokens: 40,
        cache_read_tokens: 10,
        cache_creation_5m_tokens: 5,
        cache_creation_1h_tokens: 0,
        reasoning_output_tokens: 0,
        unattributed_total_tokens: 0,
        request_count: 1,
        usage_accounting_contract: None,
        removed_request_count: None,
        removed_usage: None,
        telemetry_owned_complete: None,
        resolver_conflict_count: None,
        claude_money: None,
        session_account_evidence: None,
        claude_usage_request_ids: BTreeSet::new(),
        claude_usage_occurrences: BTreeMap::new(),
        request_contributions: Box::new([]),
        cache_observations: None,
        cache_pause_counts: None,
        claude_subagent_builtin: None,
        cache_observations_state: None,
        cache_base_head_etag: None,
        cache_conflict_answer: None,
        cache_requests: Vec::new(),
        cache_requests_complete: true,
        avg_duration_ms: None,
        avg_time_to_first_token_ms: None,
        max_duration_ms: None,
        max_time_to_first_token_ms: None,
        peak_context_fill_tokens: Some(115),
        first_turn_context_tokens: Some(105),
        last_turn_context_tokens: None,
        context_request_count: Some(2),
        claude_counted_request_candidates: None,
        first_turn_context_window_tokens: None,
        peak_context_fill_window_tokens: None,
        last_turn_context_window_tokens: None,
        compaction_count: Some(1),
        compaction_timestamps: vec!["2026-07-20T11:30:00Z".to_string()],
        compaction_events: vec![SnapshotCompactionEvent {
            at: "2026-07-20T11:30:00Z".to_string(),
            before: Some(115),
            after: Some(105),
            request_index: Some(1),
            trigger: None,
        }],
        first_own_request_at: None,
        local_context_points: Vec::new(),
        compaction_total_pre_tokens: None,
        compaction_total_post_tokens: None,
        compaction_total_cumulative_dropped_tokens: None,
        compaction_total_duration_ms: None,
        context_curve: Some(single_request_context_curve(
            CLAUDE_CODE_SNAPSHOT_PARSER_VERSION,
            "claude_owned_request_start_proof:v1",
            "claude_transcript_model:v1",
            "2026-05-28T17:05:00Z",
            115,
            "claude-opus-4-7",
            None,
        )),
        claude_context_curve_boundaries: Vec::new(),
        claude_context_curve_identity_complete: false,
        claude_context_curve_request_index_complete: false,
        claude_context_curve_owned_start_proven: false,
        claude_file_birth: Default::default(),
        claude_file_birth_verdict: None,
        activity_summary: Some(SnapshotActivitySummary {
            capability_collection_version: Some("agent_capability_usage:v1".to_string()),
            tool_calls: 3,
            shell_commands: 1,
            patch_operations: 1,
            changed_files: 1,
            lines_added: 2,
            lines_deleted: 1,
            web_searches: 0,
            mcp_calls: 1,
            subagent_spawns: 0,
            tool_counts: vec![SnapshotActivityCount {
                name: "exec_command".to_string(),
                count: 1,
            }],
            mcp_tool_counts: vec![SnapshotActivityCount {
                name: "GitHub.get_pr_info".to_string(),
                count: 1,
            }],
            capability_counts: Vec::new(),
            capability_buckets: Vec::new(),
            skills: vec!["repo-task-lifecycle".to_string()],
        }),
        tool_usage: None,
        tool_usage_truncated: false,
        session_start: None,
        model_usage: vec![vertex_row.clone()],
        usage_buckets: vec![SnapshotUsageBucket {
            bucket_start: "2026-05-28T17:00:00Z".to_string(),
            model_usage: vec![vertex_row],
            first_activity_at: Some("2026-05-28T17:05:00Z".to_string()),
            last_activity_at: Some("2026-05-28T17:45:00Z".to_string()),
        }],
        cost: None,
        session_display_name: None,
        session_display_name_source: None,
        source_started_at: Some("2026-05-28T17:00:00Z".to_string()),
        source_ended_at: Some("2026-05-28T17:45:00Z".to_string()),
        source_last_activity_at: Some("2026-05-28T17:45:00Z".to_string()),
        collected_at: "2026-05-28T17:46:00Z".to_string(),
        workspace_hash: Some("b".repeat(32)),
        workspace_display_label: None,
        workspace_label_source: None,
        repository_hash: Some("d".repeat(64)),
        repository_label: Some("checkout-service".to_string()),
        repository_label_source: Some("git_root".to_string()),
        repository_identity_source: Some("git_common_dir".to_string()),
        workspace_kind: Some("repository_subdir".to_string()),
        source_file_fingerprint: Some("c".repeat(32)),
        session_artifacts: Vec::new(),
        provenance: SnapshotProvenance {
            collector: "claude_code_jsonl".to_string(),
            source_file_count: 1,
            input_token_scope: Some("uncached".to_string()),
            state_total_tokens: None,
            state_archived: None,
        },
        origin: None,
        originator: None,
        attribution_facts: Vec::new(),
    };
    item.snapshot_fingerprint = snapshot_fingerprint(SnapshotSource::ClaudeCode, &item);
    let request = SnapshotBatchRequest {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        source: SnapshotSource::ClaudeCode.api_slug().to_string(),
        machine_id: "machine-contract-0001".to_string(),
        collector_version: Some("local-enriched/1".to_string()),
        snapshots: vec![item],
        upload_policy: SnapshotUploadPolicy::default(),
        client_report: crate::client_report::ClientReport::empty(),
    };
    validate_snapshot_batch_request(&request).expect("canonical v6 batch passes preflight");
    let value = serde_json::to_value(&request).expect("serialize v6 batch");

    // (1) schema version is 6 — both the constant and the wire value.
    assert_eq!(SNAPSHOT_SCHEMA_VERSION, 6);
    assert_eq!(value["schema_version"], json!(6));

    let allowed_item: BTreeSet<&str> = ALLOWED_ITEM_FIELDS.iter().copied().collect();
    let allowed_row: BTreeSet<&str> = ALLOWED_ROW_FIELDS.iter().copied().collect();

    let item_value = &value["snapshots"][0];
    let snapshot = item_value
        .as_object()
        .expect("snapshot item serializes to an object");
    assert_eq!(
        snapshot["context_curve"]["contract_version"],
        json!(CONTEXT_CURVE_CONTRACT_VERSION)
    );
    assert_eq!(snapshot["context_curve"]["retained_point_count"], json!(1));
    assert_eq!(
        snapshot["context_curve"]["points"][0]["model_window_index"],
        json!(0)
    );
    assert_eq!(
        snapshot["compaction_events"],
        json!([{"at": "2026-07-20T11:30:00Z", "before": 115, "after": 105, "request_index": 1}])
    );

    // (2) every snapshot-item key is within the backend's allowed item set.
    for key in snapshot.keys() {
        assert!(
            allowed_item.contains(key.as_str()),
            "snapshot item key `{key}` is not in the backend AgentSessionSnapshotItem field set"
        );
    }

    // (3) no v5 item-level attribution keys (the precise 422 cause).
    for forbidden in FORBIDDEN_ITEM_FIELDS {
        assert!(
            !snapshot.contains_key(*forbidden),
            "snapshot item must NOT carry v5 item-level `{forbidden}` (the v6 422 cause)"
        );
    }

    // (4) every model_usage row key — item-level AND per-bucket — is within
    // the backend's allowed row set, and attribution rides on the row.
    let mut rows: Vec<&Value> = item_value["model_usage"]
        .as_array()
        .expect("item model_usage is an array")
        .iter()
        .collect();
    for bucket in item_value["usage_buckets"]
        .as_array()
        .expect("usage_buckets is an array")
    {
        rows.extend(
            bucket["model_usage"]
                .as_array()
                .expect("bucket model_usage is an array"),
        );
    }
    assert!(!rows.is_empty(), "expected at least one model_usage row");
    for row in rows {
        let row = row.as_object().expect("model_usage row is an object");
        for key in row.keys() {
            assert!(
                allowed_row.contains(key.as_str()),
                "model_usage row key `{key}` is not in the backend \
                     AgentSessionSnapshotModelUsage field set"
            );
        }
        // v6 moved attribution onto the row; assert it is actually there.
        assert_eq!(row.get("gateway_provider"), Some(&json!("vertex")));
    }

    // (5) v8: context_bucket rides inside selector_context (a free-form
    // dict), not as a top-level row key. Assert it survives serialization
    // there and does NOT leak out as a new row field the backend forbids.
    let first_row = item_value["model_usage"][0]
        .as_object()
        .expect("first model_usage row is an object");
    assert!(
        !first_row.contains_key("context_bucket"),
        "context_bucket must live inside selector_context, not as a top-level row key"
    );
    assert_eq!(
        item_value["model_usage"][0]["selector_context"]["context_bucket"],
        json!("long"),
        "context_bucket must be carried inside the row's selector_context"
    );
    for (key, expected) in [
        ("attribution_subagent", "general-purpose"),
        ("attribution_skill", "design-sync"),
        ("attribution_plugin", "anthropic-skills"),
        ("attribution_mcp_server", "claude-in-chrome"),
        ("attribution_mcp_tool", "tabs_context_mcp"),
    ] {
        assert!(
            !first_row.contains_key(key),
            "{key} must live inside selector_context, not as a top-level row key"
        );
        assert_eq!(
            item_value["model_usage"][0]["selector_context"][key],
            json!(expected),
            "{key} must be carried inside the row's selector_context"
        );
    }
}

#[test]
fn v6_snapshot_preflight_rejects_missing_usage_buckets() {
    let mut request = valid_v6_batch_request();
    request.snapshots[0].usage_buckets.clear();

    let error = validate_snapshot_batch_request(&request).expect_err("preflight rejects");

    assert!(error.contains("no usage_buckets"), "{error}");
}

#[test]
fn v6_snapshot_preflight_rejects_invalid_compaction() {
    type Case = (fn(&mut SnapshotBatchRequest), &'static str);
    let cases: [Case; 2] = [
        (
            |request: &mut SnapshotBatchRequest| {
                request.snapshots[0].compaction_timestamps =
                    vec!["2026-07-20T12:00:00Z".to_string(); MAX_COMPACTION_TIMESTAMPS + 1];
            },
            "more than 64 compaction_timestamps",
        ),
        (
            |request: &mut SnapshotBatchRequest| {
                request.snapshots[0].compaction_events = vec![
                    SnapshotCompactionEvent {
                        at: "2026-07-20T12:00:00Z".to_string(),
                        before: Some(1),
                        after: None,
                        request_index: None,
                        trigger: None,
                    };
                    MAX_COMPACTION_TIMESTAMPS + 1
                ];
            },
            "more than 64 compaction_events",
        ),
    ];
    for (mutate, expected) in cases {
        let mut request = valid_v6_batch_request();
        mutate(&mut request);
        let error = validate_snapshot_batch_request(&request).expect_err("preflight rejects");
        assert!(error.contains(expected), "{error}");
    }
}

#[test]
fn v6_snapshot_preflight_rejects_bucket_total_mismatch() {
    let mut request = valid_v6_batch_request();
    request.snapshots[0].usage_buckets[0].model_usage[0].input_tokens = 99;

    let error = validate_snapshot_batch_request(&request).expect_err("preflight rejects");

    assert!(error.contains("totals do not match"), "{error}");
}

#[test]
fn v6_snapshot_preflight_rejects_wire_counter_overflow() {
    let mut request = valid_v6_batch_request();
    request.snapshots[0].usage_buckets[0].model_usage[0].input_tokens = u64::MAX;
    let mut second_bucket = request.snapshots[0].usage_buckets[0].clone();
    second_bucket.bucket_start = "2026-07-20T13:00:00Z".to_string();
    second_bucket.model_usage[0].input_tokens = 1;
    request.snapshots[0].usage_buckets.push(second_bucket);

    let error = validate_snapshot_batch_request(&request).expect_err("preflight rejects");

    assert!(error.contains("counters overflow wire bounds"), "{error}");
}

#[test]
fn v6_snapshot_preflight_rejects_top_level_row_mismatch() {
    let mut request = valid_v6_batch_request();
    request.snapshots[0].model_usage[0].gateway_provider = Some("anthropic".to_string());

    let error = validate_snapshot_batch_request(&request).expect_err("preflight rejects");

    assert!(error.contains("model rows do not match"), "{error}");
}

#[test]
fn codex_explicit_creator_negative_does_not_inherit_home_or_cached_owner() {
    let home = PathBuf::from("/synthetic/codex-negative");
    let binding = crate::agent_status::CodexHomeBinding {
        home: home.clone(),
        account_identifier_hash: "current-owner".into(),
        workspace_identifier_hash: "current-workspace".into(),
        auth_modified_at: UNIX_EPOCH,
    };
    for disposition in ["missing", "conflict"] {
        for cached in [false, true] {
            let mut index = ScanIndex::default();
            let mut item = valid_v6_batch_request().snapshots.remove(0);
            item.model_usage[0].auth_mode = Some("oauth".into());
            item.usage_buckets[0].model_usage[0].auth_mode = Some("oauth".into());
            item.source_session_id = "negative-session".into();
            item.source_started_at = Some("2026-10-05T00:00:00Z".into());
            item.source_file_fingerprint = Some("negative-file".into());
            let mut entry = manifest_index_entry(None);
            entry.source_file_fingerprint = "negative-file".into();
            index
                .files
                .insert(local_index_key(&home.join("sessions/rollout.jsonl")), entry);
            let key = sha256_hex(&["session_owner:v1", "machine", &item.source_session_id]);
            if cached {
                index.session_account_bindings.insert(
                    key.clone(),
                    SessionAccountBinding {
                        account_identifier_hash: "cached-owner".into(),
                        workspace_identifier_hash: None,
                    },
                );
            }
            item.session_account_evidence = Some(SessionAccountEvidence {
                provider: "openai",
                account_identifier_hash: None,
                provider_workspace_hash: None,
                identity_hash_scheme: "provider-sha256:v1",
                evidence_source: "codex_creator_header:v1",
                identity_disposition: Some(disposition),
                source_created_at: None,
            });
            set_session_account_hash(&mut item, Some("stale-row-owner"));
            index.bind_session_accounts(
                SnapshotSource::Codex,
                "machine",
                std::slice::from_mut(&mut item),
                std::slice::from_ref(&binding),
            );
            assert!(exact_session_account_hash(&item).is_none());
            assert_eq!(
                item.session_account_evidence
                    .as_ref()
                    .unwrap()
                    .identity_disposition,
                Some(disposition)
            );
            assert_eq!(index.session_account_bindings.contains_key(&key), cached);
        }
    }
}

#[test]
fn session_owner_binding_survives_login_switch_and_missing_evidence() {
    use crate::agent_status::CodexHomeBinding;

    let home_a = PathBuf::from("/synthetic/codex-a");
    let home_b = PathBuf::from("/synthetic/codex-b");
    let binding = |home: &Path, account: &str| CodexHomeBinding {
        home: home.to_path_buf(),
        account_identifier_hash: account.to_string(),
        workspace_identifier_hash: format!("{account}-workspace"),
        auth_modified_at: UNIX_EPOCH + std::time::Duration::from_secs(1),
    };
    let mut index = ScanIndex::default();
    let mut item = valid_v6_batch_request().snapshots.remove(0);
    item.model_usage[0].auth_mode = Some("oauth".to_string());
    item.usage_buckets[0].model_usage[0].auth_mode = Some("oauth".to_string());
    item.source_session_id = "session-a".to_string();
    item.source_started_at = Some("2026-09-27T00:00:00Z".to_string());
    item.source_file_fingerprint = Some("file-a".to_string());
    index.files.insert(
        home_a
            .join("sessions/rollout-a.jsonl")
            .display()
            .to_string(),
        ScanIndexEntry {
            codex_fragment: None,
            size_bytes: 1,
            modified_unix_seconds: 1,
            modified_unix_nanos: None,
            source_file_fingerprint: "file-a".to_string(),
            last_snapshot_fingerprint: None,
            last_upload_body_witness: None,
            effective_upload_body_witness_revision: 0,
            scan_identity_version: None,
            codex_joined_member_set: None,
            codex_captured_joined_member_set: None,
            codex_protected_owner: None,
            codex_applied_tier_receipt: None,
            codex_applied_tier_receipt_required: false,
            codex_captured_tier_receipt: None,
            codex_captured_tier_receipt_required: false,
            codex_captured_uncommitted: false,
            codex_counting_v2: false,
            codex_counting_owner: None,
            opened_changed_nanos: 0,
            opened_birth_nanos: 0,
            upload_context_receipt: None,
        },
    );
    let a = binding(&home_a, "account-a");
    let b = binding(&home_a, "account-b");
    for current in [&a, &b, &a, &b] {
        let mut scan = vec![item.clone()];
        assert!(index
            .bind_session_accounts(
                SnapshotSource::Codex,
                "machine-a",
                &mut scan,
                std::slice::from_ref(current)
            )
            .is_empty());
        assert_eq!(
            exact_session_account_hash(&scan[0]).as_deref(),
            Some("account-a")
        );
    }
    let mut missing = vec![item.clone()];
    index.bind_session_accounts(SnapshotSource::Codex, "machine-a", &mut missing, &[]);
    assert_eq!(
        exact_session_account_hash(&missing[0]).as_deref(),
        Some("account-a")
    );
    assert_eq!(
        index.session_account_bindings
            [&sha256_hex(&["session_owner:v1", "machine-a", "session-a"])]
            .workspace_identifier_hash
            .as_deref(),
        Some("account-a-workspace")
    );
    let mut incomplete = vec![item.clone()];
    incomplete[0].model_usage[0].auth_mode = None;
    incomplete[0].usage_buckets[0].model_usage[0].auth_mode = None;
    index.bind_session_accounts(
        SnapshotSource::Codex,
        "machine-a",
        &mut incomplete,
        std::slice::from_ref(&b),
    );
    assert!(exact_session_account_hash(&incomplete[0]).is_none());
    assert_eq!(
        index.session_account_bindings
            [&sha256_hex(&["session_owner:v1", "machine-a", "session-a"])]
            .account_identifier_hash,
        "account-a"
    );
    let mut incompatible = vec![item.clone()];
    incompatible[0].model_usage[0].auth_mode = Some("api_key".to_string());
    incompatible[0].usage_buckets[0].model_usage[0].auth_mode = Some("api_key".to_string());
    index.bind_session_accounts(
        SnapshotSource::Codex,
        "machine-a",
        &mut incompatible,
        std::slice::from_ref(&b),
    );
    assert!(exact_session_account_hash(&incompatible[0]).is_none());
    index = serde_json::from_slice(&serde_json::to_vec(&index).unwrap()).unwrap();

    let mut new_item = item.clone();
    new_item.source_session_id = "session-b".to_string();
    new_item.source_file_fingerprint = Some("file-b".to_string());
    index.files.insert(
        home_b
            .join("sessions/rollout-b.jsonl")
            .display()
            .to_string(),
        ScanIndexEntry {
            codex_fragment: None,
            source_file_fingerprint: "file-b".to_string(),
            ..index.files.values().next().unwrap().clone()
        },
    );
    let mut scan = vec![new_item.clone()];
    index.bind_session_accounts(
        SnapshotSource::Codex,
        "machine-a",
        &mut scan,
        &[binding(&home_b, "account-b")],
    );
    assert_eq!(
        exact_session_account_hash(&scan[0]).as_deref(),
        Some("account-b")
    );
    let mut other_machine = vec![item.clone()];
    index.bind_session_accounts(
        SnapshotSource::Codex,
        "machine-b",
        &mut other_machine,
        std::slice::from_ref(&b),
    );
    assert_eq!(
        exact_session_account_hash(&other_machine[0]).as_deref(),
        Some("account-b"),
        "one machine's session id must not inherit another machine's owner"
    );

    let mut api_key = new_item.clone();
    api_key.source_session_id = "session-api-key".to_string();
    api_key.model_usage[0].auth_mode = Some("api_key".to_string());
    api_key.usage_buckets[0].model_usage[0].auth_mode = Some("api_key".to_string());
    let mut api_scan = vec![api_key];
    index.bind_session_accounts(
        SnapshotSource::Codex,
        "machine-a",
        &mut api_scan,
        &[binding(&home_b, "account-b")],
    );
    assert!(exact_session_account_hash(&api_scan[0]).is_none());

    let mut later_auth = binding(&home_b, "account-b");
    later_auth.auth_modified_at = UNIX_EPOCH + std::time::Duration::from_secs(2_000_000_000);
    let mut too_late = vec![SnapshotItem {
        source_session_id: "session-unproved".to_string(),
        ..new_item.clone()
    }];
    index.bind_session_accounts(
        SnapshotSource::Codex,
        "machine-a",
        &mut too_late,
        &[later_auth],
    );
    assert!(exact_session_account_hash(&too_late[0]).is_none());

    let mut no_proof = vec![SnapshotItem {
        source_session_id: "session-c".to_string(),
        ..new_item
    }];
    index.bind_session_accounts(SnapshotSource::Codex, "machine-a", &mut no_proof, &[]);
    assert!(exact_session_account_hash(&no_proof[0]).is_none());
    assert!(!index.session_account_bindings.contains_key(&sha256_hex(&[
        "session_owner:v1",
        "machine-a",
        "session-c"
    ])));
}

#[test]
fn claude_incomplete_revision_defers_without_forgetting_verified_owner() {
    let mut index = ScanIndex::default();
    let mut item = valid_v6_batch_request().snapshots.remove(0);
    set_session_account_hash(&mut item, Some("verified-account"));
    assert!(index
        .bind_session_accounts(
            SnapshotSource::ClaudeCode,
            "machine-a",
            &mut [item.clone()],
            &[]
        )
        .is_empty());
    set_session_account_hash(&mut item, None);
    let deferred = index.bind_session_accounts(
        SnapshotSource::ClaudeCode,
        "machine-a",
        &mut [item.clone()],
        &[],
    );
    assert!(deferred.contains(&item.source_session_id));
    let mut disposition = ClaudeUsageAuthorityDisposition::default();
    disposition.defer_sessions(deferred);
    let mut uploadable = vec![item.clone()];
    disposition.retain_uploadable(&mut uploadable);
    assert!(
        uploadable.is_empty(),
        "an incomplete revision cannot reach the wire"
    );
    assert_eq!(
        index.session_account_bindings
            [&sha256_hex(&["session_owner:v1", "machine-a", &item.source_session_id])]
            .account_identifier_hash,
        "verified-account"
    );
    set_session_account_hash(&mut item, Some("different-account"));
    assert!(index
        .bind_session_accounts(SnapshotSource::ClaudeCode, "machine-a", &mut [item], &[])
        .contains("claude-vertex-session-1"));
}

fn codex_creator_header() -> Value {
    json!({"timestamp":"2026-09-30T10:00:00Z", "ordinal":0,
        "type":"session_meta", "payload":{
            "id":"019e253c-1111-7000-9000-aaaaaaaaaaaa",
            "session_id":"019e253c-1111-7000-9000-aaaaaaaaaaaa",
            "timestamp":"2026-09-30T10:00:00Z", "source":"cli",
            "creator_user_id":"synthetic-user",
            "creator_account_id":"synthetic-workspace"}})
}

fn codex_creator_item(headers: &[Value], path_session_id: &str) -> SnapshotItem {
    codex_creator_item_collected_at(headers, path_session_id, "2026-09-30T10:05:00Z")
}

fn codex_creator_item_collected_at(
    headers: &[Value],
    path_session_id: &str,
    collected_at: &str,
) -> SnapshotItem {
    // Parallel creator cases share the same session filename. Clock-only
    // directories can collide and mutate another case's opened fixture.
    let root = crate::test_scratch::ScratchDir::new("codex-creator");
    let path = root.join(format!(
        "rollout-2026-09-30T10-00-00-{path_session_id}.jsonl"
    ));
    let usage = json!({"timestamp":"2026-09-30T10:01:00Z", "type":"event_msg",
        "payload":{"type":"token_count", "info":{
            "total_token_usage":{"input_tokens":100,"output_tokens":5},
            "model":"gpt-5.5"}}});
    let mut records = headers.to_vec();
    records.push(usage);
    let body = records.iter().map(|v| format!("{v}\n")).collect::<String>();
    fs::write(&path, &body).expect("write creator fixture");
    let source_file_fingerprint = sha256_hex(&["codex_creator_fixture_source:v1"]);
    parse_codex_jsonl_file(&path, collected_at, source_file_fingerprint)
        .expect("parse creator fixture")
        .into_iter()
        .next()
        .expect("usage snapshot")
}

fn codex_child_creator_header() -> Value {
    let mut header = codex_creator_header();
    let parent = "019e253c-2222-7000-9000-bbbbbbbbbbbb";
    header["payload"]["session_id"] = json!(parent);
    header["payload"]["thread_source"] = json!("subagent");
    header["payload"]["source"] = json!({"subagent":{"thread_spawn":{
        "parent_thread_id":parent}}});
    header
}

#[test]
fn codex_child_own_creator_survives_native_history_and_reaches_upload() {
    let mut child = codex_child_creator_header();
    let id = child["payload"]["id"].as_str().unwrap().to_string();
    let parent_id = child["payload"]["session_id"].as_str().unwrap().to_string();
    child["payload"]["forked_from_id"] = json!(parent_id);
    child["payload"]["history_mode"] = json!("paginated");
    child["payload"]["subagent_history_start_ordinal"] = json!(3);
    let mut parent = codex_creator_header();
    parent["payload"]["id"] = json!(parent_id);
    parent["payload"]["session_id"] = json!(parent_id);
    parent["payload"]["creator_user_id"] = json!("synthetic-parent-user");
    parent["payload"]["creator_account_id"] = json!("synthetic-parent-workspace");
    let mut copied_parent = parent.clone();
    copied_parent["ordinal"] = json!(1);
    let usage = |ordinal, input| {
        json!({"timestamp":"2026-09-30T10:01:00Z","ordinal":ordinal,
            "type":"event_msg","payload":{"type":"token_count","info":{
                "total_token_usage":{"input_tokens":input,"output_tokens":5},
                "model":"gpt-5.5"}}})
    };
    let mut missing = child.clone();
    missing["payload"]
        .as_object_mut()
        .unwrap()
        .remove("creator_user_id");
    missing["payload"]
        .as_object_mut()
        .unwrap()
        .remove("creator_account_id");
    let mut conflict = child.clone();
    conflict["ordinal"] = json!(2);
    conflict["payload"]["creator_user_id"] = json!("synthetic-conflicting-child");
    let mut grandchild = codex_child_creator_header();
    grandchild["payload"]["session_id"] = json!("019e253c-3333-7000-9000-cccccccccccc");
    grandchild["payload"]["source"]["subagent"]["thread_spawn"]["depth"] = json!(2);
    let mut missing_grandchild = grandchild.clone();
    missing_grandchild["payload"]
        .as_object_mut()
        .unwrap()
        .remove("creator_user_id");
    for (name, records, path_id, expected_pair) in [
        (
            "fork_own_pair",
            vec![
                child.clone(),
                copied_parent.clone(),
                usage(2, 500),
                usage(3, 100),
            ],
            id.as_str(),
            Some(("synthetic-user", "synthetic-workspace")),
        ),
        (
            "depth_two_own_pair",
            vec![grandchild, usage(1, 100)],
            id.as_str(),
            Some(("synthetic-user", "synthetic-workspace")),
        ),
        (
            "missing_fork_pair",
            vec![missing, copied_parent.clone(), usage(2, 500), usage(3, 100)],
            id.as_str(),
            None,
        ),
        (
            "missing_depth_two_pair",
            vec![missing_grandchild, usage(1, 100)],
            id.as_str(),
            None,
        ),
        (
            "real_child_conflict",
            vec![child, copied_parent, conflict, usage(3, 100)],
            id.as_str(),
            None,
        ),
        (
            "parent_unchanged",
            vec![parent, usage(1, 100)],
            parent_id.as_str(),
            Some(("synthetic-parent-user", "synthetic-parent-workspace")),
        ),
    ] {
        let mut items = codex_fork_creator_items(&records, path_id);
        assert_eq!(items.len(), 1, "{name}");
        assert_eq!(items[0].source_session_id, path_id, "{name}");
        assert!(items[0].usage_accounting_contract.is_some(), "{name}");
        assert_eq!(
            (items[0].input_tokens, items[0].output_tokens),
            (100, 5),
            "{name}"
        );
        let mut legacy_records = records.clone();
        for record in &mut legacy_records {
            let meta = record["payload"].as_object_mut().unwrap();
            meta.remove("creator_user_id");
            meta.remove("creator_account_id");
        }
        let legacy_items = codex_fork_creator_items(&legacy_records, path_id);
        let mut without_creator = serde_json::to_value(&items).unwrap();
        for item in without_creator.as_array_mut().unwrap() {
            item.as_object_mut()
                .unwrap()
                .remove("session_account_evidence");
        }
        assert_eq!(
            serde_json::to_vec(&without_creator).unwrap(),
            serde_json::to_vec(&serde_json::to_value(&legacy_items).unwrap()).unwrap(),
            "all non-evidence bytes, including tokens and cost, stay identical: {name}"
        );
        let mut request = valid_v6_batch_request();
        request.source = "codex".into();
        apply_upload_policy(SnapshotSource::Codex, &mut items, request.upload_policy);
        request.snapshots = items;
        let wire = serde_json::to_value(&request).unwrap();
        let head_cas_wire = serde_json::to_value(request.wire_with_head_cas()).unwrap();
        let expected = expected_pair.map(|(user, workspace)| json!({
            "provider":"openai",
            "account_identifier_hash":ottto_core::billing_identity_hash("openai", "account", user).unwrap(),
            "provider_workspace_hash":ottto_core::billing_identity_hash("openai", "workspace", workspace).unwrap(),
            "identity_hash_scheme":"provider-sha256:v1",
            "evidence_source":"codex_creator_header:v1",
            "source_created_at":"2026-09-30T10:00:00Z"
        }));
        assert_eq!(
            wire["snapshots"][0].get("session_account_evidence"),
            expected.as_ref(),
            "{name}"
        );
        assert_eq!(
            head_cas_wire["snapshots"][0].get("session_account_evidence"),
            expected.as_ref(),
            "{name}"
        );
        let body = wire.to_string();
        assert!(!body.contains("synthetic-"), "raw creator leaked: {name}");
        assert!(!body.contains("creator_user_id"), "{name}");
        assert!(!body.contains("creator_account_id"), "{name}");
    }
}
#[test]
fn codex_fork_copied_header_exception_requires_inherited_declared_parent() {
    let mut child = codex_child_creator_header();
    child["payload"]["forked_from_id"] = child["payload"]["session_id"].clone();
    child["payload"]["history_mode"] = json!("paginated");
    child["payload"]["subagent_history_start_ordinal"] = json!(3);
    let mut copied = codex_creator_header();
    copied["ordinal"] = json!(1);
    copied["payload"]["id"] = child["payload"]["session_id"].clone();
    copied["payload"]["session_id"] = copied["payload"]["id"].clone();
    copied["payload"]["creator_user_id"] = json!("synthetic-parent-user");
    for (pointer, replacement) in [
        ("/ordinal", json!(0)),
        ("/ordinal", json!(3)),
        ("/ordinal", Value::Null),
        ("/payload/id", child["payload"]["id"].clone()),
        ("/payload/id", json!("019e253c-4444-7000-9000-dddddddddddd")),
        ("/payload/id", Value::Null),
    ] {
        let mut accumulator = SnapshotAccumulator::new(SnapshotSource::Codex);
        apply_codex_line(&child, &mut accumulator);
        assert!(matches!(
            accumulator.codex_ownership_boundary,
            CodexOwnershipBoundary::Ordinal { start: 3 }
        ));
        let mut altered = copied.clone();
        *altered.pointer_mut(pointer).unwrap() = replacement;
        apply_codex_envelope_line(&altered, &mut accumulator);
        assert!(accumulator.codex_creator_evidence_conflicted, "{pointer}");
    }
    for pointer in [
        "/payload/thread_source",
        "/payload/forked_from_id",
        "/payload/source/subagent/thread_spawn/parent_thread_id",
        "/payload/subagent_history_start_ordinal",
    ] {
        let mut altered = child.clone();
        *altered.pointer_mut(pointer).unwrap() = Value::Null;
        let mut accumulator = SnapshotAccumulator::new(SnapshotSource::Codex);
        apply_codex_line(&altered, &mut accumulator);
        apply_codex_envelope_line(&copied, &mut accumulator);
        assert!(accumulator.codex_creator_evidence_conflicted, "{pointer}");
    }
}

#[test]
fn codex_depth_two_root_locator_requires_native_structure_for_both_callers() {
    let mut header = codex_child_creator_header();
    let id = header["payload"]["id"].as_str().unwrap().to_string();
    let root = "019e253c-3333-7000-9000-cccccccccccc";
    header["payload"]["session_id"] = json!(root);
    header["payload"]["source"]["subagent"]["thread_spawn"]["depth"] = json!(2);
    let mut cases = vec![("valid_depth_two", header.clone(), true)];
    for (pointer, replacement) in [
        ("/payload/source/subagent/thread_spawn/depth", Value::Null),
        ("/payload/source/subagent/thread_spawn/depth", json!(1)),
        ("/payload/source/subagent/thread_spawn/depth", json!(3)),
        ("/payload/source/subagent/thread_spawn/depth", json!("2")),
        ("/payload/thread_source", json!("user")),
        (
            "/payload/source/subagent/thread_spawn/parent_thread_id",
            Value::Null,
        ),
        (
            "/payload/source/subagent/thread_spawn/parent_thread_id",
            json!(""),
        ),
        (
            "/payload/source/subagent/thread_spawn/parent_thread_id",
            json!({"id":"parent"}),
        ),
        (
            "/payload/source/subagent/thread_spawn/parent_thread_id",
            json!(id),
        ),
    ] {
        let mut altered = header.clone();
        *altered.pointer_mut(pointer).unwrap() = replacement;
        cases.push((pointer, altered, false));
    }
    let mut missing_depth = header.clone();
    missing_depth["payload"]["source"]["subagent"]["thread_spawn"]
        .as_object_mut()
        .unwrap()
        .remove("depth");
    cases.push(("missing_depth", missing_depth, false));
    for (name, header, expected) in cases {
        assert_eq!(
            codex_creator_item(std::slice::from_ref(&header), &id)
                .session_account_evidence
                .is_some(),
            expected,
            "{name}"
        );
        let mut accumulator = SnapshotAccumulator::new(SnapshotSource::Codex);
        accumulator.codex_path_sidecar_candidates = [id.as_str(), root]
            .into_iter()
            .map(|identity| CodexPathSidecarCandidate {
                identity: identity.to_string(),
                recorded_evidence: false,
                created_thread: false,
                identity_conflict: false,
                detail_incomplete: false,
                rollout_file_matches: true,
                parent: None,
                child_created_at_nanos: None,
                projected_next_ordinal: None,
            })
            .collect();
        assert_eq!(accumulator.codex_path_sidecar_candidates.len(), 2);
        accumulator.resolve_codex_path_sidecar_from_header(&header["payload"]);
        assert_eq!(
            accumulator.codex_resolved_path_identity.as_deref(),
            expected.then_some(id.as_str()),
            "{name}"
        );
    }
}

/// Observed shape: `history_base.thread_id` names the parent's physical
/// segment file, not `forked_from_id`. The session's own pair names it;
/// usage totals are the same with or without that pair.
#[test]
fn codex_paginated_fork_names_itself_when_base_is_a_parent_segment() {
    let mut header = codex_paginated_creator_fixture();
    header["payload"]["history_base"]["thread_id"] = json!("019e253c-4444-7000-9000-dddddddddddd");
    let id = header["payload"]["id"].as_str().unwrap().to_string();
    let parent_id = header["payload"]["forked_from_id"].clone();
    let usage = |ordinal| {
        json!({"timestamp":"2026-09-30T10:01:00Z","ordinal":ordinal,
        "type":"event_msg","payload":{"type":"token_count","info":{
            "total_token_usage":{"input_tokens":100,"output_tokens":5},"model":"gpt-5.5"}}})
    };

    let items = codex_fork_creator_items(&[header.clone(), usage(1362)], &id);
    assert_eq!(items.len(), 1);
    let evidence = items[0].session_account_evidence.as_ref().unwrap();
    assert_eq!(evidence.evidence_source, "codex_creator_header:v1");
    assert_eq!(
        evidence.account_identifier_hash,
        ottto_core::billing_identity_hash("openai", "account", "synthetic-user")
    );

    // Placement only: every other wire field, totals included, matches the
    // same transcript without a creator pair.
    let mut creator_free = header.clone();
    let meta = creator_free["payload"].as_object_mut().unwrap();
    meta.remove("creator_user_id");
    meta.remove("creator_account_id");
    let creator_free = codex_fork_creator_items(&[creator_free, usage(1362)], &id);
    assert!(creator_free[0].session_account_evidence.is_none());
    let mut named = serde_json::to_value(&items).unwrap();
    named[0]
        .as_object_mut()
        .unwrap()
        .remove("session_account_evidence");
    assert_eq!(named, serde_json::to_value(&creator_free).unwrap());
    assert_eq!((items[0].input_tokens, items[0].output_tokens), (100, 5));

    // A parent header in this file never names the session: not as the
    // first record, and not later (with this session's header first).
    let mut foreign = header.clone();
    foreign["payload"]["id"] = parent_id.clone();
    foreign["payload"]["session_id"] = parent_id;
    foreign["payload"]["forked_from_id"] = json!("019e253c-5555-7000-9000-eeeeeeeeeeee");
    foreign["payload"]["creator_user_id"] = json!("synthetic-parent-user");
    let foreign_first = codex_fork_creator_items(&[foreign.clone(), usage(1362)], &id);
    assert!(foreign_first
        .iter()
        .all(|item| item.session_account_evidence.is_none()));
    foreign["ordinal"] = json!(1362);
    foreign["payload"]["history_base"]["end_ordinal_exclusive"] = json!(1362);
    let foreign_later = codex_fork_creator_items(&[header.clone(), foreign, usage(1363)], &id);
    assert!(foreign_later[0].session_account_evidence.is_none());
    assert_eq!(
        (
            foreign_later[0].input_tokens,
            foreign_later[0].output_tokens
        ),
        (100, 5)
    );

    // Conflicting own headers still refuse the pair and keep the usage.
    let mut conflict = header.clone();
    conflict["ordinal"] = json!(1362);
    conflict["payload"]["history_base"]["end_ordinal_exclusive"] = json!(1362);
    conflict["payload"]["creator_user_id"] = json!("synthetic-conflicting-user");
    let conflicted = codex_fork_creator_items(&[header, conflict, usage(1363)], &id);
    assert!(conflicted[0].session_account_evidence.is_none());
    assert_eq!(
        (conflicted[0].input_tokens, conflicted[0].output_tokens),
        (100, 5)
    );
}

#[test]
fn codex_paginated_fork_own_creation_requires_exact_external_boundary() {
    let header = codex_paginated_creator_fixture();
    let id = header["payload"]["id"].as_str().unwrap();
    let usage = |ordinal| {
        json!({"timestamp":"2026-09-30T10:01:00Z","ordinal":ordinal,
        "type":"event_msg","payload":{"type":"token_count","info":{
            "total_token_usage":{"input_tokens":100,"output_tokens":5},"model":"gpt-5.5"}}})
    };
    let mut cases = vec![("external_own_pair", vec![header.clone(), usage(1362)], true)];
    for (name, pointer, value) in [
        ("alias", "/payload/session_id", json!("other-session")),
        ("missing_alias", "/payload/session_id", Value::Null),
        ("partial_pair", "/payload/creator_user_id", Value::Null),
        ("missing_pair", "/payload/creator_account_id", json!(" ")),
        (
            "missing_base_thread",
            "/payload/history_base/thread_id",
            Value::Null,
        ),
        (
            "internal_parent",
            "/payload/history_base/thread_id",
            json!(id),
        ),
        (
            "wrong_end",
            "/payload/history_base/end_ordinal_exclusive",
            json!(1360),
        ),
        ("internal_base", "/payload/history_mode", json!("inline")),
        ("missing_parent", "/payload/forked_from_id", Value::Null),
        ("subagent", "/payload/thread_source", json!("subagent")),
        ("subagent_source", "/payload/source", json!({"subagent":{}})),
        (
            "future_creation",
            "/payload/timestamp",
            json!("2026-09-30T10:02:00Z"),
        ),
        ("missing_ordinal", "/ordinal", Value::Null),
    ] {
        let mut altered = header.clone();
        *altered.pointer_mut(pointer).unwrap() = value;
        cases.push((name, vec![altered, usage(1362)], false));
    }
    let mut self_fork = header.clone();
    self_fork["payload"]["forked_from_id"] = json!(id);
    self_fork["payload"]["history_base"]["thread_id"] = json!(id);
    cases.push(("self_fork", vec![self_fork, usage(1362)], false));
    cases.push((
        "not_first_record",
        vec![json!({"type":"turn_context"}), header.clone(), usage(1362)],
        false,
    ));
    let mut zero = header.clone();
    zero["ordinal"] = json!(0);
    zero["payload"]["history_base"]["end_ordinal_exclusive"] = json!(0);
    cases.push(("external_ordinal_zero", vec![zero.clone(), usage(1)], true));
    zero["payload"]["history_base"] = json!({"cursor":"unproven"});
    cases.push(("all_local_without_proof", vec![zero, usage(1)], false));
    let mut conflict = header.clone();
    conflict["ordinal"] = json!(1362);
    conflict["payload"]["history_base"]["end_ordinal_exclusive"] = json!(1362);
    conflict["payload"]["creator_user_id"] = json!("synthetic-conflicting-user");
    assert!(codex_creator_header_evidence(&conflict, &conflict["payload"]).is_some());
    cases.push((
        "own_conflict",
        vec![header.clone(), conflict, usage(1363)],
        false,
    ));
    let mut parent = codex_creator_header();
    parent["ordinal"] = json!(1362);
    parent["payload"]["id"] = header["payload"]["forked_from_id"].clone();
    parent["payload"]["session_id"] = parent["payload"]["id"].clone();
    parent["payload"]["creator_user_id"] = json!("synthetic-parent-user");
    cases.push((
        "parent_pair_never_inherited",
        vec![header.clone(), parent, usage(1363)],
        false,
    ));
    cases.push(("ordinal_gap", vec![header.clone(), usage(1363)], false));
    cases.push((
        "ordinal_duplicate",
        vec![header.clone(), usage(1361)],
        false,
    ));
    let mut no_ordinal = usage(1362);
    no_ordinal.as_object_mut().unwrap().remove("ordinal");
    cases.push((
        "local_ordinal_missing",
        vec![header.clone(), no_ordinal, usage(1363)],
        false,
    ));
    let mut subagent = codex_child_creator_header();
    subagent["payload"]["forked_from_id"] = subagent["payload"]["session_id"].clone();
    subagent["payload"]["subagent_history_start_ordinal"] = json!(1);
    cases.push(("subagent_896_unchanged", vec![subagent, usage(1)], true));
    for (name, records, expected) in cases {
        let mut accumulator = SnapshotAccumulator::new(SnapshotSource::Codex);
        for record in &records {
            apply_codex_line(record, &mut accumulator);
        }
        assert!(accumulator.codex_usage_accounting_complete(), "{name}");
        if name != "subagent_896_unchanged" {
            assert_eq!(
                accumulator.codex_ownership_boundary,
                CodexOwnershipBoundary::AllLocal,
                "{name}"
            );
        }
        let mut items = codex_fork_creator_items(&records, id);
        assert_eq!(items.len(), 1, "{name}");
        assert_eq!(
            (items[0].input_tokens, items[0].output_tokens),
            (100, 5),
            "{name}"
        );
        assert_eq!(
            items[0].session_account_evidence.is_some(),
            expected,
            "{name}"
        );
        let mut legacy_records = records.clone();
        for record in &mut legacy_records {
            if let Some(meta) = record.get_mut("payload").and_then(Value::as_object_mut) {
                meta.remove("creator_user_id");
                meta.remove("creator_account_id");
            }
        }
        let legacy = codex_fork_creator_items(&legacy_records, id);
        let mut without_creator = serde_json::to_value(&items).unwrap();
        for item in without_creator.as_array_mut().unwrap() {
            item.as_object_mut()
                .unwrap()
                .remove("session_account_evidence");
        }
        assert_eq!(
            without_creator,
            serde_json::to_value(&legacy).unwrap(),
            "creator-free {name}"
        );
        let mut request = valid_v6_batch_request();
        request.source = "codex".into();
        apply_upload_policy(SnapshotSource::Codex, &mut items, request.upload_policy);
        request.snapshots = items;
        let expected_pair = expected.then(|| json!({
            "provider":"openai",
            "account_identifier_hash":ottto_core::billing_identity_hash("openai", "account", "synthetic-user").unwrap(),
            "provider_workspace_hash":ottto_core::billing_identity_hash("openai", "workspace", "synthetic-workspace").unwrap(),
            "identity_hash_scheme":"provider-sha256:v1","evidence_source":"codex_creator_header:v1",
            "source_created_at":"2026-09-30T10:00:00Z"}));
        for wire in [
            serde_json::to_value(&request).unwrap(),
            serde_json::to_value(request.wire_with_head_cas()).unwrap(),
        ] {
            assert_eq!(
                wire["snapshots"][0].get("session_account_evidence"),
                expected_pair.as_ref(),
                "{name}"
            );
            assert!(
                !wire.to_string().contains("synthetic-"),
                "raw creator leaked: {name}"
            );
        }
    }
    let mut no_base = header.clone();
    no_base["payload"]
        .as_object_mut()
        .unwrap()
        .remove("history_base");
    assert!(codex_creator_header_evidence(&no_base, &no_base["payload"]).is_none());
    let mut accumulator = SnapshotAccumulator::new(SnapshotSource::Codex);
    apply_codex_line(&no_base, &mut accumulator);
    assert!(accumulator.codex_creator_evidence.is_none());
    assert!(accumulator.codex_ordinal_expected.is_none());
    // Without a history base or native start proof, this is the retired
    // parent-ledger arm: AllLocal counts the available record, while the
    // incomplete paginated creator evidence remains untrusted.
    let local = codex_fork_creator_items(&[no_base, usage(1362)], id);
    assert_eq!(local.len(), 1);
    assert_eq!(
        (
            local[0].input_tokens,
            local[0].output_tokens,
            local[0].request_count
        ),
        (100, 5, 1)
    );
    assert!(local[0].usage_accounting_contract.is_some());
    assert!(local[0].session_account_evidence.is_none());
    assert!(codex_fork_creator_items(
        &[header, usage(1362)],
        "019e253c-3333-7000-9000-cccccccccccc"
    )[0]
    .session_account_evidence
    .is_none());
}
fn codex_fork_creator_items(records: &[Value], path_session_id: &str) -> Vec<SnapshotItem> {
    let root = crate::test_scratch::ScratchDir::new("codex-fork-creator");
    let path = root.join(format!(
        "rollout-2026-09-30T10-00-00-{path_session_id}.jsonl"
    ));
    fs::write(
        &path,
        records
            .iter()
            .map(|row| format!("{row}\n"))
            .collect::<String>(),
    )
    .unwrap();
    parse_codex_jsonl_file(&path, "2026-09-30T10:05:00Z", "f".repeat(64)).unwrap()
}

fn codex_paginated_creator_fixture() -> Value {
    let mut header = codex_creator_header();
    header["ordinal"] = json!(1361);
    header["payload"]["thread_source"] = json!("user");
    header["payload"]["forked_from_id"] = json!("019e253c-2222-7000-9000-bbbbbbbbbbbb");
    header["payload"]["history_mode"] = json!("paginated");
    header["payload"]["history_base"] = json!({
        "thread_id":"019e253c-2222-7000-9000-bbbbbbbbbbbb",
        "end_ordinal_exclusive":1361,"end_byte_offset":4096});
    header
}

#[test]
fn codex_fork_creator_own_header_ordinal_wire_corpus() {
    let mut header = codex_child_creator_header();
    header["payload"]["forked_from_id"] = header["payload"]["session_id"].clone();
    header["payload"]["subagent_history_start_ordinal"] = json!(1);
    let id = header["payload"]["id"].as_str().unwrap();
    let usage = |ordinal| {
        json!({"timestamp":"2026-09-30T10:01:00Z","ordinal":ordinal,
        "type":"event_msg","payload":{"type":"token_count","info":{
            "total_token_usage":{"input_tokens":100,"output_tokens":5},"model":"gpt-5.5"}}})
    };
    let mut ordinary = header.clone();
    ordinary["payload"]["session_id"] = json!(id);
    ordinary["payload"]["thread_source"] = json!("user");
    ordinary["payload"]["source"] = json!("cli");
    let mut different_pair = header.clone();
    different_pair["payload"]["creator_user_id"] = json!("synthetic-child-creator");
    different_pair["payload"]["creator_account_id"] = json!("synthetic-child-workspace");
    let mut missing = header.clone();
    missing["payload"]
        .as_object_mut()
        .unwrap()
        .remove("creator_user_id");
    missing["payload"]
        .as_object_mut()
        .unwrap()
        .remove("creator_account_id");
    let mut partial = header.clone();
    partial["payload"]["creator_account_id"] = Value::Null;
    let mut alias = header.clone();
    alias["payload"]["session_id"] = json!("unrelated-session");
    let mut default_pair = header.clone();
    default_pair["payload"]["creator_user_id"] = json!("");
    default_pair["payload"]["creator_account_id"] = json!(" ");
    let mut conflict = header.clone();
    conflict["ordinal"] = json!(1);
    conflict["payload"]["creator_account_id"] = json!("different-workspace");
    for (name, records, path_id, expected) in [
        (
            "native_fork_own_header",
            vec![header.clone(), usage(1)],
            id,
            true,
        ),
        (
            "native_fork_distinct_creator",
            vec![different_pair, usage(1)],
            id,
            true,
        ),
        (
            "ordinary_fork_own_header",
            vec![ordinary, usage(1)],
            id,
            true,
        ),
        (
            "copied_parent_header",
            vec![header.clone(), usage(1)],
            "019e253c-5555-7000-9000-eeeeeeeeeeee",
            false,
        ),
        ("legacy_missing_creator", vec![missing, usage(1)], id, false),
        ("partial_creator", vec![partial, usage(1)], id, false),
        (
            "default_empty_creator",
            vec![default_pair, usage(1)],
            id,
            false,
        ),
        ("unrelated_alias", vec![alias, usage(1)], id, false),
        (
            "later_creator_conflict",
            vec![header.clone(), conflict, usage(2)],
            id,
            false,
        ),
        (
            "nonoriginal_header",
            vec![json!({"type":"turn_context"}), header.clone(), usage(1)],
            id,
            false,
        ),
    ] {
        let mut items = codex_fork_creator_items(&records, path_id);
        assert_eq!(items.len(), 1, "{name}");
        let item = &items[0];
        assert_eq!(item.session_account_evidence.is_some(), expected, "{name}");
        assert!(item.usage_accounting_contract.is_some(), "{name}");
        assert_eq!((item.input_tokens, item.output_tokens), (100, 5), "{name}");
        if expected {
            assert_eq!(item.source_session_id, id);
            assert_eq!(
                item.session_account_evidence
                    .as_ref()
                    .unwrap()
                    .source_created_at
                    .as_deref(),
                Some("2026-09-30T10:00:00Z")
            );
        }
        let mut legacy_records = records.clone();
        for record in &mut legacy_records {
            if let Some(meta) = record.get_mut("payload").and_then(Value::as_object_mut) {
                meta.remove("creator_user_id");
                meta.remove("creator_account_id");
            }
        }
        let legacy = codex_fork_creator_items(&legacy_records, path_id);
        let mut body = serde_json::to_value(&items).unwrap();
        for item in body.as_array_mut().unwrap() {
            item.as_object_mut()
                .unwrap()
                .remove("session_account_evidence");
        }
        assert_eq!(
            body,
            serde_json::to_value(&legacy).unwrap(),
            "creator leaves alone change {name}"
        );
        prepare_cache_observations(&mut items[0], None);
        let policy = SnapshotUploadPolicy {
            session_titles_enabled: false,
            workspace_labels_enabled: false,
            ..SnapshotUploadPolicy::default()
        };
        apply_upload_policy(SnapshotSource::Codex, &mut items, policy);
        let mut request = valid_v6_batch_request();
        request.source = "codex".into();
        request.snapshots = items;
        request.upload_policy = policy;
        let bytes = serde_json::to_vec(&request).unwrap();
        let wire: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            wire["snapshots"][0]
                .get("session_account_evidence")
                .is_some(),
            expected,
            "{name}"
        );
    }
}
#[test]
fn codex_child_creator_native_parent_locator_keeps_own_original_pair() {
    for parent in [
        "019e253c-2222-7000-9000-bbbbbbbbbbbb",
        "019e253c-3333-7000-9000-cccccccccccc",
        "019E253C-4444-7000-9000-DDDDDDDDDDDD",
    ] {
        let mut header = codex_child_creator_header();
        header["payload"]["session_id"] = json!(parent.to_ascii_lowercase());
        header["payload"]["source"]["subagent"]["thread_spawn"]["parent_thread_id"] = json!(parent);
        let id = header["payload"]["id"].as_str().unwrap();
        let item = codex_creator_item(std::slice::from_ref(&header), id);
        let evidence = item
            .session_account_evidence
            .as_ref()
            .unwrap_or_else(|| panic!("child creator {parent}"));
        assert_eq!(
            evidence.account_identifier_hash,
            ottto_core::billing_identity_hash("openai", "account", "synthetic-user")
        );
        assert_eq!(
            evidence.provider_workspace_hash,
            ottto_core::billing_identity_hash("openai", "workspace", "synthetic-workspace")
        );
        assert_eq!(
            evidence.source_created_at.as_deref(),
            Some("2026-09-30T10:00:00Z")
        );
        assert_eq!(item.source_session_id, id);
        let mut legacy_header = header.clone();
        legacy_header["payload"]
            .as_object_mut()
            .unwrap()
            .remove("creator_user_id");
        legacy_header["payload"]
            .as_object_mut()
            .unwrap()
            .remove("creator_account_id");
        let legacy = codex_creator_item(&[legacy_header], id);
        assert_eq!(
            snapshot_semantic_component_hashes(SnapshotSource::Codex, &item),
            snapshot_semantic_component_hashes(SnapshotSource::Codex, &legacy)
        );
        let mut without_creator = serde_json::to_value(&item).unwrap();
        without_creator
            .as_object_mut()
            .unwrap()
            .remove("session_account_evidence");
        assert_eq!(without_creator, serde_json::to_value(&legacy).unwrap());
    }
}

#[test]
fn codex_child_creator_parent_locator_does_not_relax_other_identity_gates() {
    let header = codex_child_creator_header();
    let id = header["payload"]["id"].as_str().unwrap();
    for pointer in [
        "/payload/thread_source",
        "/payload/source/subagent/thread_spawn/parent_thread_id",
    ] {
        let mut missing = header.clone();
        *missing.pointer_mut(pointer).unwrap() = Value::Null;
        assert!(codex_creator_item(&[missing], id)
            .session_account_evidence
            .is_none());
    }
    for (pointer, value) in [
        ("/payload/thread_source", json!("user")),
        ("/payload/session_id", json!("unrelated-session")),
        ("/payload/session_id", Value::Null),
        (
            "/payload/source/subagent/thread_spawn/parent_thread_id",
            json!(id),
        ),
        (
            "/payload/source/subagent/thread_spawn/parent_thread_id",
            json!(""),
        ),
        (
            "/payload/source/subagent/thread_spawn/parent_thread_id",
            json!({"id":"parent"}),
        ),
        ("/payload/creator_user_id", Value::Null),
        ("/payload/creator_account_id", json!(" ")),
        ("/payload/timestamp", json!("2026-09-30T10:02:00Z")),
    ] {
        let mut malformed = header.clone();
        *malformed.pointer_mut(pointer).unwrap() = value;
        assert!(
            codex_creator_item(&[malformed], id)
                .session_account_evidence
                .is_none(),
            "{pointer}"
        );
    }
    let mut fork = header.clone();
    fork["payload"]["forked_from_id"] = fork["payload"]["session_id"].clone();
    fork["payload"]["history_base"] = json!({"cursor":"external"});
    assert!(codex_creator_item(&[fork], id)
        .session_account_evidence
        .is_none());
    assert!(codex_creator_item(
        std::slice::from_ref(&header),
        "019e253c-5555-7000-9000-eeeeeeeeeeee"
    )
    .session_account_evidence
    .is_none());
    assert!(
        codex_creator_item(&[json!({"type":"turn_context"}), header.clone()], id)
            .session_account_evidence
            .is_none()
    );
    let mut conflicting = header.clone();
    conflicting["payload"]["session_id"] = json!("unrelated-session");
    assert!(
        codex_creator_item(&[header.clone(), conflicting, header.clone()], id)
            .session_account_evidence
            .is_none()
    );
}

#[test]
fn codex_creator_header_uses_proved_provider_namespace_without_billing_changes() {
    let header = codex_creator_header();
    let item = codex_creator_item(
        std::slice::from_ref(&header),
        header["payload"]["id"].as_str().unwrap(),
    );
    let evidence = item
        .session_account_evidence
        .as_ref()
        .expect("original creator evidence");
    assert_eq!(
        evidence.account_identifier_hash,
        ottto_core::billing_identity_hash("openai", "account", "synthetic-user")
    );
    assert_eq!(
        evidence.account_identifier_hash.as_deref(),
        Some("b3a7a2aca1f0d45805d1d450bb56bcc3659a24d285f90fa443b2f4dc3a5fe444")
    );
    assert_eq!(
        evidence.provider_workspace_hash.as_deref(),
        Some("5d7d185726a8b37913d3c51dc8ce109e48f4c73715f2ab34505acf94183fff00")
    );
    assert_eq!(
        evidence.provider_workspace_hash,
        ottto_core::billing_identity_hash("openai", "workspace", "synthetic-workspace")
    );
    assert_ne!(
        evidence.provider_workspace_hash.as_ref(),
        item.workspace_hash.as_ref()
    );
    assert_eq!(
        evidence.source_created_at.as_deref(),
        Some("2026-09-30T10:00:00Z")
    );
    assert!(item
        .model_usage
        .iter()
        .all(|row| row.account_identifier_hash.is_none()));
    assert!(item.cost.is_none());
    let mut legacy_header = header.clone();
    legacy_header["payload"]
        .as_object_mut()
        .unwrap()
        .remove("creator_user_id");
    legacy_header["payload"]
        .as_object_mut()
        .unwrap()
        .remove("creator_account_id");
    let legacy = codex_creator_item(&[legacy_header], header["payload"]["id"].as_str().unwrap());
    assert_eq!(
        snapshot_semantic_component_hashes(SnapshotSource::Codex, &item),
        snapshot_semantic_component_hashes(SnapshotSource::Codex, &legacy)
    );
    let mut body = serde_json::to_value(&item).unwrap();
    assert!(body
        .as_object_mut()
        .unwrap()
        .remove("session_account_evidence")
        .is_some());
    assert_eq!(
        body,
        serde_json::to_value(&legacy).unwrap(),
        "missing evidence retains legacy wire"
    );
}

/// [regress] 2026-10-31: a rollout born after its scan cycle started
/// (`collected_at` = cycle start) but before the page read it lost its
/// creator pair, so its first body went out without one (observed live: 3 of 231
/// Codex first admissions in 14 h).
#[test]
fn codex_creator_pair_survives_rollout_created_after_cycle_start() {
    let header = codex_creator_header();
    let id = header["payload"]["id"].as_str().unwrap();
    let born_after_cycle_start =
        codex_creator_item_collected_at(std::slice::from_ref(&header), id, "2026-09-30T09:59:53Z");
    assert!(born_after_cycle_start.session_account_evidence.is_some());
    assert_eq!(
        born_after_cycle_start.session_account_evidence,
        codex_creator_item(std::slice::from_ref(&header), id).session_account_evidence
    );
}

#[test]
fn codex_creator_evidence_body_corrections_upload_once_and_preserve_existing_owner() {
    let header = codex_creator_header();
    let evidence = codex_creator_header_evidence(&header, &header["payload"]).unwrap();
    let root = temp_dir("codex-creator-noop");
    let id = header["payload"]["id"].as_str().unwrap();
    let path = root.join(format!("rollout-2026-09-30T10-00-00-{id}.jsonl"));
    let mut missing = header.clone();
    missing["payload"]
        .as_object_mut()
        .unwrap()
        .remove("creator_user_id");
    let base = format!(
        "{missing}\n{}\n",
        json!({"timestamp":"2026-09-30T10:01:00Z",
        "type":"event_msg", "payload":{"type":"token_count", "info":{
            "total_token_usage":{"input_tokens":100,"output_tokens":5},"model":"gpt-5.5"}}})
    );
    let mut index = ScanIndex::default();
    let mut revision = 0;
    let mut run = |evidence: Option<SessionAccountEvidence>| {
        revision += 1;
        fs::write(&path, format!("{base}{}", "{}\n".repeat(revision))).unwrap();
        let mut result = scan_source_roots_with_limit(
            SnapshotSource::Codex,
            std::slice::from_ref(&root),
            &mut index,
            "2026-09-30T10:05:00Z",
            BACKFILL_WINDOW_DAYS,
            MAX_BACKFILL_FILES_PER_SOURCE,
        )
        .unwrap();
        assert_eq!(result.snapshots.len(), 1);
        result.snapshots[0].session_account_evidence = evidence;
        finalize_scan_after_policy(SnapshotSource::Codex, &mut result, &mut index);
        (result.snapshots.len(), result.semantic_noop_count)
    };
    assert_eq!(run(None).0, 1);
    assert_eq!(run(Some(evidence.clone())).0, 1);
    assert_eq!(run(Some(evidence.clone())), (0, 1));
    let mut changed = evidence.clone();
    changed.provider_workspace_hash = Some("f".repeat(64));
    assert_eq!(run(Some(changed)).0, 1);
    assert_eq!(run(None).0, 1, "clearing evidence is delivered");
    assert_eq!(run(None), (0, 1));
    let mut item = codex_creator_item(std::slice::from_ref(&header), id);
    item.model_usage[0].auth_mode = Some("oauth".into());
    let key = sha256_hex(&["session_owner:v1", "machine", id]);
    let owner = SessionAccountBinding {
        account_identifier_hash: "existing-owner".into(),
        workspace_identifier_hash: Some("existing-workspace".into()),
    };
    index
        .session_account_bindings
        .insert(key.clone(), owner.clone());
    index.bind_session_accounts(
        SnapshotSource::Codex,
        "machine",
        std::slice::from_mut(&mut item),
        &[],
    );
    assert_eq!(index.session_account_bindings[&key], owner);
    assert_eq!(item.session_account_evidence, Some(evidence));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn codex_creator_upload_privacy_and_exact_ack_preserve_hashes_only() {
    let header = codex_creator_header();
    let mut request = valid_v6_batch_request();
    request.source = "codex".into();
    request.snapshots = vec![codex_creator_item(
        std::slice::from_ref(&header),
        header["payload"]["id"].as_str().unwrap(),
    )];
    request.snapshots[0].cache_observations = None;
    request.snapshots[0].cache_observations_state = None;
    apply_upload_policy(
        SnapshotSource::Codex,
        &mut request.snapshots,
        SnapshotUploadPolicy::default(),
    );
    let item = &request.snapshots[0];
    let evidence = item.session_account_evidence.as_ref().unwrap();
    let wire = serde_json::to_value(&request).unwrap();
    assert_eq!(
        wire["snapshots"][0]["session_account_evidence"],
        serde_json::to_value(evidence).unwrap()
    );
    let body = wire.to_string();
    assert!(!body.contains("synthetic-user"));
    assert!(!body.contains("synthetic-workspace"));
    assert!(!body.contains("creator_user_id"));
    assert!(!body.contains("creator_account_id"));
    let response = |version, digest| crate::snapshot_client::SnapshotBatchResponse {
        conflict_rescans: Default::default(),
        accepted: 1,
        disabled: false,
        disabled_reason: None,
        entity_ack_contract: Some(SNAPSHOT_ENTITY_ACK_CONTRACT.into()),
        accepted_entities: vec![crate::snapshot_client::SnapshotEntityRef {
            source_session_id: item.source_session_id.clone(),
            snapshot_fingerprint: item.snapshot_fingerprint.clone(),
            occurrence_count: 1,
            body_witness_version: version,
            body_witness_digest: digest,
            head_etag: None,
            head_challenge: None,
            unchanged_basis: None,
            cache_observations_state: None,
        }],
        unchanged_entities: vec![],
        rejected_entities: vec![],
        conflict_entities: vec![],
    };
    assert_eq!(snapshot_upload_body_witness_version(item), Some(24));
    response(Some(8), Some(snapshot_upload_body_witness(item)))
        .validate_entity_ack(&request)
        .unwrap();
    for internal_domain in [21, 22, 23, 24] {
        assert!(
            response(
                Some(internal_domain),
                Some(snapshot_upload_body_witness(item))
            )
            .validate_entity_ack(&request)
            .is_err(),
            "internal legacy/envelope domain cannot replace public ACK version"
        );
    }
    assert!(response(Some(6), Some(snapshot_upload_body_witness(item)))
        .validate_entity_ack(&request)
        .is_err());
    assert!(response(Some(8), Some("0".repeat(64)))
        .validate_entity_ack(&request)
        .is_err());
    assert!(response(None, None).validate_entity_ack(&request).is_err());
    // The same new evidence still requires ACK proof without a context curve.
    let mut no_curve = request.clone();
    no_curve.snapshots[0].context_curve = None;
    assert!(response(None, None).validate_entity_ack(&no_curve).is_err());
    let mut legacy = response(None, None);
    legacy.entity_ack_contract = None;
    legacy.accepted_entities.clear();
    assert!(
        legacy.validate_entity_ack(&no_curve).is_err(),
        "legacy ACK cannot settle creator evidence without a curve"
    );
    let mut absent_time = evidence.clone();
    absent_time.source_created_at = None;
    let absent_time_wire = serde_json::to_value(absent_time).unwrap();
    assert!(
        absent_time_wire.get("source_created_at").is_none(),
        "optional time omits, never null"
    );
}

#[test]
fn session_usage_upload_body_contains_only_account_hashes() {
    let mut request = valid_v6_batch_request();
    let raw_account = "raw-account-123";
    set_session_account_hash(&mut request.snapshots[0], Some(raw_account));
    let unsafe_body = serde_json::to_string(&request).expect("serialize negative control");
    assert!(unsafe_body.contains(raw_account));

    let hash =
        ottto_core::billing_identity_hash("openai", "account", raw_account).expect("account hash");
    set_session_account_hash(&mut request.snapshots[0], Some(&hash));
    let upload_body = serde_json::to_string(&request).expect("serialize upload body");
    assert!(!upload_body.contains('@'));
    assert!(!upload_body.contains(raw_account));
    assert!(upload_body.contains(&hash));
}

pub(super) fn valid_v6_batch_request() -> SnapshotBatchRequest {
    let row = SnapshotModelUsage {
        evidence_ref: None,
        identity_parts: None,
        model: "claude-opus-4-7".to_string(),
        input_tokens: 100,
        output_tokens: 40,
        cache_read_tokens: 10,
        cache_creation_5m_tokens: 5,
        cache_creation_1h_tokens: 0,
        reasoning_output_tokens: 0,
        reasoning_effort: None,
        unattributed_total_tokens: 0,
        request_count: 1,
        selector_context: BTreeMap::from([("service_tier".to_string(), "standard".to_string())]),
        selector_sources: BTreeMap::from([(
            "service_tier".to_string(),
            "message.usage.service_tier".to_string(),
        )]),
        auth_mode: Some("service_account_oauth".to_string()),
        billing_channel: Some("cloud".to_string()),
        billing_provider: Some("google_cloud".to_string()),
        gateway_provider: Some("vertex".to_string()),
        model_provider: Some("anthropic".to_string()),
        subscription_product: None,
        account_identifier_hash: None,
        cost_usd: None,
        input_cost_usd: None,
        output_cost_usd: None,
        cache_read_cost_usd: None,
        cache_creation_cost_usd: None,
    };
    SnapshotBatchRequest {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        source: SnapshotSource::ClaudeCode.api_slug().to_string(),
        machine_id: "machine-contract-0001".to_string(),
        collector_version: Some("local-enriched/1".to_string()),
        snapshots: vec![SnapshotItem {
            evidence_basis: None,
            request_evidence: Vec::new(),
            request_identity_refusals: 0,
            claude_org_markers: None,
            claude_account_withheld_reason: None,
            claude_account_display: None,
            source_session_id: "claude-vertex-session-1".to_string(),
            snapshot_fingerprint: "a".repeat(32),
            status: "final".to_string(),
            input_tokens: 100,
            output_tokens: 40,
            cache_read_tokens: 10,
            cache_creation_5m_tokens: 5,
            cache_creation_1h_tokens: 0,
            reasoning_output_tokens: 0,
            unattributed_total_tokens: 0,
            request_count: 1,
            usage_accounting_contract: None,
            removed_request_count: None,
            removed_usage: None,
            telemetry_owned_complete: None,
            resolver_conflict_count: None,
            claude_money: None,
            session_account_evidence: None,
            claude_usage_request_ids: BTreeSet::new(),
            claude_usage_occurrences: BTreeMap::new(),
            request_contributions: Box::new([]),
            cache_observations: None,
            cache_pause_counts: None,
            claude_subagent_builtin: None,
            cache_observations_state: None,
            cache_base_head_etag: None,
            cache_conflict_answer: None,
            cache_requests: Vec::new(),
            cache_requests_complete: true,
            avg_duration_ms: None,
            avg_time_to_first_token_ms: None,
            max_duration_ms: None,
            max_time_to_first_token_ms: None,
            peak_context_fill_tokens: None,
            first_turn_context_tokens: None,
            last_turn_context_tokens: None,
            context_request_count: None,
            claude_counted_request_candidates: None,
            first_turn_context_window_tokens: None,
            peak_context_fill_window_tokens: None,
            last_turn_context_window_tokens: None,
            compaction_count: None,
            compaction_timestamps: Vec::new(),
            compaction_events: Vec::new(),
            first_own_request_at: None,
            local_context_points: Vec::new(),
            compaction_total_pre_tokens: None,
            compaction_total_post_tokens: None,
            compaction_total_cumulative_dropped_tokens: None,
            compaction_total_duration_ms: None,
            context_curve: None,
            claude_context_curve_boundaries: Vec::new(),
            claude_context_curve_identity_complete: false,
            claude_context_curve_request_index_complete: false,
            claude_context_curve_owned_start_proven: false,
            claude_file_birth: Default::default(),
            claude_file_birth_verdict: None,
            activity_summary: None,
            tool_usage: None,
            tool_usage_truncated: false,
            session_start: None,
            model_usage: vec![row.clone()],
            usage_buckets: vec![SnapshotUsageBucket {
                bucket_start: "2026-05-28T17:00:00Z".to_string(),
                model_usage: vec![row],
                first_activity_at: Some("2026-05-28T17:05:00Z".to_string()),
                last_activity_at: Some("2026-05-28T17:45:00Z".to_string()),
            }],
            cost: None,
            session_display_name: None,
            session_display_name_source: None,
            source_started_at: Some("2026-05-28T17:00:00Z".to_string()),
            source_ended_at: Some("2026-05-28T17:45:00Z".to_string()),
            source_last_activity_at: Some("2026-05-28T17:45:00Z".to_string()),
            collected_at: "2026-05-28T17:46:00Z".to_string(),
            workspace_hash: Some("b".repeat(32)),
            workspace_display_label: None,
            workspace_label_source: None,
            repository_hash: None,
            repository_label: None,
            repository_label_source: None,
            repository_identity_source: None,
            workspace_kind: None,
            source_file_fingerprint: Some("c".repeat(32)),
            session_artifacts: Vec::new(),
            provenance: SnapshotProvenance {
                collector: "claude_code_jsonl".to_string(),
                source_file_count: 1,
                input_token_scope: Some("uncached".to_string()),
                state_total_tokens: None,
                state_archived: None,
            },
            origin: None,
            originator: None,
            attribution_facts: Vec::new(),
        }],
        upload_policy: SnapshotUploadPolicy::default(),
        client_report: crate::client_report::ClientReport::empty(),
    }
}

#[test]
fn snapshot_preflight_enforces_item_and_batch_wire_byte_caps() {
    let source = SnapshotSource::ClaudeCode;
    let mut oversized_item = valid_v6_batch_request();
    oversized_item.snapshots[0].session_display_name =
        Some("x".repeat(MAX_SNAPSHOT_ITEM_WIRE_BYTES));
    oversized_item.snapshots[0].snapshot_fingerprint =
        snapshot_fingerprint(source, &oversized_item.snapshots[0]);
    let item_error = validate_snapshot_batch_request(&oversized_item)
        .expect_err("oversized item fails before network I/O");
    assert!(item_error.contains("wire body"), "{item_error}");

    let mut batch = valid_v6_batch_request();
    let mut items = Vec::new();
    for index in 0..40 {
        let mut item = batch.snapshots[0].clone();
        item.source_session_id = format!("large-session-{index}");
        item.session_display_name = Some("y".repeat(300 * 1024));
        item.snapshot_fingerprint = snapshot_fingerprint(source, &item);
        items.push(item);
    }
    batch.snapshots = items;
    let batch_error = validate_snapshot_batch_request(&batch)
        .expect_err("oversized batch fails before network I/O");
    assert!(batch_error.contains("batch wire body"), "{batch_error}");
}

#[test]
fn emitted_snapshot_bodies_have_only_the_full_v2_revision_witness() {
    for source in [
        SnapshotSource::Pi,
        SnapshotSource::Codex,
        SnapshotSource::ClaudeCode,
    ] {
        let mut request = valid_v6_batch_request();
        request.source = source.api_slug().to_string();
        let body = serde_json::to_value(&request).expect("serialize emitted batch");
        let envelope = &body["snapshots"][0]["semantic_envelope"];
        assert!(envelope.get("revision_contract_version").is_none());
        assert!(envelope.get("revision_hash").is_none());
        assert_eq!(
            envelope["revision_v2_contract_version"],
            "snapshot_revision:v2"
        );
        assert_eq!(
            envelope["revision_v2_canonicalization"],
            crate::canonical_json::CANONICAL_JSON_CONTRACT_VERSION
        );
        assert_eq!(
            envelope["revision_v2_parser_version"],
            source.parser_version()
        );
        assert_eq!(
            envelope["revision_v2_scan_identity_version"],
            source.scan_identity_version()
        );
        let item = &request.snapshots[0];
        assert_eq!(
            envelope["revision_v2_hash"],
            snapshot_revision_v2_hash(
                source,
                item,
                request.upload_policy,
                &snapshot_semantic_component_hashes(source, item)
            )
        );
        if source == SnapshotSource::ClaudeCode {
            let actual_bytes = serde_json::to_vec(&body["snapshots"][0]).unwrap().len();
            assert!(claude_request_identity::item_bytes(item) >= actual_bytes);
        }
    }
}

#[test]
fn semantic_envelope_cross_language_golden_covers_all_valid_policies() {
    let mut base = valid_v6_batch_request()
        .snapshots
        .into_iter()
        .next()
        .expect("fixture snapshot");
    base.source_session_id = "session-שלום-東京-null".to_string();
    base.session_display_name = Some("כותרת 東京".to_string());
    base.session_display_name_source = Some("fixture".to_string());
    base.workspace_display_label = Some("workspace-é".to_string());
    base.workspace_label_source = Some("fixture".to_string());
    base.repository_label = Some("repo-東京".to_string());
    base.repository_label_source = Some("fixture".to_string());
    base.session_artifacts = vec![SessionArtifact {
        kind: "pull_request".to_string(),
        value: "https://github.com/example/repo/pull/7".to_string(),
    }];
    base.origin = Some(SnapshotOrigin {
        thread_source: Some("subagent".to_string()),
        originator: Some("codex_work_desktop".to_string()),
        ..SnapshotOrigin::default()
    });

    let mut cases = Vec::new();
    for source in [
        SnapshotSource::Pi,
        SnapshotSource::Codex,
        SnapshotSource::ClaudeCode,
    ] {
        for policy in crate::snapshot_audit::valid_upload_policies() {
            let mut item = base.clone();
            apply_upload_policy(source, std::slice::from_mut(&mut item), policy);
            let component_hashes = snapshot_semantic_component_hashes(source, &item);
            item.snapshot_fingerprint = snapshot_fingerprint_from_component_hashes(
                source,
                &item.source_session_id,
                &component_hashes,
            );
            let envelope = snapshot_semantic_envelope(source, &item, policy);
            let content_body = snapshot_content_identity_body(
                source,
                &item.source_session_id,
                &envelope.component_hashes,
            );
            let canonical_bytes = crate::canonical_json::canonicalize(&content_body)
                .expect("canonicalize content identity body");
            let revision_v2_body =
                snapshot_revision_v2_body(source, &item, policy, &envelope.component_hashes);
            cases.push(json!({
                "source": source.api_slug(),
                "source_session_id": item.source_session_id,
                "upload_policy": policy,
                "component_hashes": envelope.component_hashes,
                // The `content_hash` inputs travel with the expected hash so
                // the other language recomputes the canonicalization from
                // the same material instead of trusting a copied digest.
                "policy_neutral_component_hashes":
                    policy_neutral_component_hashes(&envelope.component_hashes),
                "snapshot_fingerprint": item.snapshot_fingerprint,
                "revision_v2_body": revision_v2_body,
                "revision_v2_hash": envelope.revision_v2_hash,
                "content_hash": envelope.content_hash,
                "hash_epoch": envelope.hash_epoch,
                "content_canonical_bytes": canonical_bytes.len(),
                "envelope_bytes": serde_json::to_vec(&envelope).expect("serialize envelope").len(),
            }));
        }
    }
    let actual = json!({
        "schema_version": "semantic_envelope_golden:v3",
        "component_contract_version": SNAPSHOT_SEMANTIC_CONTRACT_VERSION,
        "revision_v2_contract_version": SNAPSHOT_REVISION_V2_CONTRACT_VERSION,
        "canonicalization": crate::canonical_json::CANONICAL_JSON_CONTRACT_VERSION,
        "content_hash_epoch": SNAPSHOT_CONTENT_HASH_EPOCH,
        "policy_neutral_components": POLICY_NEUTRAL_COMPONENTS,
        "cases": cases,
    });
    if std::env::var_os("UPDATE_SEMANTIC_ENVELOPE_GOLDEN").is_some() {
        fs::write(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../fixtures/snapshot-audit/semantic-envelope-golden.json"),
            format!(
                "{}\n",
                serde_json::to_string_pretty(&actual).expect("serialize golden")
            ),
        )
        .expect("write semantic envelope golden");
    }
    let expected: Value = serde_json::from_str(include_str!(
        "../../../../fixtures/snapshot-audit/semantic-envelope-golden.json"
    ))
    .expect("parse semantic envelope golden");
    assert_eq!(actual, expected);
    assert_eq!(actual["cases"].as_array().expect("cases").len(), 60);
    assert!(actual["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .all(|case| case["envelope_bytes"].as_u64().expect("size")
            <= MAX_SEMANTIC_ENVELOPE_BYTES as u64));
    // The policy toggles are what the corpus sweeps, so the corpus itself
    // is the strongest available statement that identity survives them: for
    // each source, all twenty policies must agree on `content_hash` while
    // the full component set does not.
    for source in ["pi", "codex", "claude_code"] {
        let per_source = actual["cases"]
            .as_array()
            .expect("cases")
            .iter()
            .filter(|case| case["source"] == source)
            .collect::<Vec<_>>();
        assert_eq!(per_source.len(), 20);
        let content_hashes = per_source
            .iter()
            .map(|case| case["content_hash"].as_str().expect("content hash"))
            .collect::<BTreeSet<_>>();
        assert_eq!(
            content_hashes.len(),
            1,
            "content_hash must not depend on upload policy"
        );
        let fingerprints = per_source
            .iter()
            .map(|case| case["snapshot_fingerprint"].as_str().expect("fingerprint"))
            .collect::<BTreeSet<_>>();
        assert!(
            fingerprints.len() > 1,
            "the policy-scoped fingerprint must still move with policy"
        );
    }
}

#[test]
fn content_hash_ignores_scan_state_parser_provenance_and_display_policy() {
    // The exclusion list from the identity contract, one mutation each. Any
    // of these changing `content_hash` would re-mint every session's
    // identity on a scan, a parser bump, or a privacy toggle.
    let source = SnapshotSource::ClaudeCode;
    let base = valid_v6_batch_request()
        .snapshots
        .into_iter()
        .next()
        .expect("fixture snapshot");
    let content_hash = |item: &SnapshotItem| {
        snapshot_content_hash(
            source,
            &item.source_session_id,
            &snapshot_semantic_component_hashes(source, item),
        )
    };
    let expected = content_hash(&base);

    let mut scan_time = base.clone();
    scan_time.collected_at = "2027-01-01T00:00:00Z".to_string();
    assert_eq!(content_hash(&scan_time), expected, "scan time");

    let mut fingerprint = base.clone();
    fingerprint.source_file_fingerprint = Some("f".repeat(32));
    assert_eq!(content_hash(&fingerprint), expected, "file fingerprint");
    assert_ne!(
        snapshot_revision_v2_hash(
            source,
            &fingerprint,
            SnapshotUploadPolicy::default(),
            &snapshot_semantic_component_hashes(source, &fingerprint)
        ),
        snapshot_revision_v2_hash(
            source,
            &base,
            SnapshotUploadPolicy::default(),
            &snapshot_semantic_component_hashes(source, &base)
        ),
        "the v2 revision witness must still move"
    );

    let mut collector = base.clone();
    collector.provenance.collector = "some_other_collector".to_string();
    collector.provenance.source_file_count = 41;
    assert_eq!(content_hash(&collector), expected, "collector provenance");

    let mut display = base.clone();
    display.session_display_name = Some("a title".to_string());
    display.session_display_name_source = Some("fixture".to_string());
    display.workspace_display_label = Some("a workspace".to_string());
    display.workspace_label_source = Some("fixture".to_string());
    display.session_artifacts = vec![SessionArtifact {
        kind: "pull_request".to_string(),
        value: "https://github.com/example/repo/pull/7".to_string(),
    }];
    assert_eq!(content_hash(&display), expected, "display identity");
    let mut suppressed = display.clone();
    apply_upload_policy(
        source,
        std::slice::from_mut(&mut suppressed),
        SnapshotUploadPolicy {
            session_titles_enabled: false,
            workspace_labels_enabled: false,
            session_artifacts_enabled: false,
            session_attribution_enabled: false,
            session_attribution_labels_enabled: false,
        },
    );
    assert_eq!(content_hash(&suppressed), expected, "policy suppression");

    // Session-start facts are additive wire evidence: content hash,
    // fingerprint and upload-body witness all ignore them.
    let mut session_start = base.clone();
    session_start.session_start = Some(Box::new(SnapshotSessionStart {
        client_version: Some("2.1.300".to_string()),
        opening_request_count: Some(3),
        opening_files: vec![SnapshotOpeningFile {
            request: 2,
            tool: "Read".to_string(),
            repo_path: Some("docs/guide.md".to_string()),
            chars: 10,
            reads: 1,
            instruction_segments: 2,
            ..SnapshotOpeningFile::default()
        }],
        opening_file_overflow: Some(0),
        start_chars_tools: Some(16),
        start_chars_mcp_schemas: Some(5),
        ..SnapshotSessionStart::default()
    }));
    assert_eq!(content_hash(&session_start), expected, "session start");
    assert_eq!(
        snapshot_fingerprint(source, &session_start),
        snapshot_fingerprint(source, &base),
        "session start fingerprint"
    );
    assert_eq!(
        snapshot_upload_body_witness_payload(&session_start),
        snapshot_upload_body_witness_payload(&base),
        "session start witness"
    );
    assert_eq!(
        snapshot_upload_body_witness(&session_start),
        snapshot_upload_body_witness(&base),
        "session start witness digest"
    );

    // Parser and scan-identity versions are compile-time constants, so the
    // statement that they are outside identity is made structurally: the
    // canonical body carries neither, and it carries exactly five keys.
    let body = snapshot_content_identity_body(
        source,
        &base.source_session_id,
        &snapshot_semantic_component_hashes(source, &base),
    );
    assert_eq!(
        body.as_object()
            .expect("body object")
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "canonicalization",
            "components",
            "hash_epoch",
            "source",
            "source_session_id",
        ])
    );
    let encoded = body.to_string();
    for excluded in [
        source.parser_version(),
        source.scan_identity_version(),
        &base.collected_at,
    ] {
        assert!(
            !encoded.contains(excluded),
            "identity body must not carry {excluded}"
        );
    }
}

#[test]
fn revision_v2_ignores_retry_clock_and_unrelated_inventory_but_binds_entity_witness() {
    let source = SnapshotSource::Codex;
    let policy = SnapshotUploadPolicy::default();
    let mut base = valid_v6_batch_request()
        .snapshots
        .into_iter()
        .next()
        .expect("fixture snapshot");
    let hashes = snapshot_semantic_component_hashes(source, &base);
    let expected = snapshot_revision_v2_hash(source, &base, policy, &hashes);

    base.collected_at = "2030-01-01T00:00:00Z".to_string();
    base.provenance.source_file_count = 9_999;
    assert_eq!(
        snapshot_revision_v2_hash(source, &base, policy, &hashes),
        expected,
        "retry wall clock and unrelated transcript inventory are not revision evidence"
    );

    base.source_file_fingerprint = Some("changed-opened-object-witness".to_string());
    assert_ne!(
        snapshot_revision_v2_hash(source, &base, policy, &hashes),
        expected,
        "the exact opened/source-file witness is revision evidence"
    );
}

#[test]
fn content_hash_moves_with_every_policy_neutral_component() {
    let source = SnapshotSource::ClaudeCode;
    let base = valid_v6_batch_request()
        .snapshots
        .into_iter()
        .next()
        .expect("fixture snapshot");
    let content_hash = |item: &SnapshotItem| {
        snapshot_content_hash(
            source,
            &item.source_session_id,
            &snapshot_semantic_component_hashes(source, item),
        )
    };
    let expected = content_hash(&base);

    let mut usage = base.clone();
    usage.input_tokens += 1;
    assert_ne!(content_hash(&usage), expected, "usage_accounting");

    let mut lifecycle = base.clone();
    lifecycle.status = "completed".to_string();
    assert_ne!(content_hash(&lifecycle), expected, "lifecycle_activity");

    let mut latency = base.clone();
    latency.avg_duration_ms = Some(4_321);
    assert_ne!(content_hash(&latency), expected, "latency");

    let mut posture = base.clone();
    posture.peak_context_fill_tokens = Some(123_456);
    assert_ne!(content_hash(&posture), expected, "context_posture");

    let mut session = base.clone();
    session.source_session_id = "another-session".to_string();
    assert_ne!(content_hash(&session), expected, "session scope");
    assert_ne!(
        snapshot_content_hash(
            SnapshotSource::Codex,
            &base.source_session_id,
            &snapshot_semantic_component_hashes(source, &base)
        ),
        expected,
        "source scope"
    );
}

/// A minimal synthetic traversal checkpoint: one Claude scan root, nothing
/// queued, zero counts.
pub(super) fn traversal_checkpoint() -> ScanTraversalCheckpoint {
    ScanTraversalCheckpoint {
        context_fingerprint: "context".to_string(),
        census_window_end: "2026-10-30T00:00:00Z".to_string(),
        scan_roots: vec![PathBuf::from("/synthetic/projects")],
        pending_directories: VecDeque::new(),
        pending_candidates: VecDeque::new(),
        observed_index_keys: Default::default(),
        oversized_discovery: Default::default(),
        codex_rollout_paths: BTreeSet::new(),
        codex_join_directory_census: None,
        reconciliation_upper_bound: None,
        reconciliation_after: None,
        reconciliation_started: false,
        watcher_hint_seen: false,
        codex_freshness_yield: false,
        retired_codex_parent_resolution_retry_required: serde::de::IgnoredAny,
        unhealthy_retry_attempt: 0,
        unhealthy_retry_not_before_unix_seconds: None,
        counts: ScanTraversalCounts::default(),
        residue: ScanTraversalResidue::default(),
        listing_started_unix_seconds: None,
        listing_owed_requeued_unix_seconds: Default::default(),
        rewalk_owed: false,
    }
}

pub(super) fn manifest_index_entry(fingerprint: Option<&str>) -> ScanIndexEntry {
    ScanIndexEntry {
        codex_fragment: None,
        size_bytes: 1,
        modified_unix_seconds: 2,
        modified_unix_nanos: Some(3),
        source_file_fingerprint: "source".to_string(),
        last_snapshot_fingerprint: fingerprint.map(str::to_string),
        last_upload_body_witness: None,
        effective_upload_body_witness_revision: 0,
        scan_identity_version: Some("semantic_sync:v1".to_string()),
        codex_joined_member_set: None,
        codex_captured_joined_member_set: None,
        codex_protected_owner: None,
        codex_applied_tier_receipt: None,
        codex_applied_tier_receipt_required: false,
        codex_captured_tier_receipt: None,
        codex_captured_tier_receipt_required: false,
        codex_captured_uncommitted: false,
        codex_counting_v2: false,
        codex_counting_owner: None,
        opened_changed_nanos: 0,
        opened_birth_nanos: 0,
        upload_context_receipt: None,
    }
}

#[test]
fn committable_subset_commits_only_what_the_server_holds() {
    let mut committed = ScanIndex::default();
    committed.files.insert(
        "unchanged.jsonl".to_string(),
        manifest_index_entry(Some("aa")),
    );
    committed.files.insert(
        "pending.jsonl".to_string(),
        manifest_index_entry(Some("old")),
    );
    committed.files.insert(
        "became-empty.jsonl".to_string(),
        manifest_index_entry(Some("old-empty-entity")),
    );
    committed.file_snapshot_fingerprints.insert(
        "became-empty.jsonl".to_string(),
        BTreeSet::from(["old-empty-entity".to_string()]),
    );

    let mut scanned = committed.clone();
    // A semantic no-op: same fingerprint as the committed entry, so the
    // server already holds this content even though nothing was uploaded.
    scanned.files.insert(
        "unchanged.jsonl".to_string(),
        ScanIndexEntry {
            codex_fragment: None,
            size_bytes: 42,
            ..manifest_index_entry(Some("aa"))
        },
    );
    // Changed and accepted this pass.
    scanned.files.insert(
        "accepted.jsonl".to_string(),
        manifest_index_entry(Some("bb")),
    );
    // Changed and NOT accepted: committing it would drop the entity, because
    // the next scan skips an unchanged transcript.
    scanned.files.insert(
        "pending.jsonl".to_string(),
        manifest_index_entry(Some("cc")),
    );
    // Parsed to nothing at all: there is no entity to lose.
    scanned
        .files
        .insert("empty.jsonl".to_string(), manifest_index_entry(None));
    scanned
        .confirmed_empty_files
        .insert("empty.jsonl".to_string());
    // This file previously had a server entity. Its absence cannot become
    // authoritative during a shed/partial commit.
    scanned
        .files
        .insert("became-empty.jsonl".to_string(), manifest_index_entry(None));
    scanned
        .confirmed_empty_files
        .insert("became-empty.jsonl".to_string());
    scanned
        .file_snapshot_fingerprints
        .remove("became-empty.jsonl");

    let accepted = BTreeSet::from(["bb".to_string()]);
    let committable = scanned.committable_subset(&committed, &accepted, &BTreeMap::new());

    assert_eq!(
        committable.files["unchanged.jsonl"].size_bytes, 42,
        "a semantic no-op advances: the server already has that content"
    );
    assert!(committable.files.contains_key("accepted.jsonl"));
    assert!(committable.files.contains_key("empty.jsonl"));
    assert_eq!(
        committable.files["became-empty.jsonl"]
            .last_snapshot_fingerprint
            .as_deref(),
        Some("old-empty-entity")
    );
    assert!(!committable
        .confirmed_empty_files
        .contains("became-empty.jsonl"));
    assert_eq!(
        committable.files["pending.jsonl"]
            .last_snapshot_fingerprint
            .as_deref(),
        Some("old"),
        "an unaccepted entity keeps its committed entry so the next scan retries it"
    );

    // Persist accepted siblings even when a page leaves a held file and
    // missing prior files behind. Rebuild the next subset before saving it.
    let retry = scanned.committable_subset_with_local_holds(
        &committable,
        &BTreeSet::from(["bb".to_string()]),
        &BTreeMap::new(),
        &BTreeSet::from(["cc".to_string()]),
    );
    assert_eq!(
        retry.files["pending.jsonl"]
            .last_snapshot_fingerprint
            .as_deref(),
        Some("old")
    );
    let accepted_retry = scanned.committable_subset(
        &retry,
        &BTreeSet::from(["bb".to_string(), "cc".to_string()]),
        &BTreeMap::new(),
    );
    let mut removed = accepted_retry.clone();
    removed.files.remove("accepted.jsonl");
    state_v2::money_test_support::assert_selected_saves(
        scan_index_persistence::Source::Claude,
        &committed,
        &[committable.clone(), retry, accepted_retry, removed],
    );

    // A first-time file that was not accepted has no committed entry to fall
    // back to, so it must not appear at all.
    let mut fresh = ScanIndex::default();
    fresh
        .files
        .insert("new.jsonl".to_string(), manifest_index_entry(Some("dd")));
    let committable =
        fresh.committable_subset(&ScanIndex::default(), &BTreeSet::new(), &BTreeMap::new());
    assert!(committable.files.is_empty());
}

/// One upload page that ended in a refused item: a re-read sibling whose
/// unchanged entity was not resent (its committed witness was cleared),
/// a sibling accepted this pass, and the refused item's file.
fn refused_item_page() -> (ScanIndex, ScanIndex, BTreeSet<String>, BTreeSet<String>) {
    let mut committed = ScanIndex::default();
    let mut cleared = manifest_index_entry(Some("unchanged"));
    cleared.source_file_fingerprint.clear();
    committed.files.insert("reread.jsonl".into(), cleared);
    committed
        .files
        .insert("refused.jsonl".into(), manifest_index_entry(Some("old")));
    for (key, fingerprint) in [("reread.jsonl", "unchanged"), ("refused.jsonl", "old")] {
        committed
            .file_snapshot_fingerprints
            .insert(key.into(), BTreeSet::from([fingerprint.to_string()]));
        committed
            .accepted_snapshot_fingerprints
            .insert(fingerprint.to_string());
    }
    let mut scanned = committed.clone();
    for (key, fingerprint) in [
        ("reread.jsonl", "unchanged"),
        ("accepted.jsonl", "accepted"),
        ("refused.jsonl", "refused"),
    ] {
        scanned
            .files
            .insert(key.into(), manifest_index_entry(Some(fingerprint)));
        scanned
            .file_snapshot_fingerprints
            .insert(key.into(), BTreeSet::from([fingerprint.to_string()]));
    }
    (
        committed,
        scanned,
        BTreeSet::from(["accepted".to_string()]),
        BTreeSet::from(["refused".to_string()]),
    )
}

/// [regress] A page ending in one refused item kept only this pass's
/// ACKs, so its re-read siblings returned to their cleared witnesses and
/// were read again next pass. Only the refused file stays owed now.
#[test]
fn refused_item_keeps_only_its_own_file_owed() {
    let (committed, scanned, accepted, refused) = refused_item_page();
    let no_holds = BTreeSet::new();
    let ack_only = scanned.committable_subset_for_upload(
        &committed,
        &accepted,
        &BTreeMap::new(),
        &no_holds,
        false,
    );
    assert!(ack_only.files["reread.jsonl"]
        .source_file_fingerprint
        .is_empty());

    let scoped = scanned.committable_subset_for_upload(
        &committed,
        &accepted,
        &BTreeMap::new(),
        &refused,
        true,
    );
    assert_eq!(
        scoped.files["reread.jsonl"].source_file_fingerprint,
        "source"
    );
    assert_eq!(
        scoped.files["refused.jsonl"]
            .last_snapshot_fingerprint
            .as_deref(),
        Some("old"),
        "the refused item keeps its committed entry, so the next scan retries it"
    );
}

/// [money] Siblings of a refused item commit exactly as on a clean page;
/// the refused entity gets no credit and its file keeps its prior debt.
#[test]
fn refused_item_siblings_commit_as_a_clean_page() {
    let (committed, scanned, accepted, refused) = refused_item_page();
    let mut clean = scanned.clone();
    clean.record_accepted_snapshot_fingerprints(&accepted);
    let scoped = scanned.committable_subset_for_upload(
        &committed,
        &accepted,
        &BTreeMap::new(),
        &refused,
        true,
    );
    let entry = |index: &ScanIndex, key: &str| {
        (
            serde_json::to_value(&index.files[key]).unwrap(),
            index.file_snapshot_fingerprints[key].clone(),
        )
    };
    for key in ["reread.jsonl", "accepted.jsonl"] {
        assert_eq!(entry(&scoped, key), entry(&clean, key), "{key}");
    }
    assert_eq!(
        entry(&scoped, "refused.jsonl"),
        entry(&committed, "refused.jsonl")
    );
    let mut credited = scoped.accepted_snapshot_fingerprints.clone();
    assert!(credited.remove("old"), "the prior acceptance stays");
    assert!(!credited.contains("refused"));
    assert_eq!(credited, clean.accepted_snapshot_fingerprints);
}

#[test]
fn partial_commit_preserves_rearm_debt_without_accepting_held_revision() {
    let key = "/opaque/rearmed.jsonl".to_string();
    let mut previous = ScanIndex::default();
    let mut entry = manifest_index_entry(Some("old-entity"));
    entry.last_upload_body_witness = Some("old-body".to_string());
    previous.files.insert(key.clone(), entry);
    previous
        .file_snapshot_fingerprints
        .insert(key.clone(), BTreeSet::from(["old-entity".to_string()]));
    previous
        .accepted_snapshot_fingerprints
        .insert("old-entity".to_string());

    let mut scanned = previous.clone();
    let working = scanned.files.get_mut(&key).unwrap();
    working.source_file_fingerprint.clear();
    working.last_snapshot_fingerprint = Some("held-entity".to_string());
    working.last_upload_body_witness = Some("held-body".to_string());
    working.size_bytes = 42;
    scanned
        .file_snapshot_fingerprints
        .insert(key.clone(), BTreeSet::from(["held-entity".to_string()]));

    let checkpoint = scanned.committable_subset(&previous, &BTreeSet::new(), &BTreeMap::new());
    let saved: ScanIndex =
        serde_json::from_slice(&serde_json::to_vec(&checkpoint).unwrap()).unwrap();
    let retained = &saved.files[&key];
    assert!(retained.source_file_fingerprint.is_empty());
    assert_eq!(retained.size_bytes, previous.files[&key].size_bytes);
    assert_eq!(
        retained.last_snapshot_fingerprint.as_deref(),
        Some("old-entity")
    );
    assert_eq!(
        retained.last_upload_body_witness.as_deref(),
        Some("old-body")
    );
    assert_eq!(
        saved.file_snapshot_fingerprints[&key],
        previous.file_snapshot_fingerprints[&key]
    );
    assert_eq!(
        saved.accepted_snapshot_fingerprints,
        previous.accepted_snapshot_fingerprints
    );

    // Without an explicit re-arm, the unaccepted entry still retains its
    // complete old source/body checkpoint; this change grants no receipt.
    scanned.files.get_mut(&key).unwrap().source_file_fingerprint = "changed-source".into();
    let ordinary = scanned.committable_subset(&previous, &BTreeSet::new(), &BTreeMap::new());
    assert_eq!(
        ordinary.files[&key].source_file_fingerprint,
        previous.files[&key].source_file_fingerprint
    );
}

/// A held-page subset copies no file entry that no carry changes: safe
/// and restored entries keep the source's shared handle.
#[test]
fn held_page_subset_shares_every_entry_no_carry_changes() {
    let mut previous = ScanIndex::default();
    for n in 0..3 {
        let key = format!("/opaque/{n}.jsonl");
        let entity = format!("entity-{n}");
        previous
            .files
            .insert(key.clone(), manifest_index_entry(Some(entity.as_str())));
        previous
            .file_snapshot_fingerprints
            .insert(key, BTreeSet::from([entity]));
    }
    let mut scanned = previous.clone();
    let held = scanned.files.get_mut("/opaque/0.jsonl").unwrap();
    held.last_snapshot_fingerprint = Some("held-entity".into());
    held.size_bytes = 42;
    scanned.file_snapshot_fingerprints.insert(
        "/opaque/0.jsonl".into(),
        BTreeSet::from(["held-entity".to_string()]),
    );

    let subset = scanned.committable_subset_with_local_holds(
        &previous,
        &BTreeSet::from(["entity-1".to_string()]),
        &BTreeMap::new(),
        &BTreeSet::from(["held-entity".to_string()]),
    );
    assert_eq!(subset.files.len(), 3);
    for (key, entry) in subset.files.iter_shared() {
        assert!(
            Shared::ptr_eq(entry, previous.files.get_shared(key).unwrap()),
            "{key} was copied"
        );
    }
}

/// The subset still applies both carries where they change an entry,
/// with today's values, and copies no entry its carry leaves equal.
#[test]
fn held_page_subset_applies_debt_and_prefix_carries() {
    const PREFIX: &str = "semantic_sync:v2+sampled_unverified:v2:0:p";
    let mut previous = ScanIndex::default();
    let mut add = |key: &str, version: &str| {
        let mut entry = manifest_index_entry(Some(format!("{key}-entity").as_str()));
        entry.scan_identity_version = Some(version.into());
        previous.files.insert(key.into(), entry);
    };
    add("owed", "semantic_sync:v1");
    add("v1", "semantic_sync:v2+sampled_unverified:v1:500");
    add("prefix-new", LOCAL_SCAN_INDEX_IDENTITY_VERSION);
    add("prefix-same", PREFIX);
    let mut scanned = previous.clone();
    let owed = scanned.files.get_mut("owed").unwrap();
    owed.source_file_fingerprint.clear();
    owed.last_snapshot_fingerprint = Some("held-owed".into());
    let tagged = scanned.files.get_mut("prefix-new").unwrap();
    tagged.scan_identity_version = Some(PREFIX.into());
    tagged.last_snapshot_fingerprint = Some("held-prefix".into());

    let subset = scanned.committable_subset_with_local_holds(
        &previous,
        &BTreeSet::new(),
        &BTreeMap::new(),
        &BTreeSet::from(["held-owed".to_string(), "held-prefix".to_string()]),
    );
    let owed = &subset.files["owed"];
    assert!(owed.source_file_fingerprint.is_empty());
    assert_eq!(
        owed.last_snapshot_fingerprint.as_deref(),
        Some("owed-entity")
    );
    assert_eq!(
        subset.files["prefix-new"].scan_identity_version.as_deref(),
        Some(PREFIX)
    );
    assert_eq!(
        subset.files["prefix-new"]
            .last_snapshot_fingerprint
            .as_deref(),
        Some("prefix-new-entity")
    );
    // An entry that already carries a prefix tag (a v1 tag fails closed as
    // one) is left shared.
    for key in ["v1", "prefix-same"] {
        assert!(
            Shared::ptr_eq(
                subset.files.get_shared(key).unwrap(),
                previous.files.get_shared(key).unwrap()
            ),
            "{key}"
        );
    }
}

/// An exact refusal re-offer lease re-reads an unchanged,
/// already-passed file through the ordinary retry predicate, but a
/// Claude family hold keeps its own earlier gate.
#[test]
fn reason_reoffer_lease_reparses_unchanged_file_but_never_bypasses_a_family_hold() {
    let root = "2338a80a-f36e-4cbc-a5bb-50fc66430ba5";
    let key = format!("/opaque/{root}.jsonl");
    let mut index = ScanIndex::default();
    let mut entry = manifest_index_entry(Some("old-entity"));
    entry.scan_identity_version = Some(LOCAL_SCAN_INDEX_IDENTITY_VERSION.into());
    // A family hold binds a well-formed source revision.
    entry.source_file_fingerprint = "a".repeat(64);
    index.files.insert(key.clone(), entry.clone());
    index
        .file_snapshot_fingerprints
        .insert(key.clone(), BTreeSet::from(["old-entity".to_string()]));
    index
        .snapshot_activity_at
        .insert("old-entity".into(), Some("2026-10-14T10:00:00Z".into()));
    // The exact refusal's terminal record, as the uploader leaves it.
    index.quarantined_snapshot_fingerprints.insert(
        "old-entity".into(),
        SnapshotQuarantineRecord {
            witness: snapshot_quarantine_witness(SnapshotSource::ClaudeCode),
            retry_after_unix_seconds: 0,
            upload_body_witness: Some("old-body".into()),
            failed_reconstruction_count: MAX_SNAPSHOT_RECONSTRUCTION_FAILURES,
            disposition: SnapshotQuarantineDisposition::UnprovenTerminal,
        },
    );
    let mut candidate = test_candidate(PathBuf::from(&key));
    candidate.size_bytes = entry.size_bytes;
    candidate.modified_unix_seconds = entry.modified_unix_seconds;
    candidate.modified_unix_nanos = entry.modified_unix_nanos.unwrap();
    candidate.source_file_fingerprint = entry.source_file_fingerprint.clone();
    assert_eq!(
        index.candidate_decision(&candidate),
        CandidateDecision::Skip
    );
    assert!(!index.quarantine_requires_retry_body("old-entity", "old-body"));

    let hinted = index.activate_reason_reoffer_retries(BTreeMap::from([(
        "old-entity".to_string(),
        "old-body".to_string(),
    )]));
    assert_eq!(hinted, vec![PathBuf::from(&key)], "only the leased file");
    assert_eq!(
        index.candidate_decision_with_reason(&candidate),
        (
            CandidateDecision::Parse,
            Some(CandidateParseReason::ActivityOrQuarantineRetry)
        )
    );
    assert!(
        index.quarantine_requires_retry_body("old-entity", "old-body"),
        "finalization keeps the leased body instead of a semantic no-op"
    );
    // Runtime only: neither a save nor a committable subset persists it.
    let saved: ScanIndex = serde_json::from_slice(&serde_json::to_vec(&index).unwrap()).unwrap();
    assert_eq!(
        saved.candidate_decision(&candidate),
        CandidateDecision::Skip
    );

    index.insert_unproven_terminal_claude_authority_for_test(
        root,
        &candidate.source_file_fingerprint,
    );
    assert_eq!(
        index.candidate_decision(&candidate),
        CandidateDecision::Skip,
        "a lease is scheduling permission only, never a family-hold bypass"
    );
    assert!(index
        .activate_reason_reoffer_retries(BTreeMap::new())
        .is_empty());
}

/// [regress] O1: an exact-body cooldown defers only the ordinary retry of its own
/// retained conflict on an unchanged file. A changed file, a lease, a
/// changed quarantine contract, another body or an unrelated due sibling
/// in the same file still selects it. The conflict debt is untouched,
/// the view is runtime only, and deferrals count distinct entities.
#[test]
fn reason_reoffer_cooldown_defers_only_the_retained_exact_body_retry() {
    let key = "/opaque/cooldown.jsonl".to_string();
    let mut index = ScanIndex::default();
    index.activate_quarantine_witness(SnapshotSource::ClaudeCode);
    let mut entry = manifest_index_entry(Some("refused-entity"));
    entry.scan_identity_version = Some(LOCAL_SCAN_INDEX_IDENTITY_VERSION.into());
    index.files.insert(key.clone(), entry.clone());
    index
        .file_snapshot_fingerprints
        .insert(key.clone(), BTreeSet::from(["refused-entity".to_string()]));
    index
        .snapshot_activity_at
        .insert("refused-entity".into(), Some("2026-10-14T10:00:00Z".into()));
    // The newer conflict on the exact refused body, its timer due.
    let conflict = SnapshotQuarantineRecord {
        witness: snapshot_quarantine_witness(SnapshotSource::ClaudeCode),
        retry_after_unix_seconds: 0,
        upload_body_witness: Some("refused-body".into()),
        failed_reconstruction_count: 0,
        disposition: SnapshotQuarantineDisposition::RetryPending,
    };
    index
        .quarantined_snapshot_fingerprints
        .insert("refused-entity".into(), conflict.clone());
    let mut candidate = test_candidate(PathBuf::from(&key));
    candidate.size_bytes = entry.size_bytes;
    candidate.modified_unix_seconds = entry.modified_unix_seconds;
    candidate.modified_unix_nanos = entry.modified_unix_nanos.unwrap();
    candidate.source_file_fingerprint = entry.source_file_fingerprint.clone();
    let reread = (
        CandidateDecision::Parse,
        Some(CandidateParseReason::ActivityOrQuarantineRetry),
    );
    assert_eq!(index.candidate_decision_with_reason(&candidate), reread);

    let cooldown = BTreeMap::from([("refused-entity".to_string(), "refused-body".to_string())]);
    index.activate_reason_reoffer_cooldowns(cooldown.clone());
    assert_eq!(
        index.candidate_decision_with_reason(&candidate),
        (CandidateDecision::Skip, None)
    );
    assert!(
        index.quarantine_requires_retry("refused-entity"),
        "the conflict debt itself is unchanged"
    );
    index.note_reason_reoffer_cooldown_candidate(&candidate, true);
    index.note_reason_reoffer_cooldown_candidate(&candidate, true);
    assert_eq!(index.reason_reoffer_cooldown_deferred_count(), 1);
    assert!(index.reason_reoffer_conflict_is_deferred("refused-entity", "refused-body"));
    assert!(!index.reason_reoffer_conflict_is_deferred("refused-entity", "another-body"));
    // Non-blocking debt remains counted before the ordinary timer is due.
    index
        .quarantined_snapshot_fingerprints
        .get_mut("refused-entity")
        .unwrap()
        .retry_after_unix_seconds = u64::MAX;
    index.activate_reason_reoffer_cooldowns(cooldown.clone());
    index.note_reason_reoffer_cooldown_candidate(&candidate, true);
    assert_eq!(index.reason_reoffer_cooldown_deferred_count(), 1);
    index
        .quarantined_snapshot_fingerprints
        .insert("refused-entity".into(), conflict.clone());
    let saved: ScanIndex = serde_json::from_slice(&serde_json::to_vec(&index).unwrap()).unwrap();
    assert!(saved.reason_reoffer_cooldowns.is_empty(), "never persisted");
    assert_eq!(saved.reason_reoffer_cooldown_deferred_count(), 0);

    // Any file change still re-reads. Once any incidence breaks the bound,
    // another unchanged incidence cannot restore it during this traversal.
    let mut grown = candidate.clone();
    grown.size_bytes += 1;
    index.note_reason_reoffer_cooldown_candidate(&grown, false);
    index.note_reason_reoffer_cooldown_candidate(&candidate, true);
    assert_eq!(index.reason_reoffer_cooldown_deferred_count(), 0);
    assert!(!index.reason_reoffer_conflict_is_deferred("refused-entity", "refused-body"));
    index.activate_reason_reoffer_cooldowns(cooldown.clone());
    assert_eq!(
        index.candidate_decision_with_reason(&grown),
        (
            CandidateDecision::Parse,
            Some(CandidateParseReason::TranscriptChanged)
        )
    );
    let mut resourced = candidate.clone();
    resourced.source_file_fingerprint = "changed-sidecars".into();
    assert_eq!(
        index.candidate_decision_with_reason(&resourced),
        (
            CandidateDecision::Parse,
            Some(CandidateParseReason::SourceChanged)
        )
    );

    // An unrelated due obligation in the same file still selects it.
    index
        .file_snapshot_fingerprints
        .get_mut(&key)
        .unwrap()
        .insert("sibling-entity".into());
    index
        .snapshot_activity_at
        .insert("sibling-entity".into(), Some("2026-10-14T10:00:00Z".into()));
    index.quarantined_snapshot_fingerprints.insert(
        "sibling-entity".into(),
        SnapshotQuarantineRecord {
            upload_body_witness: Some("sibling-body".into()),
            ..conflict.clone()
        },
    );
    assert_eq!(index.candidate_decision_with_reason(&candidate), reread);
    index
        .file_snapshot_fingerprints
        .get_mut(&key)
        .unwrap()
        .remove("sibling-entity");
    assert_eq!(
        index.candidate_decision(&candidate),
        CandidateDecision::Skip
    );

    // A different body is new work, never the refused one.
    index.activate_reason_reoffer_cooldowns(BTreeMap::from([(
        "refused-entity".to_string(),
        "other-body".to_string(),
    )]));
    assert_eq!(index.candidate_decision_with_reason(&candidate), reread);

    // A release label alone keeps the cooldown; a changed contract re-reads.
    index.activate_reason_reoffer_cooldowns(cooldown.clone());
    let mut older = conflict.clone();
    older.witness.parser_version.push_str("-older");
    index
        .quarantined_snapshot_fingerprints
        .insert("refused-entity".into(), older.clone());
    assert_eq!(
        index.candidate_decision_with_reason(&candidate),
        (CandidateDecision::Skip, None)
    );
    older.witness.contract.push_str("-older");
    index
        .quarantined_snapshot_fingerprints
        .insert("refused-entity".into(), older);
    assert_eq!(index.candidate_decision_with_reason(&candidate), reread);
    index
        .quarantined_snapshot_fingerprints
        .insert("refused-entity".into(), conflict.clone());
    assert_eq!(
        index.candidate_decision(&candidate),
        CandidateDecision::Skip
    );

    // The daily lease alone lets the exact body through.
    let hinted = index.activate_reason_reoffer_retries(cooldown.clone());
    assert_eq!(hinted, vec![PathBuf::from(&key)]);
    assert_eq!(index.candidate_decision_with_reason(&candidate), reread);
    index.activate_reason_reoffer_cooldowns(cooldown);
    index.note_reason_reoffer_cooldown_candidate(&candidate, true);
    assert_eq!(index.reason_reoffer_cooldown_deferred_count(), 0);
}

#[test]
fn partial_commit_reparses_unchanged_rearmed_file_after_held_sibling() {
    let key = "/opaque/rearmed.jsonl".to_string();
    let mut previous = ScanIndex::default();
    let mut entry = manifest_index_entry(Some("old-entity"));
    entry.scan_identity_version = Some(LOCAL_SCAN_INDEX_IDENTITY_VERSION.into());
    previous.files.insert(key.clone(), entry.clone());
    previous
        .file_snapshot_fingerprints
        .insert(key.clone(), BTreeSet::from(["old-entity".to_string()]));
    previous
        .snapshot_activity_at
        .insert("old-entity".into(), Some("2026-10-14T10:00:00Z".into()));
    let mut candidate = test_candidate(PathBuf::from(&key));
    candidate.size_bytes = entry.size_bytes;
    candidate.modified_unix_seconds = entry.modified_unix_seconds;
    candidate.modified_unix_nanos = entry.modified_unix_nanos.unwrap();
    candidate.source_file_fingerprint = entry.source_file_fingerprint.clone();
    assert_eq!(
        previous.candidate_decision(&candidate),
        CandidateDecision::Skip
    );

    let sibling = "/opaque/held.jsonl".to_string();
    previous
        .files
        .insert(sibling.clone(), manifest_index_entry(Some("old-sibling")));
    previous
        .file_snapshot_fingerprints
        .insert(sibling.clone(), BTreeSet::from(["old-sibling".into()]));
    let mut scanned = previous.clone();
    scanned
        .files
        .get_mut(&key)
        .unwrap()
        .source_file_fingerprint
        .clear();
    scanned
        .files
        .get_mut(&sibling)
        .unwrap()
        .last_snapshot_fingerprint = Some("held-sibling".into());
    scanned
        .file_snapshot_fingerprints
        .insert(sibling.clone(), BTreeSet::from(["held-sibling".into()]));
    let checkpoint = scanned.committable_subset(&previous, &BTreeSet::new(), &BTreeMap::new());
    let saved: ScanIndex =
        serde_json::from_slice(&serde_json::to_vec(&checkpoint).unwrap()).unwrap();
    assert_eq!(
        saved.candidate_decision(&candidate),
        CandidateDecision::Parse
    );
    assert_eq!(
        saved.files[&sibling].last_snapshot_fingerprint.as_deref(),
        Some("old-sibling")
    );
    assert_eq!(
        saved.file_snapshot_fingerprints[&key],
        previous.file_snapshot_fingerprints[&key]
    );
}

#[test]
fn partial_commit_grants_no_upload_context_proof_and_forces_policy_reparse() {
    let mut previous = ScanIndex::default();
    previous.files.insert(
        "/opaque/accepted.jsonl".to_string(),
        manifest_index_entry(Some("old-accepted")),
    );
    previous.files.insert(
        "/opaque/pending.jsonl".to_string(),
        manifest_index_entry(Some("old-pending")),
    );

    let mut scanned = previous.clone();
    scanned.activate_upload_context("context-b".to_string());
    scanned.files.insert(
        "/opaque/accepted.jsonl".to_string(),
        manifest_index_entry(Some("new-accepted")),
    );
    scanned.files.insert(
        "/opaque/pending.jsonl".to_string(),
        manifest_index_entry(Some("new-pending")),
    );
    let mut committable = scanned.committable_subset(
        &previous,
        &BTreeSet::from(["new-accepted".to_string()]),
        &BTreeMap::new(),
    );
    committable.mark_bounded_sweep_unsettled();

    committable.activate_upload_context("context-b".to_string());
    let mut candidate = test_candidate(PathBuf::from("/opaque/accepted.jsonl"));
    let entry = committable
        .files
        .get("/opaque/accepted.jsonl")
        .expect("accepted file is safely checkpointed");
    candidate.size_bytes = entry.size_bytes;
    candidate.modified_unix_seconds = entry.modified_unix_seconds;
    candidate.modified_unix_nanos = entry.modified_unix_nanos.unwrap_or_default();
    candidate.source_file_fingerprint = entry.source_file_fingerprint.clone();
    assert_eq!(
        committable.candidate_decision(&candidate),
        CandidateDecision::Parse,
        "an accepted page without its own context proof is re-derived"
    );
    assert!(committable.bounded_sweep_had_unsettled_upload);
}

#[test]
fn committable_subset_uses_exact_multi_entity_set_and_preserves_quarantine() {
    let accepted = "a".repeat(64);
    let quarantined = "b".repeat(64);
    // One record: each call stamps retry_after from the wall clock.
    let record = snapshot_quarantine_record(SnapshotSource::Codex);
    let mut scanned = ScanIndex::default();
    scanned.files.insert(
        "split.jsonl".to_string(),
        manifest_index_entry(Some("set-hash")),
    );
    scanned.file_snapshot_fingerprints.insert(
        "split.jsonl".to_string(),
        BTreeSet::from([accepted.clone(), quarantined.clone()]),
    );

    let committable = scanned.committable_subset(
        &ScanIndex::default(),
        &BTreeSet::from([accepted]),
        &BTreeMap::from([(quarantined.clone(), record.clone())]),
    );
    assert!(committable.files.contains_key("split.jsonl"));
    assert_eq!(
        committable.file_snapshot_fingerprints["split.jsonl"].len(),
        2
    );
    assert_eq!(
        committable.quarantined_snapshot_fingerprints,
        BTreeMap::from([(quarantined, record,)])
    );
    assert_eq!(
        committable
            .manifest(SnapshotSource::Codex, 183)
            .entity_count,
        1,
        "quarantine is checkpointed but never advertised as server-held"
    );
    let retry = scanned.committable_subset(
        &committable,
        &scanned.file_snapshot_fingerprints["split.jsonl"],
        &BTreeMap::new(),
    );
    state_v2::money_test_support::assert_selected_saves(
        scan_index_persistence::Source::Claude,
        &ScanIndex::default(),
        &[committable, retry],
    );
}

#[test]
fn snapshot_manifest_v2_matches_python_golden_byte_for_byte() {
    let golden: Value = serde_json::from_str(include_str!(
        "../../../../fixtures/snapshot-audit/snapshot-manifest-v2-golden.json"
    ))
    .expect("parse shared manifest golden");
    let mut index = ScanIndex::default();
    index.file_snapshot_fingerprints.insert(
        "late-sidecar.jsonl".to_string(),
        BTreeSet::from(["bb".to_string(), "aa".to_string()]),
    );
    index.snapshot_activity_at = SharedMap::from([
        ("aa".to_string(), Some("2026-01-01T00:00:00Z".to_string())),
        ("bb".to_string(), Some("2026-06-30T23:59:59Z".to_string())),
    ]);
    let manifest = index
        .manifest_for_window(
            SnapshotSource::Codex,
            golden["window_start"].as_str().unwrap(),
            golden["window_end"].as_str().unwrap(),
        )
        .expect("golden window");
    assert_eq!(serde_json::to_value(&manifest).unwrap(), golden);
}

#[test]
fn snapshot_manifest_v2_uses_semantic_half_open_window_not_file_mtime() {
    let inside_start = "a".repeat(64);
    let inside_late_sidecar = "b".repeat(64);
    let excluded_end = "c".repeat(64);
    let excluded_old_modified_now = "d".repeat(64);
    let mut index = ScanIndex {
        file_snapshot_fingerprints: SharedMap::from([
            (
                "old-file-modified-now.jsonl".to_string(),
                BTreeSet::from([excluded_old_modified_now.clone()]),
            ),
            (
                "late-sidecar.jsonl".to_string(),
                BTreeSet::from([inside_late_sidecar.clone(), excluded_end.clone()]),
            ),
            (
                "start.jsonl".to_string(),
                BTreeSet::from([inside_start.clone()]),
            ),
        ]),
        ..ScanIndex::default()
    };
    index.snapshot_activity_at = SharedMap::from([
        (inside_start, Some("2026-01-01T00:00:00Z".to_string())),
        (
            inside_late_sidecar,
            Some("2026-06-30T23:59:59.999999999Z".to_string()),
        ),
        (excluded_end, Some("2026-07-01T00:00:00Z".to_string())),
        (
            excluded_old_modified_now,
            Some("2025-12-31T23:59:59Z".to_string()),
        ),
    ]);
    // Deliberately future local mtime: it cannot admit an old semantic
    // entity into the server-reconstructible activity window.
    index.files.insert(
        "old-file-modified-now.jsonl".to_string(),
        ScanIndexEntry {
            codex_fragment: None,
            size_bytes: 1,
            modified_unix_seconds: u64::MAX,
            modified_unix_nanos: Some(u64::MAX),
            source_file_fingerprint: "local-mtime-is-not-membership".to_string(),
            last_snapshot_fingerprint: Some("group".to_string()),
            last_upload_body_witness: None,
            effective_upload_body_witness_revision: 0,
            scan_identity_version: Some(LOCAL_SCAN_INDEX_IDENTITY_VERSION.to_string()),
            codex_joined_member_set: None,
            codex_captured_joined_member_set: None,
            codex_protected_owner: None,
            codex_applied_tier_receipt: None,
            codex_applied_tier_receipt_required: false,
            codex_captured_tier_receipt: None,
            codex_captured_tier_receipt_required: false,
            codex_captured_uncommitted: false,
            codex_counting_v2: false,
            codex_counting_owner: None,
            opened_changed_nanos: 0,
            opened_birth_nanos: 0,
            upload_context_receipt: None,
        },
    );
    let manifest = index
        .manifest_for_window(
            SnapshotSource::Codex,
            "2026-01-01T00:00:00Z",
            "2026-07-01T00:00:00Z",
        )
        .expect("semantic window");
    assert_eq!(manifest.entity_count, 2);
}

#[test]
fn scan_index_manifest_ignores_paths_and_insertion_order() {
    // The fold is over fingerprints only. That is what makes it something
    // the server can recompute — it has the fingerprints and never sees a
    // local path — and it is also why no path can leak through the hash.
    let mut left = ScanIndex::default();
    left.files
        .insert("/one/a.jsonl".to_string(), manifest_index_entry(Some("aa")));
    left.files
        .insert("/one/b.jsonl".to_string(), manifest_index_entry(Some("bb")));
    let mut right = ScanIndex::default();
    right.files.insert(
        "/other/z.jsonl".to_string(),
        manifest_index_entry(Some("bb")),
    );
    right.files.insert(
        "/other/y.jsonl".to_string(),
        manifest_index_entry(Some("aa")),
    );

    assert_eq!(
        left.manifest(SnapshotSource::Codex, 183),
        right.manifest(SnapshotSource::Codex, 183)
    );
}

#[test]
fn batch_request_carries_the_client_report_with_its_zeros() {
    let request = valid_v6_batch_request();
    let value = serde_json::to_value(&request).expect("serialize batch");
    let report = &value["client_report"];
    assert_eq!(report["schema_version"], 1);
    let entries = report["entries"].as_array().expect("entries");
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry["reason"].as_str().expect("reason"))
            .collect::<Vec<_>>(),
        vec![
            "queue_overflow",
            "ratelimit_backoff",
            "network_error",
            "poisoned"
        ]
    );
    assert!(entries
        .iter()
        .all(|entry| entry["quantity"].as_u64() == Some(0)));
}
