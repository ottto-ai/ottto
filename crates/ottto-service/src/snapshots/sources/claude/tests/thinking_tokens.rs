//! Claude Code thinking tokens reach `reasoning_output_tokens`.
//!
//! Claude Code writes the count as `usage.output_tokens_details.thinking_tokens`,
//! a part of `output_tokens`. Fixtures are synthetic usage blocks only.
use crate::snapshots::*;
use serde_json::json;

const FAMILY_ROOT: &str = "4338a80a-f36e-4cbc-a5bb-50fc66430ba5";
const FAMILY_AGENT: &str = "b4d1585d310070d0f";

fn write_family(dir: &Path, root_thinking: Option<u64>) -> (PathBuf, PathBuf) {
    let root_path = dir.join(format!("{FAMILY_ROOT}.jsonl"));
    let root_lines = (1..=2)
        .map(|request| {
            let mut usage = json!({"input_tokens": 10, "output_tokens": 10});
            if let Some(thinking) = root_thinking {
                usage["output_tokens_details"] = json!({"thinking_tokens": thinking});
            }
            json!({"timestamp":format!("2026-08-02T07:00:0{request}Z"),"type":"assistant","sessionId":FAMILY_ROOT,"requestId":format!("req_{request}"),"message":{"model":"claude-haiku-4-5","usage":usage}})
                .to_string()
        })
        .collect::<Vec<_>>();
    fs::write(&root_path, root_lines.join("\n") + "\n").expect("write root");
    let child_dir = dir.join(FAMILY_ROOT).join("subagents");
    fs::create_dir_all(&child_dir).expect("create child dir");
    let child_path = child_dir.join(format!("agent-{FAMILY_AGENT}.jsonl"));
    let child_line = json!({"timestamp":"2026-08-02T07:00:03Z","type":"assistant","sessionId":FAMILY_ROOT,"agentId":FAMILY_AGENT,"isSidechain":true,"requestId":"req_3","message":{"model":"claude-haiku-4-5","usage":{"input_tokens":10,"output_tokens":1}}});
    fs::write(&child_path, child_line.to_string() + "\n").expect("write child");
    (root_path, child_path)
}

fn parse_member(path: &Path, fingerprint: &str) -> SnapshotItem {
    crate::snapshots::e2_pipeline_scan_fixture::parse_ordinary(
        path,
        "2026-08-02T07:01:00Z",
        fingerprint.to_string(),
    )
    .expect("parse member")
    .remove(0)
}

/// A witness made before the thinking reader is ignored on upgrade. A new
/// read still reports thinking for the same request identities.
#[test]
fn family_stored_before_thinking_reader_is_held_after_upgrade() {
    use crate::snapshots::tests::{complete_api_row, complete_trace_row, manifest_index_entry};
    let dir = std::env::temp_dir().join(format!(
        "ottto-claude-thinking-family-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos())
    ));
    fs::create_dir_all(&dir).expect("create family dir");
    let api_report = crate::claude_local_otel::ClaudeLocalOtelLoadReport {
        evidence: BTreeMap::from([(
            FAMILY_ROOT.to_string(),
            vec![
                complete_api_row(FAMILY_ROOT, "req_1", 1, 10, 10, 0),
                complete_api_row(FAMILY_ROOT, "req_2", 2, 10, 10, 0),
                complete_api_row(FAMILY_ROOT, "req_3", 3, 10, 1, 0),
            ],
        )]),
        health: Default::default(),
    };
    let trace_report = crate::claude_local_otel::ClaudeTraceOwnershipLoadReport {
        evidence: BTreeMap::from([(
            FAMILY_ROOT.to_string(),
            vec![
                complete_trace_row(FAMILY_ROOT, "req_1", ""),
                complete_trace_row(FAMILY_ROOT, "req_2", ""),
                complete_trace_row(FAMILY_ROOT, "req_3", FAMILY_AGENT),
            ],
        )]),
        ..Default::default()
    };
    // Before the upgrade: the old reader saw no thinking count.
    let (root_path, child_path) = write_family(&dir, None);
    let mut index =
        crate::snapshots::e2_pipeline_scan_fixture::ordinary_index(ScanIndex::default());
    index
        .files
        .insert(local_index_key(&root_path), manifest_index_entry(None));
    index
        .files
        .insert(local_index_key(&child_path), manifest_index_entry(None));
    let items = vec![
        parse_member(&root_path, "root-fp-1"),
        parse_member(&child_path, "child-fp-1"),
    ];
    // An upgraded store's witness, stored before the thinking reader: no
    // build proves a new one.
    assert!(index.install_stored_claude_family_witness_for_test(
        FAMILY_ROOT,
        &items,
        &api_report,
        &trace_report,
    ));
    let saved =
        crate::snapshots::e2_pipeline_scan_fixture::roundtrip_retired_claude_family_for_test(
            &dir.join("index.json"),
            &index,
            FAMILY_ROOT,
        );
    for path in [&root_path, &child_path] {
        let key = local_index_key(path);
        assert_eq!(
            saved.files[&key].source_file_fingerprint,
            index.files[&key].source_file_fingerprint,
        );
    }

    let (root_path, _) = write_family(&dir, Some(4));
    let reparsed = parse_member(&root_path, "root-fp-2");
    assert_eq!(reparsed.reasoning_output_tokens, 8);
    assert_eq!(
        reparsed.claude_usage_request_ids,
        items[0].claude_usage_request_ids
    );
    let _ = fs::remove_dir_all(dir);
}
