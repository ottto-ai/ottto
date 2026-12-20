use super::*;
use crate::snapshots::{apply_upload_policy, SnapshotUploadPolicy};

/// [behaviour] Preserve the first attachment's order and repeats. The policy
/// runs after parsing and may narrow a second time before a retry.
#[test]
fn instruction_names_follow_readable_labels() {
    let dir = crate::test_scratch::ScratchDir::new("instruction-files");
    let path = dir.join("opening.jsonl");
    let mut lines = claude_fixture_lines();
    let files = json!([
        {"type":"Project","path":"/w/repo/.claude/CLAUDE.md"},
        {"type":"Local","path":"/w/repo/CLAUDE.local.md"},
        {"type":"User","path":"/outside/AGENTS.md"},
        {"type":"Managed","path":"/w/repo/AGENTS.override.md"},
        {"type":"Nested","path":"/w/repo/.claude/rules/custom.md"},
        {"type":"Project","path":"/w/repo/.claude/CLAUDE.md"},
        {"type":"Private","path":"/outside/private.md"},
        {"type":"User","path":"/w/repo/claude.md"}
    ]);
    lines[0]["attachment"]["files"] = files;
    write_lines(&path, serde_json::from_str(CLAUDE_COMMON).unwrap(), lines);
    let original = parse_claude(&path, None);
    let wire = |items: &[SnapshotItem]| {
        serde_json::to_value(&items[0].session_start).unwrap()["instruction_files"].clone()
    };
    assert!(wire(&original).is_null());
    let mut items = original.clone();
    let source = SnapshotSource::ClaudeCode;
    apply_upload_policy(source, &mut items, SnapshotUploadPolicy::default());
    let visible = wire(&items);
    assert_eq!(
        visible["entries"][4],
        json!({
            "role":"nested","name":"custom.md","repo_path":".claude/rules/custom.md"
        })
    );
    assert_eq!(visible["entries"][6], json!({"role":"unknown"}));
    assert_eq!(visible["withheld_count"], 1);
    for (titles, labels, attribution) in [
        (true, false, true),
        (false, true, true),
        (false, false, false),
    ] {
        let policy = SnapshotUploadPolicy {
            session_titles_enabled: titles,
            workspace_labels_enabled: labels,
            session_attribution_enabled: attribution,
            ..SnapshotUploadPolicy::default()
        };
        let mut fresh = original.clone();
        for batch in [&mut fresh, &mut items] {
            apply_upload_policy(source, batch, policy);
            assert_eq!(
                wire(batch),
                json!({
                    "state":"partial","withheld_count":3,"entries":[
                        {"role":"project","name":"CLAUDE.md"},
                        {"role":"local","name":"CLAUDE.local.md"},
                        {"role":"user","name":"AGENTS.md"},
                        {"role":"managed","name":"AGENTS.override.md"},
                        {"role":"nested"},
                        {"role":"project","name":"CLAUDE.md"},
                        {"role":"unknown"},
                        {"role":"user"}
                    ]
                })
            );
        }
    }
}

/// [behaviour] A known empty attachment differs from a missing one and
/// from a source whose prelude only records combined instructions.
#[test]
fn sources_distinguish_empty_missing_and_combined() {
    let dir = crate::test_scratch::ScratchDir::new("instruction-states");
    let path = dir.join("opening.jsonl");
    for (list, state) in [(json!([]), "recorded_empty"), (Value::Null, "not_recorded")] {
        let mut lines = claude_fixture_lines();
        lines[0]["attachment"]["files"] = list;
        write_lines(&path, serde_json::from_str(CLAUDE_COMMON).unwrap(), lines);
        let mut items = parse_claude(&path, None);
        apply_upload_policy(
            SnapshotSource::ClaudeCode,
            &mut items,
            SnapshotUploadPolicy::default(),
        );
        assert_eq!(
            serde_json::to_value(&items[0].session_start).unwrap()["instruction_files"],
            json!({"state":state, "entries":[], "withheld_count":0})
        );
    }
    let mut start = measured_codex_state("combined", 1)
        .finish(true, None, CODEX_PARTS_METHOD, None, None, None)
        .unwrap();
    start.apply_instruction_policy(false, SnapshotSource::Codex.missing_instruction_files());
    assert_eq!(
        serde_json::to_value(start).unwrap()["instruction_files"],
        json!({"state":"combined", "entries":[], "withheld_count":0})
    );
}
