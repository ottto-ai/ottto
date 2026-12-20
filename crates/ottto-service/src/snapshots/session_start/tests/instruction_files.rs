use super::*;
use crate::snapshots::{apply_upload_policy, SnapshotUploadPolicy};

/// [behaviour] Preserve the first attachment's order and repeats. The policy
/// runs after parsing and may narrow a second time before a retry.
#[test]
fn unbound_instruction_files_only_send_product_names() {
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
    for (titles, labels, attribution) in [
        (true, true, true),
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
    start.apply_instruction_policy(SnapshotSource::Codex.missing_instruction_files());
    assert_eq!(
        serde_json::to_value(start).unwrap()["instruction_files"],
        json!({"state":"combined", "entries":[], "withheld_count":0})
    );
}

/// [behaviour] A file under a non-repository cwd still has no checkout proof.
#[test]
fn non_repository_instructions_withhold_custom_names() {
    let dir = crate::test_scratch::ScratchDir::new("plain-folder");
    let path = dir.join("opening.jsonl");
    let mut common: Value = serde_json::from_str(CLAUDE_COMMON).unwrap();
    common["cwd"] = json!(dir.join("plain"));
    let mut lines = claude_fixture_lines();
    lines[0]["attachment"]["files"] =
        json!([{"type":"Project","path":dir.join("plain/custom.md")}]);
    write_lines(&path, common, lines);
    let mut items = parse_claude(&path, None);
    apply_upload_policy(
        SnapshotSource::ClaudeCode,
        &mut items,
        SnapshotUploadPolicy::default(),
    );
    assert_eq!(
        json!(items[0].session_start)["instruction_files"],
        json!({"state":"partial","withheld_count":1,"entries":[{"role":"project"}]})
    );
}

/// [behaviour] Neither call paths nor client loads can claim the reserved key.
#[test]
fn real_opening_files_never_use_the_empty_key() {
    let mut state = SessionStartState::default();
    let cwd = Some(Path::new("/repo"));
    state.open_call("read", 1, "Read");
    for raw in ["", " ", "./", " ./ ", "/repo/", "CLAUDE.md"] {
        for trusted in [true, false] {
            assert!(normalize_path(raw, cwd, trusted).is_none_or(|(k, _)| !k.is_empty()));
            state.add_call_paths("read", vec![raw], cwd, trusted);
        }
        state.note_client_load(raw, "nested_memory", 1, 2, cwd);
    }
    assert!(state.files.contains_key("CLAUDE.md"));
    assert!(!state.files.contains_key(""));
}

/// [regress] Only the list closes at request one. The other fields match
/// the v0.1.292 fixture even if the attachment follows the request.
#[test]
fn late_and_duplicate_instruction_attachments_are_ignored() {
    let dir = crate::test_scratch::ScratchDir::new("late-list");
    let path = dir.join("opening.jsonl");
    let mut legacy = Value::Null;
    for early in [true, false] {
        let mut rows = claude_fixture_lines();
        let mut late = rows.remove(0);
        if early {
            rows.insert(0, late.clone());
        }
        late["attachment"]["files"][0]["path"] = json!("AGENTS.md");
        let first = rows.iter().position(|r| r["type"] == "assistant").unwrap();
        rows.insert(first, late.clone());
        rows.insert(first + 2, late);
        write_lines(&path, serde_json::from_str(CLAUDE_COMMON).unwrap(), rows);
        let mut items = parse_claude(&path, None);
        apply_upload_policy(
            SnapshotSource::ClaudeCode,
            &mut items,
            SnapshotUploadPolicy::default(),
        );
        let wire = json!(items[0].session_start);
        if early {
            assert_eq!(
                wire["instruction_files"]["entries"],
                json!([{"role":"project"},{"role":"unknown"}])
            );
            legacy = wire;
            legacy.as_object_mut().unwrap().remove("instruction_files");
        } else {
            assert!(wire.get("instruction_files").is_none());
            assert_eq!(wire["instruction_load_cut"], false);
            assert_eq!(wire["start_chars_memory"], 8);
            assert_eq!(wire["start_chars_instructions"], 75);
            assert_eq!(wire["opening_files"][0]["instruction_segments"], 2);
            assert_eq!(wire, legacy);
        }
    }
}
