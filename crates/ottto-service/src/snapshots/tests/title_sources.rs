//! Session title provenance and precedence across Claude and Codex.
use super::*;
use serde_json::json;

pub(super) fn assert_title(item: &SnapshotItem, title: &str, source: &str) {
    assert_eq!(item.session_display_name.as_deref(), Some(title));
    assert_eq!(item.session_display_name_source.as_deref(), Some(source));
}

#[test]
fn codex_imported_generated_names_and_helper_prompts_are_not_explicit_renames() {
    for (record, title, source) in [
        // Importing a generated title produces the same event as a manual rename.
        (
            json!({"type":"event_msg","payload":{
                "type":"thread_name_updated",
                "thread_id":"019e253c-1111-7000-9000-aaaaaaaaaaaa",
                "thread_name":"Summarize garden notes"
            }}),
            "Summarize garden notes",
            "transcript_title",
        ),
        (
            json!({"type":"thread_name_updated","name":"Review garden plans"}),
            "Review garden plans",
            "transcript_title",
        ),
        (
            json!({"thread_name_updated":{"payload":{"name":"Legacy name"}}}),
            "Legacy name",
            "transcript_title",
        ),
        (
            json!({"type":"event_msg","payload":{"type":"user_message","message":"Helper paper-crane"}}),
            "Helper paper-crane",
            "first_prompt",
        ),
    ] {
        let transcript = format!(
            "{}\n{record}\n{}\n",
            json!({"timestamp":"2026-05-14T10:00:00Z","type":"session_meta","payload":{"id":"019e253c-1111-7000-9000-aaaaaaaaaaaa"}}),
            json!({"timestamp":"2026-05-14T10:03:00Z","type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":10,"output_tokens":4},"model":"gpt-5.5"}}}),
        );
        let item = parse_one_codex_jsonl(
            "codex-name-fallback",
            &transcript,
            "2026-05-14T10:04:00Z",
            "fp".into(),
        );
        assert_title(&item, title, source);
    }
}

#[test]
fn claude_custom_title_field_without_a_rename_keeps_transcript_source() {
    let item = parse_one_claude_jsonl(
        "claude-title-field",
        concat!(
            "{\"type\":\"user\",\"sessionId\":\"s-4\",\"customTitle\":\"Paper crane\"}\n",
            "{\"timestamp\":\"2026-07-10T10:01:00Z\",\"sessionId\":\"s-4\",\"message\":{\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":5,\"output_tokens\":2}}}\n",
        ),
        "2026-07-10T10:04:00Z",
    );
    assert_title(&item, "Paper crane", "transcript_title");
}

fn claude_custom_title_with_desktop_name(title_source: &str) -> serde_json::Value {
    let desktop = json!({"cliSessionId":"s-3","title":"Desktop name","titleSource":title_source});
    let (home, path, projects) = claude_desktop_fixture(
        "claude-explicit-rename",
        "s-3",
        &desktop.to_string(),
        concat!(
            "{\"type\":\"custom-title\",\"sessionId\":\"s-3\",\"customTitle\":\"Original name\"}\n",
            "{\"type\":\"custom-title\",\"sessionId\":\"s-3\",\"customTitle\":\"Paper crane\"}\n",
            "{\"type\":\"ai-title\",\"sessionId\":\"s-3\",\"aiTitle\":\"Generated name\"}\n",
            "{\"type\":\"summary\",\"sessionId\":\"s-3\",\"summary\":\"Summary name\"}\n",
            "{\"type\":\"custom-title\",\"sessionId\":\"s-3\",\"customTitle\":\"Untitled\"}\n",
            "{\"timestamp\":\"2026-07-10T10:01:00Z\",\"sessionId\":\"s-3\",\"message\":{\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":5,\"output_tokens\":2}}}\n",
        ),
    );
    let metadata = ClaudeTitleMetadata::load_from_roots(&[projects]);
    let item = parse_claude_code_jsonl_file_with_title_metadata(
        &path,
        "2026-07-10T10:04:00Z",
        "fp".into(),
        &metadata,
    )
    .unwrap()
    .remove(0);
    assert_eq!((item.input_tokens, item.output_tokens), (5, 2));
    fs::remove_dir_all(home).unwrap();
    serde_json::to_value(&item).unwrap()
}

#[test]
fn claude_user_desktop_rename_overrides_custom_title() {
    let wire = claude_custom_title_with_desktop_name("user");
    assert_eq!(wire["session_display_name"], "Desktop name");
    assert_eq!(wire["session_display_name_source"], "desktop_title");
}

#[test]
fn claude_latest_valid_custom_title_beats_generated_and_automatic_desktop_names() {
    let wire = claude_custom_title_with_desktop_name("auto");
    assert_eq!(wire["session_display_name"], "Paper crane");
    assert_eq!(wire["session_display_name_source"], "custom_title");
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
