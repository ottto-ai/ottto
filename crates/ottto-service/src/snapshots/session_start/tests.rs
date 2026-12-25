//! Tests for session-start facts: what a fresh session sent first and what it
//! read in its opening window.

use super::*;
use crate::codex_prelude_footprint;
use crate::composition_kinds::shell::is_plain_path;
use crate::session_attribution::{SessionAttributionContext, SESSION_ATTRIBUTION_HMAC_KEY_VERSION};
use crate::snapshots::{
    parse_claude_code_jsonl_file_with_title_metadata_and_attribution, parse_codex_jsonl_file,
    ClaudeTitleMetadata, SnapshotItem, SnapshotSource,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::json;

const SALT: [u8; 32] = [0x5a; 32];

fn write_lines(path: &Path, common: Value, lines: Vec<Value>) {
    let body = lines
        .into_iter()
        .map(|mut line| {
            for (key, value) in common.as_object().expect("common fields") {
                line[key] = value.clone();
            }
            line.to_string()
        })
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(path, body + "\n").expect("write fixture");
}

/// Takes the measured fingerprint out after checking its shape: 16
/// lowercase hex of the device-salted config digest.
fn take_fingerprint(start: &mut Value) -> Value {
    let fingerprint = start
        .as_object_mut()
        .expect("session_start object")
        .remove("start_config_fingerprint")
        .expect("config fingerprint");
    let text = fingerprint.as_str().expect("fingerprint string");
    assert_eq!(text.len(), 16);
    assert!(text
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
    fingerprint
}

/// The accessor agrees with the uploaded body, and both with `expected`.
fn assert_start_verdict(item: &SnapshotItem, expected: StartVerdict) {
    assert_eq!(uploaded_start_verdict(item), expected, "uploaded body");
    assert_eq!(session_start_verdict(item), expected, "accessor");
}

fn attribution_context(dir: &Path) -> SessionAttributionContext {
    SessionAttributionContext::from_activity_hint(
        SnapshotSource::ClaudeCode,
        dir,
        true,
        Some(&URL_SAFE_NO_PAD.encode([11u8; 32])),
        Some(SESSION_ATTRIBUTION_HMAC_KEY_VERSION),
    )
    .expect("attribution context")
}

fn parse_claude(path: &Path, attribution: Option<&SessionAttributionContext>) -> Vec<SnapshotItem> {
    parse_claude_code_jsonl_file_with_title_metadata_and_attribution(
        path,
        "2026-10-18T10:05:00Z",
        "file-fingerprint".to_string(),
        &ClaudeTitleMetadata::default(),
        attribution,
    )
    .expect("parse")
}

const CLAUDE_COMMON: &str = r#"{"sessionId": "ss-claude-1", "cwd": "/w/repo", "version": "2.1.300", "timestamp": "2026-10-18T10:00:00Z"}"#;

impl SessionStartState {
    /// `finish_in` for a session without a folder.
    pub(in crate::snapshots) fn finish(
        self,
        fresh_start: bool,
        first_turn_context_tokens: Option<u64>,
        method: &'static str,
        attribution: Option<&SessionAttributionContext>,
        device_salt: Option<&[u8; 32]>,
        counted_sizes: Option<[Option<u64>; 3]>,
    ) -> Option<SnapshotSessionStart> {
        self.finish_in(
            None,
            fresh_start,
            first_turn_context_tokens,
            method,
            attribution,
            device_salt,
            counted_sizes,
        )
    }
}

/// Puts empty files, each with its folders, under `dir`.
fn put_files(dir: &Path, names: &[&str]) {
    for name in names {
        let path = dir.join(name);
        std::fs::create_dir_all(path.parent().expect("folder")).expect("folder");
        std::fs::write(path, "").expect("file");
    }
}

/// Requests 1-3 of a fresh Claude session; responses end at lines 6, 10
/// and 12.
fn claude_fixture_lines() -> Vec<Value> {
    let usage = |input: u64, read: u64, output: u64| json!({"input_tokens": input, "cache_read_input_tokens": read, "output_tokens": output});
    vec![
        json!({"type": "attachment", "attachment": {"type": "instructions", "files": [
            {"type": "Project", "content": "Read docs/guide.md first."},
            {"type": "AutoMem", "content": "mem note"}]}}),
        json!({"type": "user", "message": {"role": "user", "content": "hello \u{1f600}"}}),
        json!({"type": "api-request-shape", "shapeHash": "s1", "shape": {
            "system": [{"type": "text", "text": "You are Claude."}],
            "tools": [{"name": "Read"}]}}),
        json!({"type": "api-request-blob", "hash": "b1", "message": {"role": "user", "content": [
            {"type": "text", "text": "<system-reminder>\nCodebase and user instructions Read docs/guide.md first. mem note"},
            {"type": "text", "text": "hello \u{1f600}"},
            {"type": "tool_addition", "tool": {"name": "mcp__x__y"}}]}}),
        json!({"type": "api-request-blob", "hash": "b2", "message": {"role": "system", "content": [
            {"type": "text", "text": "intro\n# Environment cwd"}]}}),
        json!({"type": "api-request", "shapeHash": "s1", "tail": ["b1", "b2"]}),
        json!({"type": "assistant", "requestId": "r1", "message": {"id": "m1", "role": "assistant", "model": "claude-fable-5-1",
            "usage": {"input_tokens": 10, "cache_read_input_tokens": 100, "cache_creation_input_tokens": 50,
                "cache_creation": {"ephemeral_5m_input_tokens": 20, "ephemeral_1h_input_tokens": 30}, "output_tokens": 7},
            "content": [
                {"type": "tool_use", "id": "t1", "name": "Read", "input": {"file_path": "/w/repo/docs/guide.md"}},
                {"type": "tool_use", "id": "t2", "name": "Bash", "input": {"command": "cat docs/guide.md README.md"}}]}}),
        json!({"type": "user", "message": {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t1", "content": "abcdefghij"},
            {"type": "tool_result", "tool_use_id": "t2", "content": [{"type": "text", "text": "0123456789AB"}]}]}}),
        json!({"type": "attachment", "attachment": {"type": "nested_memory", "path": "/w/repo/src/CLAUDE.md", "content": "nested!"}}),
        json!({"type": "attachment", "attachment": {"type": "read_truncation_notice", "toolUseID": "t1"}}),
        json!({"type": "assistant", "requestId": "r2", "message": {"id": "m2", "role": "assistant", "model": "claude-fable-5-1",
            "usage": usage(5, 300, 3),
            "content": [{"type": "tool_use", "id": "t3", "name": "Read", "input": {"file_path": "/other/docs/guide.md"}}]}}),
        json!({"type": "user", "message": {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t3", "content": "xyz"}]}}),
        // Request 3 is cache-only (no uncached input) and still counts.
        json!({"type": "assistant", "requestId": "r3", "message": {"id": "m3", "role": "assistant", "model": "claude-fable-5-1",
            "usage": usage(0, 400, 2), "content": [{"type": "text", "text": "done"}]}}),
    ]
}

#[test]
fn claude_fixture_yields_exact_session_start() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-claude");
    let path = dir.join("ss-claude-1.jsonl");
    write_lines(
        &path,
        serde_json::from_str(CLAUDE_COMMON).unwrap(),
        claude_fixture_lines(),
    );
    let context = attribution_context(&dir);
    let items = parse_claude(&path, Some(&context));
    assert_start_verdict(&items[0], StartVerdict::Measured);
    let parsed = items[0].session_start.clone().expect("session_start");
    // Nothing identifies a file until the upload policy is applied.
    assert!(parsed.opening_files.is_empty());
    assert_eq!(parsed.opening_file_overflow, Some(3));
    let mut start = (*parsed).clone();
    start.apply_upload_policy(true, true);
    // The policy releases the local candidates (no duplicate retention).
    assert!(start.file_candidates.is_empty());
    let mut actual = serde_json::to_value(&start).expect("serialize");
    let fingerprint = take_fingerprint(&mut actual);
    let outside_hash = context
        .opaque_id("opening_path", "/other/docs/guide.md")
        .expect("hash");
    assert!(outside_hash.starts_with("hmac-sha256:v1:"));
    assert_eq!(
        actual,
        json!({
            "client_version": "2.1.300",
            "user_turn_count": 1,
            "first_request_uncached_input_tokens": 10,
            "first_request_cache_read_tokens": 100,
            "first_request_cache_write_5m_tokens": 20,
            "first_request_cache_write_1h_tokens": 30,
            "opening_request_count": 3,
            "request_2_context_tokens": 305,
            "request_3_context_tokens": 400,
            "opening_output_tokens": 10,
            "opening_tool_calls": 3,
            "opening_truncated_outputs": 1,
            "opening_files": [
                {"request": 2, "tool": "Read", "repo_path": "docs/guide.md", "chars": 16, "reads": 2,
                    "instruction_segments": 2, "client_loaded": false, "truncated": true},
                {"request": 2, "tool": "nested_memory", "repo_path": "src/CLAUDE.md", "chars": 7, "reads": 1,
                    "instruction_segments": 0, "client_loaded": true, "truncated": false},
                {"request": 3, "tool": "Read", "path_hash": outside_hash, "ext": "md", "chars": 3, "reads": 1,
                    "instruction_segments": 2, "client_loaded": false, "truncated": false}
            ],
            "opening_file_overflow": 0,
            "instruction_load_cut": false,
            "start_parts_method": "cc_wire_v1",
            "start_chars_tools": 16,
            // Measured: request 1 sent no MCP tool in full.
            "start_chars_mcp_schemas": 0,
            "start_chars_system": 15,
            "start_chars_instructions": 75,
            "start_chars_memory": 8,
            "start_chars_skills": 0,
            "start_chars_agents": 0,
            "start_chars_mcp_names": 21,
            "start_chars_mcp_instructions": 0,
            "start_chars_hooks_env": 17,
            // "hello " + one astral emoji = 6 + 2 UTF-16 units.
            "start_chars_prompt": 8,
            "start_chars_other": 6
        })
    );
    // Request-1 parts reconcile with the first request's usage.
    assert_eq!(items[0].first_turn_context_tokens, Some(10 + 100 + 20 + 30));
    // Labels off: every entry travels hashed, no plain path.
    let mut hashed = (*parsed).clone();
    hashed.apply_upload_policy(false, true);
    assert_eq!(hashed.opening_files.len(), 3);
    assert_eq!(hashed.opening_file_overflow, Some(0));
    assert!(hashed
        .opening_files
        .iter()
        .all(|file| file.repo_path.is_none() && file.path_hash.is_some()));
    // A later, narrower application can only withhold more.
    hashed.apply_upload_policy(false, false);
    assert!(hashed.opening_files.is_empty());
    assert_eq!(hashed.opening_file_overflow, Some(3));
    // The same configuration text yields the same fingerprint.
    let reparsed = parse_claude(&path, None);
    let reparsed = reparsed[0].session_start.clone().expect("session_start");
    assert_eq!(
        reparsed.start_config_fingerprint.as_deref(),
        fingerprint.as_str()
    );
    // Without attribution the outside file has no identity to send.
    let mut without_attribution = reparsed;
    without_attribution.apply_upload_policy(true, true);
    assert_eq!(without_attribution.opening_files.len(), 2);
    assert_eq!(without_attribution.opening_file_overflow, Some(1));
}

/// The fixture's request 1 with a built-in tool, an MCP tool sent in full and
/// two deferred tools (one MCP, one built-in).
fn claude_mcp_fixture_lines() -> Vec<Value> {
    let mut lines = claude_fixture_lines();
    lines[2] = json!({"type": "api-request-shape", "shapeHash": "s1", "shape": {
        "system": [{"type": "text", "text": "You are Claude."}],
        "tools": [
            {"name": "Read"},
            {"name": "mcp__docs__search", "description": "Search the docs.", "input_schema": {"type": "object"}},
            {"name": "mcp__docs__fetch", "defer_loading": true},
            {"name": "ToolSearch", "defer_loading": true}]}});
    lines
}

/// `start_chars_mcp_schemas` is the part of `start_chars_tools` that is MCP
/// tools sent in full: a deferred tool counts in the tools only. It is a
/// number with no names, so it travels with labels and attribution off.
#[test]
fn mcp_schemas_count_only_mcp_tools_sent_in_full() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-mcp");
    let path = dir.join("ss-claude-mcp.jsonl");
    write_lines(
        &path,
        serde_json::from_str(CLAUDE_COMMON).unwrap(),
        claude_mcp_fixture_lines(),
    );
    let items = parse_claude(&path, Some(&attribution_context(&dir)));
    assert_start_verdict(&items[0], StartVerdict::Measured);
    let mut start = (*items[0].session_start.clone().expect("session_start")).clone();
    // Built-in 16, MCP in full 100, deferred MCP 51, deferred built-in 45.
    assert_eq!(start.start_chars_tools, Some(16 + 100 + 51 + 45));
    assert_eq!(start.start_chars_mcp_schemas, Some(100));
    start.apply_upload_policy(false, false);
    let mut actual = serde_json::to_value(&start).expect("serialize");
    take_fingerprint(&mut actual);
    assert_eq!(
        actual,
        json!({
            "client_version": "2.1.300",
            "user_turn_count": 1,
            "first_request_uncached_input_tokens": 10,
            "first_request_cache_read_tokens": 100,
            "first_request_cache_write_5m_tokens": 20,
            "first_request_cache_write_1h_tokens": 30,
            "opening_request_count": 3,
            "request_2_context_tokens": 305,
            "request_3_context_tokens": 400,
            "opening_output_tokens": 10,
            "opening_tool_calls": 3,
            "opening_truncated_outputs": 1,
            "opening_file_overflow": 3,
            "instruction_load_cut": false,
            "start_parts_method": "cc_wire_v1",
            "start_chars_tools": 212,
            "start_chars_mcp_schemas": 100,
            "start_chars_system": 15,
            "start_chars_instructions": 75,
            "start_chars_memory": 8,
            "start_chars_skills": 0,
            "start_chars_agents": 0,
            "start_chars_mcp_names": 21,
            "start_chars_mcp_instructions": 0,
            "start_chars_hooks_env": 17,
            "start_chars_prompt": 8,
            "start_chars_other": 6
        })
    );
}

/// [regress] A copied opening supplies no roster. Compaction and a later
/// shape in an owned session leave the original image opening's row intact.
#[test]
fn copied_and_compacted_claude_sessions_keep_only_the_owned_opening() {
    let mut opening = claude_mcp_fixture_lines();
    opening[3]["message"]["content"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"image"}));
    let inherited: Vec<Value> = opening
        .iter()
        .cloned()
        .enumerate()
        .map(|(i, mut line)| {
            if i < 7 {
                line["forkedFrom"] =
                    json!({"sessionId":"original", "messageUuid":format!("original-{i}")});
            }
            line
        })
        .collect();
    let replacement_tool = json!({"name":"mcp__later__run"});
    let mut replacement = opening[2..6].to_vec();
    replacement[0]["shapeHash"] = json!("s2");
    replacement[0]["shape"]["tools"] = json!([replacement_tool.clone()]);
    replacement[3]["shapeHash"] = json!("s2");

    let mut fresh_replacement = opening.clone();
    fresh_replacement.splice(2..6, replacement.clone());
    let mut compacted = opening.clone();
    let boundary = json!({"type":"system","subtype":"compact_boundary",
        "compactMetadata":{"preTokens":160,"postTokens":80}});
    compacted.splice(7..7, std::iter::once(boundary).chain(replacement));
    let dir = crate::test_scratch::ScratchDir::new("claude-image-opening");
    let rows = |name: &str, lines| {
        let path = dir.join(name);
        write_lines(&path, serde_json::from_str(CLAUDE_COMMON).unwrap(), lines);
        let items = parse_claude(&path, None);
        let mut start = items[0].session_start.as_deref().unwrap().clone();
        start.apply_mcp_upload_policy(true);
        serde_json::to_value(start).unwrap()["start_mcp_servers"].clone()
    };
    let owned = rows("owned.jsonl", opening);
    assert_eq!(
        owned,
        json!([{"server":"docs","full_count":1,"full_chars":100,"instructions_chars":0}])
    );
    assert_eq!(
        rows("fresh-replacement.jsonl", fresh_replacement),
        json!([{"server":"later","full_count":1,"full_chars":json_units(&replacement_tool),
            "instructions_chars":0}])
    );
    assert_eq!(rows("compacted.jsonl", compacted), owned);
    assert_eq!(rows("copied.jsonl", inherited), Value::Null);
}

/// [regress] An image or document in request 1's user prompt keeps the
/// split: the prompt counts its text only and the blocks are counted apart,
/// also across a checkpoint (the opening-settings fact). A prompt without
/// them sends no count, and media outside a user message still refuses it.
#[test]
fn request_one_media_blocks_keep_the_split() {
    use crate::durable_tail_codec::{Dec, Durable, Enc};
    let text = json!({"type":"text", "text":"look"});
    let start = |role: &str, content: Vec<Value>| {
        let mut state = SessionStartState::default();
        for line in [
            json!({"type":"api-request-shape", "shapeHash":"s", "shape":{"tools":[]}}),
            json!({"type":"api-request-blob", "hash":"blob",
                "message":{"role":role, "content":content}}),
            json!({"type":"api-request", "shapeHash":"s", "tail":["blob"]}),
        ] {
            state.observe_claude_line(&line, 0, None);
        }
        let body = Enc::count_write(1 << 20, |e| state.put(e)).unwrap();
        let fact = Enc::count_write(1 << 20, |e| state.put_opening_fact(e)).unwrap();
        let mut restored = SessionStartState::take(&mut Dec::new(&body)).unwrap();
        let mut d = Dec::new(&fact);
        restored
            .take_opening_fact(&mut d, state.has_mcp_schemas())
            .unwrap();
        if state.has_start_media_blocks() {
            restored.take_start_media_blocks(&mut d).unwrap();
        }
        d.finish().unwrap();
        let start = restored.finish(true, None, CLAUDE_PARTS_METHOD, None, None, None);
        serde_json::to_value(start).unwrap()
    };
    for (content, prompt) in [
        (vec![json!({"type":"image"}), text.clone()], 4),
        (vec![text.clone(), json!({"type":"document"})], 4),
        (vec![json!({"type":"image"})], 0),
    ] {
        let start = start("user", content);
        assert_eq!(start["start_parts_method"], CLAUDE_PARTS_METHOD, "{start}");
        assert_eq!(start["start_chars_prompt"], prompt, "{start}");
        assert_eq!(start["start_prompt_media_blocks"], 1, "{start}");
    }
    let plain = start("user", vec![text.clone()]);
    assert_eq!(plain["start_chars_prompt"], 4);
    assert!(plain.get("start_prompt_media_blocks").is_none());
    let system = start("system", vec![json!({"type":"image"})]);
    assert!(system.get("start_parts_method").is_none(), "{system}");
    assert!(system.get("start_prompt_media_blocks").is_none());
}

/// Unknown, never 0, when request 1 is not fully recorded: no shape record,
/// or no request record.
#[test]
fn mcp_schemas_are_unknown_without_a_recorded_request_one() {
    let mut no_shape = claude_mcp_fixture_lines();
    no_shape.remove(2);
    let mut no_request = claude_mcp_fixture_lines();
    no_request.remove(5);
    let dir = crate::test_scratch::ScratchDir::new("session-start-mcp-unknown");
    for (name, lines) in [("no-shape", no_shape), ("no-request", no_request)] {
        let path = dir.join(format!("ss-claude-{name}.jsonl"));
        write_lines(&path, serde_json::from_str(CLAUDE_COMMON).unwrap(), lines);
        let items = parse_claude(&path, None);
        let start = items[0]
            .session_start
            .clone()
            .expect("the window is measured");
        assert_eq!(start.start_chars_tools, None, "{name}");
        assert_eq!(start.start_chars_mcp_schemas, None, "{name}");
    }
}

/// A checkpoint between request 1's shape and its request record keeps the
/// staged count in the opening-settings fact, never in the record body, and
/// the restored state measures what an uninterrupted pass does. A fact
/// written before this field existed (v1) leaves it unknown beside the
/// measured tools.
#[test]
fn mcp_schemas_survive_a_checkpoint_across_request_one() {
    use crate::durable_tail_codec::{Dec, Durable, Enc};
    let lines = claude_mcp_fixture_lines();
    let cwd = Some(Path::new("/w/repo"));
    let observe = |state: &mut SessionStartState, lines: &[Value]| {
        for line in lines {
            state.observe_claude_line(line, 0, cwd);
        }
    };
    let mut whole = SessionStartState::default();
    observe(&mut whole, &lines[..6]);
    assert_eq!(whole.mcp_schemas, Some(100));

    let mut staged = SessionStartState::default();
    observe(&mut staged, &lines[..5]);
    assert_eq!(staged.mcp_schemas, Some(100));
    assert!(staged.has_opening_fact() && staged.has_mcp_schemas());
    let body = Enc::count_write(1 << 20, |e| staged.put(e)).unwrap();
    let mut without = staged.clone();
    without.mcp_schemas = None;
    assert_eq!(
        Enc::count_write(1 << 20, |e| without.put(e)).unwrap(),
        body,
        "not in the body"
    );
    let restore = |fact: &[u8], with_mcp_schemas: bool| {
        let mut restored = SessionStartState::take(&mut Dec::new(&body)).unwrap();
        assert_eq!(restored.mcp_schemas, None);
        let mut d = Dec::new(fact);
        restored
            .take_opening_fact(&mut d, with_mcp_schemas)
            .unwrap();
        d.finish().unwrap();
        observe(&mut restored, &lines[5..6]);
        restored
    };
    let fact = Enc::count_write(1 << 20, |e| staged.put_opening_fact(e)).unwrap();
    let old_fact = Enc::count_write(1 << 20, |e| without.put_opening_fact(e)).unwrap();
    assert_eq!(fact[..old_fact.len()], old_fact[..], "v2 appends to v1");
    let resumed = restore(&fact, true);
    assert_eq!(resumed.mcp_schemas, whole.mcp_schemas);
    assert_eq!(resumed.parts, whole.parts);

    let upgraded = restore(&old_fact, false);
    assert_eq!(upgraded.mcp_schemas, None);
    let start = upgraded
        .finish(true, None, CLAUDE_PARTS_METHOD, None, None, None)
        .expect("measured");
    assert_eq!(start.start_chars_tools, Some(212));
    assert_eq!(start.start_chars_mcp_schemas, None);

    // A user image in request 1. One pass keeps the split and its count. A
    // v1 checkpoint (an older build) after the shape cannot keep the count,
    // so the resumed request 1 sends no split rather than one without it.
    let mut image_lines = lines.clone();
    image_lines[3]["message"]["content"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type": "image"}));
    let finish = |state: SessionStartState| {
        state
            .finish(true, None, CLAUDE_PARTS_METHOD, None, None, None)
            .unwrap_or_default()
    };
    let mut one_pass = SessionStartState::default();
    observe(&mut one_pass, &image_lines[..6]);
    let start = finish(one_pass);
    assert_eq!(start.start_parts_method, Some(CLAUDE_PARTS_METHOD));
    assert_eq!(start.start_prompt_media_blocks, Some(1));
    let mut early = SessionStartState::default();
    observe(&mut early, &image_lines[..3]);
    early.mcp_schemas = None;
    let early_body = Enc::count_write(1 << 20, |e| early.put(e)).unwrap();
    let early_fact = Enc::count_write(1 << 20, |e| early.put_opening_fact(e)).unwrap();
    let mut resumed = SessionStartState::take(&mut Dec::new(&early_body)).unwrap();
    let mut d = Dec::new(&early_fact);
    resumed.take_opening_fact(&mut d, false).unwrap();
    d.finish().unwrap();
    observe(&mut resumed, &image_lines[3..6]);
    let start = finish(resumed);
    assert_eq!(start.start_parts_method, None);
    assert_eq!(start.start_chars_prompt, None);
    assert_eq!(start.start_prompt_media_blocks, None);
}

#[test]
fn partial_windows_send_only_reached_requests() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-partial");
    // Ends after response 1 and its tool results, then after response 2.
    for (end, count) in [(10, 1), (12, 2)] {
        let path = dir.join(format!("ss-claude-partial-{count}.jsonl"));
        let mut lines = claude_fixture_lines();
        lines.truncate(end);
        write_lines(&path, serde_json::from_str(CLAUDE_COMMON).unwrap(), lines);
        let items = parse_claude(&path, None);
        let mut start = (*items[0].session_start.clone().expect("session_start")).clone();
        start.apply_upload_policy(true, true);
        assert_eq!(start.opening_request_count, Some(count));
        assert_eq!(start.request_3_context_tokens, None);
        assert_eq!(start.opening_file_overflow, Some(0));
        // Admission drops a row beyond the count; none is sent.
        assert!(start
            .opening_files
            .iter()
            .all(|file| u64::from(file.request) <= count));
        if count == 1 {
            assert_eq!(start.request_2_context_tokens, None);
            assert!(start.opening_files.is_empty());
            assert_eq!(start.opening_tool_calls, Some(2));
            assert_eq!(start.opening_truncated_outputs, Some(0));
        } else {
            assert_eq!(start.request_2_context_tokens, Some(305));
            let shown = start
                .opening_files
                .iter()
                .map(|file| file.repo_path.as_deref())
                .collect::<Vec<_>>();
            assert_eq!(shown, [Some("docs/guide.md"), Some("src/CLAUDE.md")]);
            assert_eq!(start.opening_tool_calls, Some(3));
            assert_eq!(start.opening_truncated_outputs, Some(1));
        }
    }
}

/// A file read in request 2 and again in an unreached request 3 reports
/// only its request-2 observation.
#[test]
fn later_observations_of_a_file_wait_for_their_request() {
    let cwd = Path::new("/w/repo");
    let mut state = SessionStartState {
        instructions: Some("See docs/guide.md".to_string()),
        ..SessionStartState::default()
    };
    let read = |id: &str| {
        json!({"type": "assistant", "message": {"content": [
            {"type": "tool_use", "id": id, "name": "Read", "input": {"file_path": "/w/repo/docs/guide.md"}}]}})
    };
    let result = |id: &str, text: &str| {
        json!({"type": "user", "message": {"content": [
            {"type": "tool_result", "tool_use_id": id, "content": text}]}})
    };
    state.observe_claude_line(&read("t1"), 1, Some(cwd));
    state.observe_claude_line(&result("t1", "abcd"), 1, Some(cwd));
    state.observe_claude_line(&read("t2"), 2, Some(cwd));
    state.observe_claude_line(&result("t2", "efghij"), 2, Some(cwd));
    state.observe_claude_line(
        &json!({"type": "attachment", "attachment": {"type": "read_truncation_notice", "toolUseID": "t2"}}),
        2,
        Some(cwd),
    );
    state.note_claude_response(0, &UsageTotals::default(), 1, 1);
    state.note_claude_response(1, &UsageTotals::default(), 2, 1);
    let mut start = state
        .finish(true, None, CLAUDE_PARTS_METHOD, None, Some(&SALT), None)
        .expect("measured");
    start.apply_upload_policy(true, false);
    assert_eq!(start.opening_request_count, Some(2));
    assert_eq!(start.opening_truncated_outputs, Some(0));
    assert_eq!(
        start.opening_files,
        [SnapshotOpeningFile {
            request: 2,
            tool: "Read".to_string(),
            repo_path: Some("docs/guide.md".to_string()),
            chars: 4,
            reads: 1,
            instruction_segments: 2,
            ..SnapshotOpeningFile::default()
        }]
    );
}

/// [behaviour] Only a positive, reconciled first-turn total proves a breakdown.
#[test]
fn opening_request_breakdown_requires_an_exact_first_turn() {
    for (context_tokens, parts_reconcile, first_turn, expected) in [
        (10, true, Some(10), true),
        (10, true, Some(11), false),
        (0, true, Some(0), false),
        (10, true, None, false),
        (10, false, Some(10), false),
    ] {
        let request = OpeningRequest {
            context_tokens,
            parts_reconcile,
            ..OpeningRequest::default()
        };
        assert_eq!(request.has_first_turn_breakdown(first_turn), expected);
    }
}

#[test]
fn single_iteration_context_omits_unreconciled_first_request_parts() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-iteration");
    let path = dir.join("ss-claude-iteration.jsonl");
    write_lines(
        &path,
        serde_json::from_str(CLAUDE_COMMON).unwrap(),
        vec![
            json!({"type": "user", "message": {"role": "user", "content": "hi"}}),
            json!({"type": "assistant", "requestId": "r1", "message": {"id": "m1", "role": "assistant", "model": "claude-fable-5-1",
                "usage": {"input_tokens": 150, "cache_read_input_tokens": 0, "output_tokens": 1,
                    "iterations": [{"input_tokens": 100, "cache_read_input_tokens": 200}]},
                "content": [{"type": "text", "text": "ok"}]}}),
        ],
    );
    let items = parse_claude(&path, None);
    // The item's first turn is the iteration's context (300); billing takes
    // each kind's larger figure (150 + 200), so the parts don't reconcile.
    assert_eq!(items[0].first_turn_context_tokens, Some(300));
    let start = items[0].session_start.clone().expect("session_start");
    assert_eq!(start.opening_request_count, Some(1));
    assert_eq!(start.first_request_uncached_input_tokens, None);
    assert_eq!(start.first_request_cache_read_tokens, None);
    assert_eq!(start.first_request_cache_write_5m_tokens, None);
    assert_eq!(start.first_request_cache_write_1h_tokens, None);
}

const CODEX_SESSION: &str = "019e253c-7777-7000-9000-aaaaaaaaaaaa";

fn codex_token_count(total: (u64, u64, u64), last: (u64, u64, u64)) -> Value {
    let usage = |(input, cached, output): (u64, u64, u64)| json!({"input_tokens": input, "cached_input_tokens": cached, "output_tokens": output});
    json!({"type": "event_msg", "payload": {"type": "token_count", "info": {
        "total_token_usage": usage(total), "last_token_usage": usage(last), "model": "gpt-5.5"}}})
}

fn codex_call(id: &str) -> Value {
    json!({"type": "response_item", "payload": {"type": "function_call", "name": "exec_command", "call_id": id, "arguments": "{}"}})
}

fn codex_message(role: &str, blocks: &[(&str, &str)]) -> Value {
    json!({"type": "response_item", "payload": {"type": "message", "role": role,
        "content": blocks.iter().map(|(_, text)| json!({"type": "input_text", "text": text})).collect::<Vec<_>>(),
        "internal_chat_message_metadata_passthrough": {"content_item_kinds":
            blocks.iter().map(|(kind, _)| *kind).collect::<Vec<_>>()}}})
}

fn write_codex(dir: &Path, name: &str, lines: Vec<Value>) -> std::path::PathBuf {
    let path = dir.join(format!("rollout-2026-10-18T10-00-00-{name}.jsonl"));
    write_lines(&path, json!({"timestamp": "2026-10-18T10:00:00Z"}), lines);
    path
}

#[test]
fn codex_fixture_yields_exact_session_start() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-codex");
    put_files(&dir, &["docs/guide.md"]);
    let cwd = dir.to_str().expect("utf-8");
    let path = write_codex(
        &dir,
        CODEX_SESSION,
        vec![
            json!({"type": "session_meta", "payload": {"id": CODEX_SESSION, "cwd": cwd, "cli_version": "0.160.0",
                "base_instructions": {"text": "BASE instructions"}}}),
            codex_message(
                "developer",
                &[
                    (codex_prelude_footprint::BASE_INSTRUCTIONS_KIND, "BASE instructions"),
                    ("permissions.instructions", "<permissions>p</permissions>"),
                ],
            ),
            codex_message(
                "user",
                &[
                    (codex_prelude_footprint::AGENTS_MD_KIND, "# AGENTS.md instructions for /w/repo\n\n<INSTRUCTIONS>\nSee docs/guide.md\n</INSTRUCTIONS>"),
                    (codex_prelude_footprint::HOST_SKILLS_KIND, "<skills>s</skills>"),
                    ("user.text", "fix it"),
                ],
            ),
            json!({"type": "world_state", "payload": {"full": true, "state": {
                "agents_md": {"directory": "/w/repo", "text": "See docs/guide.md"}}}}),
            json!({"type": "response_item", "payload": {"type": "additional_tools", "tools": [{"name": "x"}]}}),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "turn-1"}}),
            codex_call("c1"),
            json!({"type": "event_msg", "payload": {"type": "exec_command_end", "call_id": "c1", "cwd": cwd, "parsed_cmd": [
                {"type": "read", "cmd": "cat docs/guide.md", "name": "guide.md", "path": "docs/guide.md"}]}}),
            json!({"type": "response_item", "payload": {"type": "function_call_output", "call_id": "c1",
                "output": "Warning: truncated output\nabc"}}),
            codex_token_count((1000, 800, 50), (1000, 800, 50)),
            // A re-emitted record is not a second request.
            codex_token_count((1000, 800, 50), (1000, 800, 50)),
            codex_call("c2"),
            json!({"type": "event_msg", "payload": {"type": "exec_command_end", "call_id": "c2", "parsed_cmd": [
                {"type": "unknown", "cmd": format!("sed -n 1,5p {cwd}/docs/guide.md")}]}}),
            json!({"type": "response_item", "payload": {"type": "function_call_output", "call_id": "c2", "output": "0123456789"}}),
            codex_token_count((2100, 1800, 80), (1100, 1000, 30)),
            codex_token_count((3300, 2900, 100), (1200, 1100, 20)),
            json!({"type":"event_msg","payload":{"type":"task_complete","turn_id":"turn-1"}}),
        ],
    );
    let items = parse_codex_jsonl_file(&path, "2026-10-18T10:05:00Z", "file-fingerprint".into())
        .expect("parse");
    assert_start_verdict(&items[0], StartVerdict::Measured);
    let mut start = items[0].session_start.clone().expect("session_start");
    start.apply_upload_policy(true, false);
    let mut actual = serde_json::to_value(&start).expect("serialize");
    take_fingerprint(&mut actual);
    assert_eq!(
        actual,
        json!({
            "client_version": "0.160.0",
            "user_turn_count": 1,
            // A tool output before request 1's first usage, and no native
            // usage record: request 1 is unproven, so its breakdown is not
            // sent (the signed change; before, 200 uncached and 800 read).
            "start_tokens_unavailable": "request1_unproven",
            "opening_request_count": 3,
            "request_2_context_tokens": 1100,
            "request_3_context_tokens": 1200,
            "opening_output_tokens": 80,
            "opening_tool_calls": 2,
            "opening_truncated_outputs": 1,
            "opening_files": [
                {"request": 2, "tool": "exec_command", "repo_path": "docs/guide.md", "chars": 39, "reads": 2,
                    "instruction_segments": 2, "client_loaded": false, "truncated": true}
            ],
            "opening_file_overflow": 0,
            "start_parts_method": "codex_items_v1",
            "start_chars_tools": 13,
            "start_chars_system": 17,
            "start_chars_instructions": 86,
            "start_chars_memory": 0,
            "start_chars_skills": 18,
            "start_chars_agents": 0,
            "start_chars_mcp_names": 0,
            "start_chars_mcp_instructions": 0,
            "start_chars_hooks_env": 28,
            "start_chars_prompt": 6,
            "start_chars_other": 0
        })
    );
    assert_eq!(items[0].first_turn_context_tokens, Some(1000));
}

/// The snapshot pass and the footprint reader see one prelude: the same
/// rows through `parse_prelude` and through the snapshot's decoded-line
/// hooks give the same parse, and the wire parts are its counts.
#[test]
fn codex_prelude_parity_between_reader_and_decoded_lines() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-codex-parity");
    put_files(&dir, &["docs/guide.md"]);
    let cwd: &Path = &dir;
    let rows = |malformed: bool| {
        let mut rows = vec![
            json!({"type": "session_meta", "payload": {"id": CODEX_SESSION, "cwd": cwd, "cli_version": "0.160.0",
                "base_instructions": "BASE"}}),
            codex_message("developer", &[("permissions.instructions", "PERMS")]),
            // The rendered copy differs from the loaded body in world_state.
            codex_message(
                "user",
                &[
                    (codex_prelude_footprint::AGENTS_MD_KIND, "# AGENTS.md instructions for /w/repo\n\n<INSTRUCTIONS>\nWRAPPED copy\n</INSTRUCTIONS>"),
                    ("environments.environment_context", "<env/>"),
                ],
            ),
            json!({"type": "world_state", "payload": {"full": true, "state": {
                "agents_md": {"directory": "/w/repo", "text": "Body names docs/guide.md"},
                "host_skills": {"body": "SKILLS BODY"}}}}),
            codex_message("developer", &[("hooks.additional_context", "HOOK")]),
            json!({"type": "response_item", "payload": {"type": "additional_tools", "tools": [{"name": "x"}]}}),
            codex_message("user", &[("user.text", "go")]),
            json!({"type": "response_item", "payload": {"type": "reasoning"}}),
            // After the model answered: request 2's input, never request 1's.
            codex_message("developer", &[("hooks.additional_context", "LATE")]),
            codex_call("c1"),
            json!({"type": "event_msg", "payload": {"type": "exec_command_end", "call_id": "c1", "cwd": cwd, "parsed_cmd": [
                {"type": "read", "cmd": "cat docs/guide.md", "path": "docs/guide.md"}]}}),
            json!({"type": "response_item", "payload": {"type": "function_call_output", "call_id": "c1", "output": "abc"}}),
            codex_token_count((1000, 800, 50), (1000, 800, 50)),
            codex_token_count((2100, 1800, 80), (1100, 1000, 30)),
        ];
        if malformed {
            let mut row = codex_message("user", &[("user.text", "x")]);
            row["payload"]["internal_chat_message_metadata_passthrough"]["content_item_kinds"] =
                json!([7]);
            rows.insert(6, row);
        }
        rows
    };
    let reader = |rows: &[Value]| {
        let bytes = rows
            .iter()
            .map(|row| row.to_string() + "\n")
            .collect::<String>();
        codex_prelude_footprint::parse_prelude(std::io::Cursor::new(bytes)).expect("reader")
    };
    let decoded = |rows: &[Value]| {
        let mut state = SessionStartState::default();
        for row in rows {
            if str_at(row, "type") == Some("session_meta") {
                state.note_codex_session_meta(row);
            } else {
                state.observe_codex_line(row, Some(cwd));
            }
        }
        state.codex_prelude.expect("parser").finish()
    };
    let read = reader(&rows(false));
    assert!(read.world_state_seen && read.input_closed && !read.blocks_incomplete);
    // The footprint's prelude totals run to the first usage record;
    // request-1 parts stop at the model's first output.
    assert_eq!((read.hook_chars, read.chars(BlockKind::Hooks)), (8, 4));
    assert_eq!(read.skills_body.as_deref(), Some("SKILLS BODY"));
    // The snapshot keeps no skills body; everything else is identical.
    assert_eq!(
        decoded(&rows(false)),
        codex_prelude_footprint::CodexPrelude {
            skills_body: None,
            ..read.clone()
        }
    );
    let path = write_codex(&dir, CODEX_SESSION, rows(false));
    let items = parse_codex_jsonl_file(&path, "2026-10-18T10:05:00Z", "fp".into()).expect("parse");
    let mut start = items[0].session_start.clone().expect("session_start");
    assert_eq!(start.start_chars_system, Some(read.base_instructions_chars));
    assert_eq!(
        start.start_chars_instructions,
        Some(read.chars(BlockKind::AgentsMd))
    );
    assert_eq!(
        start.start_chars_hooks_env,
        Some(read.chars(BlockKind::Hooks) + read.chars(BlockKind::Environment))
    );
    assert_eq!(start.start_chars_prompt, Some(2));
    assert_eq!(start.start_chars_skills, Some(0));
    assert_eq!(start.start_chars_tools, Some(13));
    // Paths match the loaded body, not its rendered copy.
    start.apply_upload_policy(true, false);
    assert_eq!(start.opening_files.len(), 1);
    assert_eq!(
        start.opening_files[0].repo_path.as_deref(),
        Some("docs/guide.md")
    );
    assert_eq!(start.opening_files[0].instruction_segments, 2);

    // A request-1 block without a string label: no parts on either path.
    let read = reader(&rows(true));
    assert!(read.blocks_incomplete);
    assert!(decoded(&rows(true)).blocks_incomplete);
    let path = write_codex(&dir, "019e253c-7777-7000-9000-bbbbbbbbbbbb", rows(true));
    let items = parse_codex_jsonl_file(&path, "2026-10-18T10:05:00Z", "fp".into()).expect("parse");
    let start = items[0].session_start.clone().expect("session_start");
    assert_eq!(start.start_parts_method, None);
    assert_eq!(start.opening_request_count, Some(2));
}

/// [behaviour] Footprint and token input rules use the same labels and row types.
#[test]
fn codex_prelude_classification_preserves_each_observers_rules() {
    let message = |role: Option<&str>, first: &str, labels: Value| {
        let content = if labels == json!([]) {
            vec![]
        } else {
            vec![
                json!({"type": first, "text": "abc"}),
                json!({"type": "input_text", "text": "de"}),
            ]
        };
        let mut payload = json!({"type": "message", "content": content,
            "internal_chat_message_metadata_passthrough": {"content_item_kinds": labels}});
        if let Some(role) = role {
            payload["role"] = json!(role);
        }
        payload
    };
    let labels = || json!(["new.label", "hooks.additional_context"]);
    let developer = message(Some("developer"), "input_text", labels());
    let empty = message(Some("user"), "input_text", json!([]));
    let misaligned = message(Some("user"), "input_text", json!(["new.label"]));
    let mixed = message(Some("user"), "input_text", json!(["new.label", 7]));
    let image = message(Some("user"), "input_image", labels());
    let new_block = message(Some("user"), "new_block", labels());
    let unknown_role = message(Some("unknown"), "input_text", labels());
    let missing_role = message(None, "input_text", labels());
    let assistant = message(Some("assistant"), "input_text", labels());
    let response = |kind: &str| json!({"type": kind});
    // Footprint: (closes, incomplete), (open harness, closed harness, hooks),
    // callback count. Tokens: accepts open, (fences closed without/with a half).
    for (payload, (closes, incomplete), (harness, late, hooks), callbacks, accepts, fences) in [
        (developer, (false, false), (3, 3, 2), 2, true, [true; 2]),
        (empty, (false, false), (0, 0, 0), 0, true, [true; 2]),
        (misaligned, (false, true), (0, 0, 0), 0, false, [true; 2]),
        (mixed, (false, true), (3, 3, 0), 0, false, [true; 2]),
        (image, (false, true), (0, 3, 2), 1, false, [true; 2]),
        (new_block, (false, false), (3, 3, 2), 2, false, [true; 2]),
        (unknown_role, (true, false), (0, 0, 0), 0, false, [true; 2]),
        (missing_role, (true, false), (0, 0, 0), 0, false, [true; 2]),
        (assistant, (true, false), (0, 0, 0), 0, true, [false, true]),
        (
            response("reasoning"),
            (true, false),
            (0, 0, 0),
            0,
            true,
            [false, true],
        ),
        (
            response("additional_tools"),
            (false, false),
            (0, 0, 0),
            0,
            true,
            [true; 2],
        ),
        (
            response("function_call_output"),
            (false, false),
            (0, 0, 0),
            0,
            false,
            [true, false],
        ),
        (
            response("unknown"),
            (false, false),
            (0, 0, 0),
            0,
            false,
            [true; 2],
        ),
        (json!({}), (false, false), (0, 0, 0), 0, false, [true; 2]),
    ] {
        let row = json!({"type": "response_item", "payload": payload});
        let payload = &row["payload"];
        for closed in [false, true] {
            let mut parser = CodexPreludeParser::matching_only(MAX_CODEX_AGENTS_MD_BYTES);
            if closed {
                parser.observe(&json!({"type": "response_item", "payload": {"type": "reasoning"}}));
            }
            let mut seen = Vec::new();
            parser.observe_with(&row, |kind, text| seen.push((kind, text.to_owned())));
            let prelude = parser.finish();
            assert_eq!(prelude.input_closed, closed || closes, "{row}");
            assert_eq!(prelude.blocks_incomplete, !closed && incomplete, "{row}");
            assert_eq!(
                prelude.other_harness_chars,
                if closed { late } else { harness },
                "{row}"
            );
            assert_eq!(prelude.hook_chars, hooks, "{row}");
            let all_blocks = [
                (BlockKind::Other, "abc".to_owned()),
                (BlockKind::Hooks, "de".to_owned()),
            ];
            let expected = &all_blocks[2 - if closed { 0 } else { callbacks }..];
            assert_eq!(seen.as_slice(), expected, "{row}");
            let (hook_bucket, other_bucket) = match (closed, callbacks) {
                (false, 2) => (2, 3),
                (false, 1) => (2, 0),
                _ => (0, 0),
            };
            assert_eq!(
                prelude.block_chars,
                [0, 0, 0, 0, hook_bucket, 0, 0, other_bucket],
                "{row}"
            );

            for (half, fence) in fences.into_iter().enumerate() {
                let mut open = codex_tokens::Provisional {
                    input_closed: closed,
                    counting: true,
                    ..Default::default()
                };
                if closed && half == 1 {
                    open.pairing.ui = Some((10, 3));
                }
                codex_tokens_row(&mut open, Some("response_item"), payload, &row, None);
                assert_eq!(open.input_closed, closed || (closes && accepts), "{row}");
                assert_eq!(open.counting, closed || accepts, "{row}");
                assert_eq!(open.pairing.fenced, closed && fence, "{row}");
                let reason =
                    (!closed && !accepts).then_some(codex_tokens::Reason::InputNotSupported);
                assert_eq!(open.reason, reason, "{row}");
            }
        }
    }
}

fn measured_codex_state(agents_md: &str, requests: usize) -> SessionStartState {
    let mut state = SessionStartState::default();
    state.note_codex_session_meta(&json!({"type": "session_meta", "payload": {
        "id": "s1", "cwd": "/w/repo", "cli_version": "0.160.0", "base_instructions": "BASE"}}));
    state.observe_codex_line(
        &json!({"type": "world_state", "payload": {"state": {"agents_md": {"text": agents_md}}}}),
        None,
    );
    state.note_user_turn();
    for _ in 0..requests {
        state.note_codex_request(
            &UsageTotals {
                input_tokens: 10,
                ..UsageTotals::default()
            },
            CodexUiHalf {
                literal: Some((10, 0)),
                set_first_turn: true,
                model: None,
            },
        );
    }
    state
}

#[test]
fn forks_and_copied_prefixes_keep_only_client_version() {
    let only_version = Some(SnapshotSessionStart {
        client_version: Some("0.160.0".to_string()),
        ..SnapshotSessionStart::default()
    });
    // A Codex fork or copy also says why it has no token counts.
    let not_fresh = Some(SnapshotSessionStart {
        client_version: Some("0.160.0".to_string()),
        start_tokens_unavailable: Some("not_fresh_start"),
        ..SnapshotSessionStart::default()
    });
    let fresh = measured_codex_state("", 1)
        .finish(true, None, CODEX_PARTS_METHOD, None, Some(&SALT), None)
        .expect("measured");
    assert_eq!(fresh.opening_request_count, Some(1));
    assert_eq!(
        measured_codex_state("", 1).finish(
            false,
            None,
            CODEX_PARTS_METHOD,
            None,
            Some(&SALT),
            None
        ),
        not_fresh
    );
    let mut copied = measured_codex_state("", 1);
    copied.note_inherited_prefix();
    assert_eq!(
        copied.finish(true, None, CODEX_PARTS_METHOD, None, Some(&SALT), None),
        not_fresh
    );
    assert_eq!(fresh.inherited(), only_version);
    // Nothing measured: the field is omitted.
    assert_eq!(
        SessionStartState::default().finish(
            true,
            None,
            CODEX_PARTS_METHOD,
            None,
            Some(&SALT),
            None
        ),
        None
    );
    assert_eq!(SnapshotSessionStart::default().inherited(), None);
}

#[test]
fn full_parser_forks_keep_only_client_version() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-forks");
    // Claude: a fork copies its parent's records first.
    let path = dir.join("ss-claude-fork.jsonl");
    let mut lines = claude_fixture_lines();
    lines.insert(
        0,
        json!({"type": "user", "forkedFrom": {"sessionId": "parent", "messageUuid": "u0"},
            "message": {"role": "user", "content": "copied"}}),
    );
    write_lines(&path, serde_json::from_str(CLAUDE_COMMON).unwrap(), lines);
    let items = parse_claude(&path, None);
    assert_eq!(
        items[0].session_start.as_deref(),
        Some(&SnapshotSessionStart {
            client_version: Some("2.1.300".to_string()),
            ..SnapshotSessionStart::default()
        })
    );
    assert_start_verdict(&items[0], StartVerdict::NotMeasured);
    // Codex: a subagent fork with its parent's copied prefix (the shape
    // of `codex_legacy_full_fork_excludes_inherited_usage_activity_and_posture`).
    let token = |at: &str, total: (u64, u64, u64), last: (u64, u64, u64)| {
        let mut row = codex_token_count(total, last);
        row["timestamp"] = json!(at);
        row
    };
    let path = dir.join("rollout-2026-08-02T06-00-00-child-fork.jsonl");
    let rows = [
        json!({"timestamp": "2026-08-02T06:00:00Z", "type": "session_meta", "payload": {
            "id": "child-fork", "forked_from_id": "root", "cli_version": "0.160.0",
            "thread_source": "subagent",
            "source": {"subagent": {"thread_spawn": {"parent_thread_id": "root"}}}}}),
        token("2026-08-02T06:00:01Z", (1_000, 800, 100), (1_000, 800, 100)),
        json!({"timestamp": "2026-08-02T06:00:02Z", "type": "compacted", "payload": {"replacement_history": []}}),
        json!({"timestamp": "2026-08-02T06:00:03Z", "type": "response_item", "payload": {"type": "function_call", "name": "exec_command", "call_id": "inherited"}}),
        json!({"timestamp": "2026-08-02T06:00:04Z", "type": "event_msg", "payload": {"type": "task_complete", "duration_ms": 900, "time_to_first_token_ms": 90}}),
        json!({"timestamp": "2026-08-02T06:00:05Z", "type": "session_meta", "payload": {"id": "root", "thread_source": "user"}}),
        json!({"timestamp": "2026-08-02T06:00:58Z", "type": "event_msg", "payload": {"type": "task_started"}}),
        json!({"timestamp": "2026-08-02T06:00:59Z", "type": "turn_context", "payload": {"model": "gpt-5.6-sol", "turn_id": "owned-turn", "effort": "high"}}),
        json!({"timestamp": "2026-08-02T06:01:00Z", "type": "inter_agent_communication_metadata", "payload": {"trigger_turn": true}}),
        token("2026-08-02T06:01:02Z", (1_100, 880, 110), (100, 80, 10)),
        json!({"timestamp": "2026-08-02T06:01:04Z", "type": "response_item", "payload": {"type": "function_call", "name": "exec_command", "call_id": "owned"}}),
        json!({"timestamp": "2026-08-02T06:01:05Z", "type": "event_msg", "payload": {"type": "task_complete", "duration_ms": 100, "time_to_first_token_ms": 10}}),
    ];
    std::fs::write(
        &path,
        rows.iter()
            .map(|row| row.to_string() + "\n")
            .collect::<String>(),
    )
    .expect("write fork fixture");
    let items = parse_codex_jsonl_file(&path, "2026-10-18T10:05:00Z", "fp".into()).expect("parse");
    assert!(!items.is_empty());
    for item in items {
        assert_eq!(
            item.session_start.as_deref(),
            Some(&SnapshotSessionStart {
                client_version: Some("0.160.0".to_string()),
                start_tokens_unavailable: Some("not_fresh_start"),
                ..SnapshotSessionStart::default()
            })
        );
        assert_start_verdict(&item, StartVerdict::NotMeasured);
    }
}

/// Version and config fingerprint alone are not a measured start; any
/// other stored value is.
#[test]
fn start_verdict_needs_a_value_beyond_version_and_fingerprint() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-verdict");
    let path = dir.join("ss-claude-verdict.jsonl");
    write_lines(
        &path,
        serde_json::from_str(CLAUDE_COMMON).unwrap(),
        claude_fixture_lines(),
    );
    let mut item = parse_claude(&path, None).remove(0);
    let version_only = SnapshotSessionStart {
        client_version: Some("2.1.300".to_string()),
        start_config_fingerprint: Some("0123456789abcdef".to_string()),
        ..SnapshotSessionStart::default()
    };
    let cases = [
        (None, StartVerdict::NotMeasured),
        (Some(version_only.clone()), StartVerdict::NotMeasured),
        (
            Some(SnapshotSessionStart {
                user_turn_count: Some(1),
                ..version_only.clone()
            }),
            StartVerdict::Measured,
        ),
        (
            Some(SnapshotSessionStart {
                instruction_load_cut: Some(false),
                ..version_only.clone()
            }),
            StartVerdict::Measured,
        ),
        (
            Some(SnapshotSessionStart {
                start_chars_other: Some(0),
                ..version_only
            }),
            StartVerdict::Measured,
        ),
    ];
    for (start, expected) in cases {
        item.session_start = start.map(Box::new);
        assert_start_verdict(&item, expected);
    }
}

/// The shared prelude parser's copied-history verdict also gates the
/// snapshot: an ordinary first header followed by another session's
/// header before the first usage is not a fresh start.
#[test]
fn copied_codex_prelude_keeps_only_client_version() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-copied-prelude");
    let path = write_codex(
        &dir,
        CODEX_SESSION,
        vec![
            json!({"type": "session_meta", "payload": {"id": CODEX_SESSION, "cwd": "/w/repo",
                "cli_version": "0.160.0", "thread_source": "user"}}),
            json!({"type": "session_meta", "payload": {"id": "019e253c-7777-7000-9000-bbbbbbbbbbbb",
                "cwd": "/w/repo", "thread_source": "user"}}),
            codex_message("user", &[("user.text", "fix it")]),
            json!({"type": "world_state", "payload": {"full": true, "state": {
                "agents_md": {"directory": "/w/repo", "text": "See docs/guide.md"}}}}),
            codex_token_count((1000, 800, 50), (1000, 800, 50)),
        ],
    );
    let items = parse_codex_jsonl_file(&path, "2026-10-18T10:05:00Z", "file-fingerprint".into())
        .expect("parse");
    assert!(!items.is_empty());
    for item in items {
        assert_eq!(
            item.session_start.as_deref(),
            Some(&SnapshotSessionStart {
                client_version: Some("0.160.0".to_string()),
                start_tokens_unavailable: Some("not_fresh_start"),
                ..SnapshotSessionStart::default()
            })
        );
        assert_start_verdict(&item, StartVerdict::NotMeasured);
    }
}

/// The item's first turn can come from a response the request count does
/// not admit (no cumulative usage); the breakdown then describes another request.
#[test]
fn codex_first_turn_without_cumulative_usage_omits_first_request_parts() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-codex-first-turn");
    let usage = |input: u64, cached: u64| json!({"input_tokens": input, "cached_input_tokens": cached, "output_tokens": 1});
    let path = write_codex(
        &dir,
        CODEX_SESSION,
        vec![
            json!({"type": "session_meta", "payload": {"id": CODEX_SESSION, "cwd": "/w/repo",
                "cli_version": "0.160.0", "thread_source": "user"}}),
            codex_message("user", &[("user.text", "fix it")]),
            json!({"type": "event_msg", "payload": {"type": "token_count", "info": {
                "last_token_usage": usage(100, 20), "model": "gpt-5.5"}}}),
            json!({"type": "event_msg", "payload": {"type": "token_count", "info": {
                "total_token_usage": usage(200, 50), "last_token_usage": usage(200, 50),
                "model": "gpt-5.5"}}}),
        ],
    );
    let items = parse_codex_jsonl_file(&path, "2026-10-18T10:05:00Z", "file-fingerprint".into())
        .expect("parse");
    assert_eq!(items[0].first_turn_context_tokens, Some(100));
    let start = items[0].session_start.clone().expect("session_start");
    assert_eq!(start.opening_request_count, Some(1));
    assert_eq!(start.first_request_uncached_input_tokens, None);
    assert_eq!(start.first_request_cache_read_tokens, None);
    assert_eq!(start.first_request_cache_write_5m_tokens, None);
    assert_eq!(start.first_request_cache_write_1h_tokens, None);
}

#[test]
fn opening_files_cap_at_64_and_count_withheld_entries() {
    let cwd = Path::new("/w/repo");
    let mut state = measured_codex_state("", 2);
    state.note_client_load("/elsewhere/x.md", "nested_memory", 1, 2, Some(cwd));
    for index in 0..70 {
        state.note_client_load(
            &format!("/w/repo/f{index}.md"),
            "nested_memory",
            1,
            2,
            Some(cwd),
        );
    }
    // Staged for request 3, which the session never reached.
    state.note_client_load("/w/repo/late.md", "nested_memory", 1, 3, Some(cwd));
    let mut start = state
        .finish(true, None, CODEX_PARTS_METHOD, None, Some(&SALT), None)
        .expect("measured");
    assert!(start.opening_files.is_empty());
    assert_eq!(start.opening_file_overflow, Some(71));
    start.apply_upload_policy(true, false);
    // 64 kept; the outside path has no consented identity.
    assert_eq!(start.opening_files.len(), 63);
    assert_eq!(start.opening_file_overflow, Some(7 + 1));
    assert_eq!(start.opening_files[0].repo_path.as_deref(), Some("f0.md"));
    assert_eq!(start.opening_files[62].repo_path.as_deref(), Some("f62.md"));
    assert!(start
        .opening_files
        .iter()
        .all(|file| file.path_hash.is_none() && file.request == 2));
    // Applying the same policy again changes nothing.
    let applied = start.clone();
    start.apply_upload_policy(true, false);
    assert_eq!(start, applied);
    let wire = serde_json::to_value(&start).expect("serialize");
    assert_eq!(wire["opening_files"].as_array().expect("files").len(), 63);
    assert!(wire.get("file_candidates").is_none());
}

#[test]
fn instruction_cap_makes_file_facts_unknown() {
    let cwd = Path::new("/w/repo");
    let mut state = SessionStartState::default();
    let content = "x".repeat(MAX_HELD_INSTRUCTION_BYTES) + " docs/late.md";
    state.observe_claude_line(
        &json!({"type": "attachment", "version": "2.1.300", "attachment": {"type": "instructions",
            "files": [{"type": "Project", "content": content}]}}),
        0,
        Some(cwd),
    );
    state.observe_claude_line(
        &json!({"type": "assistant", "message": {"content": [
            {"type": "tool_use", "id": "t1", "name": "Read", "input": {"file_path": "/w/repo/docs/late.md"}}]}}),
        1,
        Some(cwd),
    );
    state.note_claude_response(0, &UsageTotals::default(), 1, 1);
    state.note_claude_response(1, &UsageTotals::default(), 2, 0);
    let mut start = state
        .finish(true, None, CLAUDE_PARTS_METHOD, None, Some(&SALT), None)
        .expect("measured");
    start.apply_upload_policy(true, true);
    assert!(start.opening_files.is_empty());
    assert_eq!(start.opening_file_overflow, None);
    // Every other fact stays.
    assert_eq!(start.opening_request_count, Some(2));
    assert_eq!(start.request_2_context_tokens, Some(2));
    assert_eq!(start.opening_tool_calls, Some(1));
    let wire = serde_json::to_value(&start).expect("serialize");
    assert!(wire.get("opening_files").is_none() && wire.get("opening_file_overflow").is_none());
}

#[test]
#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux")),
    ignore = "needs macOS heap layout"
)]
fn held_state_stays_within_its_capacity_budget() {
    let mut held = String::new();
    assert!(!push_capped(&mut held, &"x".repeat(300 * 1024)));
    assert!(!push_capped(&mut held, "more"));
    assert_eq!(held.capacity(), MAX_HELD_INSTRUCTION_BYTES);
    // Codex: the shared parser holds the AGENTS.md text and its own small
    // strings beside the collections.
    let mut state = SessionStartState::default();
    let long = "p".repeat(codex_prelude_footprint::MAX_SMALL_TEXT_BYTES);
    state.note_codex_session_meta(&json!({"type": "session_meta", "payload": {
        "id": long, "cwd": long, "cli_version": "0.160.0"}}));
    state.observe_codex_line(
        &json!({"type": "turn_context", "payload": {"model": long}}),
        None,
    );
    state.observe_codex_line(
        &json!({"type": "world_state", "payload": {"state": {"agents_md": {
            "directory": long, "text": "y".repeat(300 * 1024)}}}}),
        None,
    );
    let deep = "d/".repeat(200);
    for index in 0..2000 {
        state.note_client_load(
            &format!("/w/repo/{deep}f{index}.md"),
            "nested_memory",
            1,
            2,
            Some(Path::new("/w/repo")),
        );
        state.open_call(&format!("call-{index}"), 1, "exec_command");
    }
    assert!(state.files_untracked[0] > 1900);
    assert!(state.file_matching_incomplete());
    let held = crate::heap_layout_bound::bound(&state, usize::MAX).expect("layout");
    assert!(held <= MAX_HELD_BYTES, "held {held}");
    state.freeze();
    assert!(state.instructions.is_none() && state.calls.is_empty());
    let frozen = crate::heap_layout_bound::bound(&state, usize::MAX).expect("layout");
    assert!(
        frozen
            <= MAX_HELD_COLLECTION_BYTES + MAX_HELD_INSTRUCTION_BYTES - MAX_CODEX_AGENTS_MD_BYTES,
        "frozen {frozen}"
    );
}

/// Plain paths follow admission's `_safe_relative_path`; anything it would
/// reject travels hashed or is withheld, never sent plain.
#[test]
fn plain_paths_and_tool_labels_follow_admission() {
    for path in [
        "src/users/model.rs",
        "docs/home/setup.md",
        "Docs/Transcript_Path.md",
        "a\\..\\b.md",
        "C:/x.md",
        "a  b.md",
        " x.md",
        "x.md ",
        "a\tb.md",
        "../x.md",
        "~/x.md",
        "/x.md",
        "",
    ] {
        assert!(!is_plain_path(path), "{path:?}");
    }
    for path in [
        "docs/guide.md",
        "users/model.rs",
        "a b.md",
        "src/.hidden/x.rs",
    ] {
        assert!(is_plain_path(path), "{path:?}");
    }
    assert_eq!(tool_label("mcp__server__tool"), "mcp");
    assert_eq!(tool_label("exec_command"), "exec_command");
    assert_eq!(tool_label("Bad Name"), "unknown");
    assert_eq!(tool_label(""), "unknown");
    assert_eq!(tool_label(&"x".repeat(70)).len(), MAX_TOOL_LABEL_CHARS);

    // End to end: an ordinary path admission would refuse travels hashed.
    let dir = crate::test_scratch::ScratchDir::new("session-start-plain-path");
    let context = attribution_context(&dir);
    let cwd = Path::new("/w/repo");
    let mut state = SessionStartState {
        instructions: Some("Models live in src/users/model.rs".to_string()),
        ..SessionStartState::default()
    };
    state.observe_claude_line(
        &json!({"type": "assistant", "message": {"content": [
            {"type": "tool_use", "id": "t1", "name": "Read", "input": {"file_path": "/w/repo/src/users/model.rs"}}]}}),
        1,
        Some(cwd),
    );
    state.note_claude_response(0, &UsageTotals::default(), 1, 1);
    state.note_claude_response(1, &UsageTotals::default(), 2, 0);
    let start = state
        .finish(
            true,
            None,
            CLAUDE_PARTS_METHOD,
            Some(&context),
            Some(&SALT),
            None,
        )
        .expect("measured");
    let mut labels_only = start.clone();
    labels_only.apply_upload_policy(true, false);
    assert!(labels_only.opening_files.is_empty());
    assert_eq!(labels_only.opening_file_overflow, Some(1));
    let mut hashed = start;
    hashed.apply_upload_policy(true, true);
    let wire = serde_json::to_value(&hashed).expect("serialize");
    assert_eq!(
        wire["opening_files"],
        json!([{"request": 2, "tool": "Read",
            "path_hash": context.opaque_id("opening_path", "src/users/model.rs").expect("hash"),
            "ext": "rs", "chars": 0, "reads": 1, "instruction_segments": 3,
            "client_loaded": false, "truncated": false}])
    );
}

#[test]
fn relative_shell_paths_without_a_proven_base_stay_private() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-relative");
    put_files(
        &dir,
        &[
            "docs/guide.md",
            "plan.md",
            "customer-plan.md",
            "other/customer-plan.md",
            "notes/todo.md",
        ],
    );
    let cwd: &Path = &dir;
    let bash = |id: &str, command: &str| {
        json!({"type": "assistant", "message": {"content": [
            {"type": "tool_use", "id": id, "name": "Bash", "input": {"command": command}}]}})
    };
    let mut state = SessionStartState {
        instructions: Some("Notes live in customer-plan.md, plan.md and docs/guide.md".to_string()),
        ..SessionStartState::default()
    };
    state.observe_claude_line(&bash("t1", "cat docs/guide.md"), 1, Some(cwd));
    // An attached `-C<dir>` moves the shell too.
    state.observe_claude_line(
        &bash("t2", "env -C/private/notes cat plan.md"),
        1,
        Some(cwd),
    );
    // Claude's shell keeps the new directory for later calls too.
    state.observe_claude_line(&bash("t3", "cat other/customer-plan.md"), 2, Some(cwd));
    for sequence in 0..3 {
        state.note_claude_response(sequence, &UsageTotals::default(), 1, 1);
    }
    let mut start = state
        .finish_in(
            Some(cwd),
            true,
            None,
            CLAUDE_PARTS_METHOD,
            None,
            Some(&SALT),
            None,
        )
        .expect("measured");
    start.apply_upload_policy(true, false);
    let shown = start
        .opening_files
        .iter()
        .map(|file| file.repo_path.as_deref())
        .collect::<Vec<_>>();
    assert_eq!(shown, [Some("docs/guide.md")]);
    assert_eq!(start.opening_file_overflow, Some(2));

    // No session directory: a relative path is looked for nowhere.
    let mut state = SessionStartState {
        instructions: Some("docs/guide.md".to_string()),
        ..SessionStartState::default()
    };
    state.observe_claude_line(&bash("t1", "cat docs/guide.md"), 1, None);
    state.note_claude_response(0, &UsageTotals::default(), 1, 1);
    state.note_claude_response(1, &UsageTotals::default(), 1, 0);
    let mut start = state
        .finish(true, None, CLAUDE_PARTS_METHOD, None, Some(&SALT), None)
        .expect("measured");
    start.apply_upload_policy(true, false);
    assert!(start.opening_files.is_empty());
    assert_eq!(start.opening_file_overflow, Some(0));

    // Codex: a record at another cwd, one that changes directory, or one
    // without a cwd (whatever its call's `workdir`) proves no base.
    let mut codex = measured_codex_state("customer-plan.md docs/guide.md notes/todo.md", 2);
    for (id, record) in [
        (
            "c1",
            json!({"cwd": "/private/notes", "parsed_cmd": [{"type": "read", "cmd": "cat customer-plan.md", "path": "customer-plan.md"}]}),
        ),
        (
            "c2",
            json!({"cwd": format!("{}/", cwd.display()), "command": ["bash", "-lc", "cd .. && cat docs/guide.md"], "parsed_cmd": [{"type": "read", "cmd": "cat docs/guide.md", "path": "docs/guide.md"}]}),
        ),
        (
            "c3",
            json!({"parsed_cmd": [{"type": "read", "cmd": "cat docs/guide.md", "path": "docs/guide.md"}]}),
        ),
        (
            "c4",
            json!({"cwd": cwd, "parsed_cmd": [{"type": "read", "cmd": "cat notes/todo.md", "path": "notes/todo.md"}]}),
        ),
    ] {
        codex.open_call(id, 1, "exec_command");
        codex.codex_parsed_command(id, &record, Some(cwd));
    }
    let mut start = codex
        .finish_in(
            Some(cwd),
            true,
            None,
            CODEX_PARTS_METHOD,
            None,
            Some(&SALT),
            None,
        )
        .expect("measured");
    start.apply_upload_policy(true, false);
    let shown = start
        .opening_files
        .iter()
        .map(|file| file.repo_path.as_deref())
        .collect::<Vec<_>>();
    assert_eq!(shown, [Some("notes/todo.md")]);
    assert_eq!(start.opening_file_overflow, Some(2));
}

#[test]
fn collapsed_claude_responses_drop_request_indexed_facts() {
    let mut state = SessionStartState::default();
    state.observe_claude_line(
        &json!({"type": "assistant", "version": "2.1.300", "message": {"id": "m1", "usage": {
            "input_tokens": 3, "iterations": [{"input_tokens": 5}, {"input_tokens": 3}]}}}),
        1,
        None,
    );
    state.note_claude_response(
        0,
        &UsageTotals {
            input_tokens: 3,
            ..UsageTotals::default()
        },
        3,
        0,
    );
    let start = state
        .finish(true, None, CLAUDE_PARTS_METHOD, None, Some(&SALT), None)
        .expect("client version");
    assert_eq!(start.client_version.as_deref(), Some("2.1.300"));
    assert_eq!(start.opening_request_count, None);
    assert_eq!(start.first_request_uncached_input_tokens, None);
    // Every usage root the parser accepts is checked.
    assert!(claude_multi_request(&json!({"payload": {"usage": {
        "iterations": [{"input_tokens": 1}, {"input_tokens": 2}]}}})));
}

/// [behaviour] Sizes at counted positions ride only on a start that is
/// sent without them: a collapsed opening with nothing else measured gets
/// no block, and clearing them leaves the start as it was.
#[test]
fn counted_sizes_never_create_a_start_block() {
    let sizes = Some([Some(10_000), Some(20_000), None]);
    let collapsed = |version: Option<&str>| {
        let mut line = json!({"type": "assistant", "message": {"id": "m1", "usage": {
            "input_tokens": 3, "iterations": [{"input_tokens": 5}, {"input_tokens": 3}]}}});
        if let Some(version) = version {
            line["version"] = json!(version);
        }
        let mut state = SessionStartState::default();
        state.observe_claude_line(&line, 1, None);
        let usage = UsageTotals {
            input_tokens: 3,
            ..UsageTotals::default()
        };
        state.note_claude_response(0, &usage, 3, 0);
        state.finish(true, None, CLAUDE_PARTS_METHOD, None, Some(&SALT), sizes)
    };
    assert_eq!(collapsed(None), None);
    let start = collapsed(Some("2.1.300")).expect("client version");
    assert_eq!(
        [
            start.counted_request_10_context_tokens,
            start.counted_request_20_context_tokens,
            start.counted_request_50_context_tokens,
        ],
        [Some(10_000), Some(20_000), None]
    );
    let mut cleared = start;
    crate::snapshots::compaction_events::clear_counted_start_sizes(&mut cleared);
    assert_eq!(
        cleared,
        SnapshotSessionStart {
            client_version: Some("2.1.300".to_string()),
            ..SnapshotSessionStart::default()
        }
    );
}

/// Cost receipt over local transcripts listed in
/// `OTTTO_SESSION_START_COST_FILES` (`claude|codex<TAB>path` per line).
/// A shadow state replays each file beside the real parser (its own state
/// pre-frozen) so the timer covers only session-start work. Prints
/// aggregates only; no transcript text leaves the test.
#[test]
#[ignore = "local cost receipt over real transcripts"]
fn session_start_cost_receipt() {
    use crate::snapshots::{
        apply_claude_code_line, apply_codex_line, codex_last_usage, CodexOwnershipBoundary,
        SnapshotAccumulator,
    };
    use std::time::{Duration, Instant};
    let Ok(list) = std::env::var("OTTTO_SESSION_START_COST_FILES") else {
        return;
    };
    let list = String::from_utf8(std::fs::read(list).expect("file list")).expect("utf-8");
    #[derive(Default)]
    struct Totals {
        files: usize,
        lines: usize,
        bytes: usize,
        decode: Duration,
        parse: Duration,
        shadow: Duration,
        measured: usize,
        peak_held: Vec<usize>,
        retained: Vec<usize>,
        wire: Vec<usize>,
    }
    let mut totals = [Totals::default(), Totals::default()];
    for entry in list.lines() {
        let Some((kind, path)) = entry.split_once('\t') else {
            continue;
        };
        let (source, slot) = match kind {
            "claude" => (SnapshotSource::ClaudeCode, 0),
            "codex" => (SnapshotSource::Codex, 1),
            _ => continue,
        };
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        let total = &mut totals[slot];
        let started = Instant::now();
        let values = bytes
            .split(|byte| *byte == b'\n')
            .filter_map(|line| serde_json::from_slice::<Value>(line).ok())
            .collect::<Vec<_>>();
        total.decode += started.elapsed();
        total.files += 1;
        total.lines += values.len();
        total.bytes += bytes.len();
        let mut parser = SnapshotAccumulator::new(source);
        parser.session_start.frozen = true;
        let mut shadow = SessionStartState::default();
        let mut peak = 0usize;
        for value in &values {
            let started = Instant::now();
            if source == SnapshotSource::ClaudeCode {
                apply_claude_code_line(value, &mut parser);
            } else {
                apply_codex_line(value, &mut parser);
            }
            total.parse += started.elapsed();
            let started = Instant::now();
            if source == SnapshotSource::ClaudeCode {
                shadow.observe_claude_line(
                    value,
                    parser.claude_response_sequence,
                    parser.workspace_path.as_deref(),
                );
            } else {
                if str_at(value, "type") == Some("session_meta") {
                    shadow.note_codex_session_meta(value);
                }
                if parser.codex_ownership_boundary == CodexOwnershipBoundary::AllLocal {
                    shadow.observe_codex_line(value, parser.workspace_path.as_deref());
                    if let Some(usage) = codex_last_usage(value) {
                        let literal = crate::snapshots::codex_last_usage_root(value).and_then(
                            crate::snapshots::codex_usage_occurrence::codex_pairing_literal,
                        );
                        shadow.note_codex_request(
                            &usage,
                            CodexUiHalf {
                                literal,
                                set_first_turn: true,
                                model: None,
                            },
                        );
                    }
                }
            }
            total.shadow += started.elapsed();
            if !shadow.frozen {
                peak = peak.max(crate::heap_layout_bound::bound(&shadow, usize::MAX).unwrap_or(0));
            }
        }
        if source == SnapshotSource::ClaudeCode {
            // The parser resolves responses at finish; replay them.
            let mut responses = parser
                .claude_responses
                .values()
                .cloned()
                .collect::<Vec<_>>();
            responses.sort_by_key(|response| response.sequence);
            for response in responses
                .into_iter()
                .filter_map(|response| response.resolve_with(&parser.claude_responses.selectors))
            {
                shadow.note_claude_response(
                    response.sequence,
                    &response.usage,
                    response
                        .computed_effective_input_context
                        .unwrap_or_else(|| response.usage.effective_input_context()),
                    response.tool_uses.len(),
                );
            }
        }
        let started = Instant::now();
        let method = if slot == 0 {
            CLAUDE_PARTS_METHOD
        } else {
            CODEX_PARTS_METHOD
        };
        // Upper bound on the wire: the breakdown is kept whenever request 1 reconciles.
        let first_turn = shadow.requests[0].map(|request| request.context_tokens);
        let finished = shadow.finish(true, first_turn, method, None, Some(&SALT), None);
        total.shadow += started.elapsed();
        total.peak_held.push(peak);
        if let Some(mut start) = finished {
            start.apply_upload_policy(true, false);
            total.measured += 1;
            total
                .retained
                .push(crate::heap_layout_bound::bound(&start, usize::MAX).unwrap_or(0));
            total
                .wire
                .push(serde_json::to_vec(&start).expect("serialize").len());
        }
    }
    let quantile = |values: &mut Vec<usize>, q: f64| -> usize {
        values.sort_unstable();
        values
            .get((values.len().saturating_sub(1) as f64 * q).round() as usize)
            .copied()
            .unwrap_or(0)
    };
    for (name, total) in ["claude", "codex"].iter().zip(totals.iter_mut()) {
        let per_file =
            |duration: Duration| duration.as_secs_f64() * 1e6 / total.files.max(1) as f64;
        println!(
            "session_start_cost {name}: files={} lines={} bytes={} measured={} decode_us_per_file={:.1} parse_us_per_file={:.1} session_start_us_per_file={:.1} pct_of_parse={:.3} pct_of_decode_plus_parse={:.3} peak_held_p50={} peak_held_max={} retained_p50={} retained_max={} wire_p50={} wire_max={}",
            total.files,
            total.lines,
            total.bytes,
            total.measured,
            per_file(total.decode),
            per_file(total.parse),
            per_file(total.shadow),
            100.0 * total.shadow.as_secs_f64() / total.parse.as_secs_f64().max(1e-9),
            100.0 * total.shadow.as_secs_f64()
                / (total.parse + total.decode).as_secs_f64().max(1e-9),
            quantile(&mut total.peak_held, 0.5),
            quantile(&mut total.peak_held, 1.0),
            quantile(&mut total.retained, 0.5),
            quantile(&mut total.retained, 1.0),
            quantile(&mut total.wire, 0.5),
            quantile(&mut total.wire, 1.0),
        );
    }
}

/// An opening call's `L` span is its id alone, apart
/// from the tool name its `OpeningCall` holds (`U`); request-shape and
/// blob keys are held only as their domain-separated digests, and an
/// incoming raw key still finds its entry.
#[test]
fn opening_call_ids_are_the_only_l_span_and_request_keys_are_digests() {
    use crate::durable_tail_codec::{take_l_spans, Durable, Enc};
    let mut state = SessionStartState::default();
    state.open_call("call_CANARYSPLITcx", 1, "call_NAMEHALFcx");
    assert!(state.calls.contains_key("call_CANARYSPLITcx"));
    state.claude_blob(&json!({"hash": "blob-RAWKEY", "message": {"role": "user",
        "content": [{"type": "text", "text": "hello"}]}}));
    state.claude_shape(&json!({"shapeHash": "shape-RAWKEY", "shape": {"system": [], "tools": []}}));
    assert!(state
        .claude_blobs
        .contains_key(&ClaudeRequestKey::blob("blob-RAWKEY")));
    assert_eq!(
        state.claude_shape.map(|(key, ..)| key),
        Some(ClaudeRequestKey::shape("shape-RAWKEY"))
    );
    take_l_spans();
    let body = Enc::count_write(1 << 20, |e| state.put(e)).unwrap();
    let spans = take_l_spans();
    let at = |needle: &str| {
        body.windows(needle.len())
            .position(|window| window == needle.as_bytes())
    };
    assert!(at("RAWKEY").is_none(), "a raw request key reached the body");
    let id = at("call_CANARYSPLITcx").unwrap();
    let leaf = spans
        .iter()
        .filter(|(start, end, _)| *start <= id && id + 18 <= *end)
        .min_by_key(|(start, end, _)| end - start)
        .map(|(_, _, path)| *path);
    assert_eq!(leaf, Some("OpeningCallId.id"));
    let label = tool_label("call_NAMEHALFcx");
    let name = at(&label).unwrap();
    assert!(
        spans
            .iter()
            .all(|(start, end, _)| name >= *end || name + label.len() <= *start),
        "the tool name sits inside an L span"
    );
    // The request then measures through the hashed keys.
    state.claude_request(&json!({"shapeHash": "shape-RAWKEY", "tail": ["blob-RAWKEY"]}));
    assert!(!state.parts_unmeasurable);
}

/// `ConfigDigest` is a reversible rolling digest of instruction text,
/// so it is content (`X`) on both sources: an encoded record carries none
/// of its state (the body equals the body of the same state with every
/// config digest cleared), a decoded record has none, and the Claude
/// opening-settings fact brings it back with the opening content.
#[test]
fn config_digest_is_content_and_never_reaches_a_record_body() {
    use crate::durable_tail_codec::{Dec, Durable, Enc};
    let claude = || {
        let mut state = SessionStartState::default();
        for line in claude_fixture_lines().iter().take(6) {
            state.observe_claude_line(line, 0, Some(Path::new("/w/repo")));
        }
        state
    };
    let codex = || {
        let mut state = SessionStartState::default();
        state.observe_codex_line(
            &codex_message(
                "user",
                &[(
                    codex_prelude_footprint::AGENTS_MD_KIND,
                    "# AGENTS.md instructions for /w/repo\n\n<INSTRUCTIONS>\nSECRET_RULES\n</INSTRUCTIONS>",
                )],
            ),
            None,
        );
        state
    };
    let body = |state: &SessionStartState| Enc::count_write(1 << 20, |e| state.put(e)).unwrap();
    let build: [(&str, &dyn Fn() -> SessionStartState); 2] =
        [("claude", &claude), ("codex", &codex)];
    for (name, build) in build {
        let state = build();
        let digest = state
            .config_digest
            .unwrap_or_else(|| panic!("{name}: instruction text folds a config digest"));
        let encoded = body(&state);
        for word in [digest.a, digest.b] {
            assert!(
                !encoded.windows(8).any(|w| w == word.to_le_bytes()),
                "{name}: a config digest word reached the body"
            );
        }
        assert!(
            !encoded.windows(12).any(|w| w == b"SECRET_RULES")
                && !encoded.windows(10).any(|w| w == b"guide.md f"),
            "{name}: instruction text reached the body"
        );
        let mut cleared = state.clone();
        cleared.config_digest = None;
        for blob in cleared.claude_blobs.values_mut() {
            blob.config_digest = None;
        }
        assert_eq!(body(&cleared), encoded, "{name}");
        let mut decoded = SessionStartState::take(&mut Dec::new(&encoded)).unwrap();
        assert!(decoded.config_digest.is_none(), "{name}");
        assert!(
            decoded
                .claude_blobs
                .values()
                .all(|blob| blob.config_digest.is_none()),
            "{name}"
        );
        if name == "codex" {
            // The prelude is its own session fact: it round-trips in full.
            assert!(state.has_codex_prelude(), "{name}");
            assert!(decoded.codex_prelude.is_none(), "{name}: the body drops it");
            let prelude = Enc::count_write(1 << 20, |e| state.put_codex_prelude_fact(e)).unwrap();
            let mut d = Dec::new(&prelude);
            decoded.take_codex_prelude_fact(&mut d).unwrap();
            d.finish().unwrap();
            let again = Enc::count_write(1 << 20, |e| decoded.put_codex_prelude_fact(e)).unwrap();
            assert_eq!(again, prelude, "{name}");
        }
        assert!(state.has_opening_fact(), "{name}");
        let fact = Enc::count_write(1 << 20, |e| state.put_opening_fact(e)).unwrap();
        let mut d = Dec::new(&fact);
        decoded
            .take_opening_fact(&mut d, state.has_mcp_schemas())
            .unwrap();
        d.finish().unwrap();
        assert_eq!(
            decoded.config_digest.map(ConfigDigest::to_bytes),
            Some(digest.to_bytes()),
            "{name}"
        );
        let again = Enc::count_write(1 << 20, |e| decoded.put_opening_fact(e)).unwrap();
        assert_eq!(again, fact, "{name}");
        assert_eq!(body(&decoded), encoded, "{name}");
    }
}

fn codex_native_usage(session: &str, input: u64, cached: u64) -> Value {
    let usage = json!({"input_tokens": input, "cached_input_tokens": cached,
        "cache_write_input_tokens": 0, "output_tokens": 50, "reasoning_output_tokens": 0,
        "total_tokens": input + 50});
    json!({"type": "token_usage_record", "payload": {"thread_id": session,
        "response_id": "resp-1", "turn_id": "turn-1", "usage": usage,
        "thread_token_usage": usage}})
}

/// A fresh Codex start on a counted model whose request 1 is proven
/// by its native usage record and the admitted `token_count`.
fn counted_codex_rows(session: &str, originator: &str) -> Vec<Value> {
    vec![
        json!({"type": "session_meta", "payload": {"id": session, "cwd": "/w/repo",
            "cli_version": "0.165.0", "originator": originator, "model_provider": "openai",
            "base_instructions": {"text": "You are a coding agent."}}}),
        json!({"type": "turn_context", "payload": {"turn_id": "turn-1", "model": "gpt-5.6-sol"}}),
        codex_message(
            "developer",
            &[
                (
                    codex_prelude_footprint::BASE_INSTRUCTIONS_KIND,
                    "You are a coding agent.",
                ),
                ("permissions.instructions", "<permissions>p</permissions>"),
            ],
        ),
        codex_message("user", &[("user.text", "fix the failing test")]),
        json!({"type": "world_state", "payload": {"full": true, "state": {
            "agents_md": {"directory": "/w/repo", "text": "Use the repo's tests."}}}}),
        json!({"type": "response_item", "payload": {"type": "reasoning", "summary": []}}),
        codex_call("c1"),
        codex_native_usage(session, 1000, 800),
        json!({"type": "response_item", "payload": {"type": "function_call_output", "call_id": "c1", "output": "ok"}}),
        {
            // The admitted row names the context's model.
            let mut row = codex_token_count((1000, 800, 50), (1000, 800, 50));
            row["payload"]["info"]["model"] = json!("gpt-5.6-sol");
            row
        },
    ]
}

/// [regress] A long opening of short pieces keeps its exact total and span.
/// The ordinary count takes text up to the whole-text bound and refuses this
/// one, with its own counter and no meter built for it.
#[test]
fn a_codex_start_over_the_text_bound_keeps_its_exact_count() {
    use crate::local_resource_diagnostics::start_token_meter_counts_for_test as counts;
    const BOUND: usize = 2 * 1024 * 1024;
    let text = " hello".repeat(BOUND / 6 + 1);
    let direct = start_token_meter::count_for_test(&text).expect("short pieces count exactly");
    let before = counts();
    let refused = start_token_meter::with_test_lend(|| start_token_meter::count(&text));
    assert_eq!(refused, None);
    assert_eq!(counts()[12], before[12] + 1, "one text over the bound");
    assert_eq!(counts()[0], before[0], "no meter was built for it");
    let mut open = codex_tokens::Provisional {
        counting: true,
        ..Default::default()
    };
    let line = mcp_roster::NamespaceLine {
        block: &text,
        span: 6..text.len(),
        row: 0,
    };
    let mut within = Vec::new();
    start_token_meter::with_test_lend(|| {
        assert!(start_token_meter::count(&text[..BOUND]).is_some());
        count_codex_block(
            &mut open,
            BlockKind::DeferredTools,
            &text,
            &[line],
            &mut within,
        );
    });
    assert!(!open.meter_failed);
    assert_eq!(open.parts[codex_tokens::MCP_NAMES], direct);
    assert_eq!(within, [(0, direct - 1)]);
    assert_eq!(counts()[12], before[12] + 1, "the start is not refused");
}

/// [money] A proven `codex_exec` start sends the exact token group beside
/// today's breakdown, which it keeps unchanged; a gated one sends today's
/// breakdown and its reason; an unproven one sends the reason and no
/// breakdown.
#[test]
fn a_proven_codex_exec_start_sends_its_token_group_and_todays_breakdown() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-codex-tokens");
    let parse = |rows: Vec<Value>, name: &str| {
        let path = write_codex(&dir, name, rows);
        crate::start_token_meter::with_test_lend(|| {
            parse_codex_jsonl_file(&path, "2026-10-18T10:05:00Z", "fp".into()).expect("parse")
        })
        .remove(0)
        .session_start
        .expect("session_start")
    };
    let counted = parse(
        counted_codex_rows(CODEX_SESSION, "codex_exec"),
        CODEX_SESSION,
    );
    assert_eq!(counted.first_request_uncached_input_tokens, Some(200));
    assert_eq!(counted.first_request_cache_read_tokens, Some(800));
    assert_eq!(counted.start_tokens_unavailable, None);
    assert_eq!(counted.start_tokens_method, Some("o200k_base_v1"));
    let system = crate::start_token_meter::count_for_test("You are a coding agent.").unwrap();
    assert_eq!(counted.start_tokens_system, Some(system));
    assert_eq!(
        counted.start_tokens_prompt,
        crate::start_token_meter::count_for_test("fix the failing test")
    );
    for part in [
        counted.start_tokens_instructions,
        counted.start_tokens_skills,
        counted.start_tokens_mcp_names,
        counted.start_tokens_hooks_env,
        counted.start_tokens_other,
    ] {
        assert!(part.is_some(), "all seven or none");
    }
    // An unknown originator keeps the paired breakdown and reports the gate.
    let unknown = "019e253c-7777-7000-9000-cccccccccccc";
    let gated = parse(counted_codex_rows(unknown, "unknown"), unknown);
    assert_eq!(gated.first_request_uncached_input_tokens, Some(200));
    assert_eq!(gated.start_tokens_unavailable, Some("originator_gated"));
    assert_eq!(gated.start_tokens_method, None);
    // No native record before a second request: unproven, no breakdown.
    let uncounted = "019e253c-7777-7000-9000-dddddddddddd";
    let mut rows = counted_codex_rows(uncounted, "codex_exec");
    rows.retain(|row| row["type"] != "token_usage_record");
    rows.push(codex_call("c2"));
    rows.push(codex_token_count((2100, 1800, 80), (1100, 1000, 30)));
    let unproven = parse(rows, uncounted);
    assert_eq!(unproven.first_request_uncached_input_tokens, None);
    assert_eq!(unproven.start_tokens_unavailable, Some("request1_unproven"));
    assert_eq!(unproven.start_tokens_method, None);
}

/// [money] Request 1 is proven only when both halves carry `input_tokens`
/// and `cached_input_tokens` literally. A renamed cached field is never read
/// as 0 for pairing, even where the other spelling gives agreeing totals.
#[test]
fn a_half_without_the_literal_cached_field_is_unproven() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-codex-cached-field");
    let parse = |rows: Vec<Value>, name: &str| {
        let path = write_codex(&dir, name, rows);
        crate::start_token_meter::with_test_lend(|| {
            parse_codex_jsonl_file(&path, "2026-10-18T10:05:00Z", "fp".into()).expect("parse")
        })
        .remove(0)
        .session_start
        .expect("session_start")
    };
    let renamed = json!({"input_tokens": 1000, "input_tokens_details": {"cached_tokens": 800},
        "cache_write_input_tokens": 0, "output_tokens": 50, "reasoning_output_tokens": 0,
        "total_tokens": 1050});
    // The UI half: its last usage names the cached reads another way.
    let ui = "019e253c-7777-7000-9000-eeeeeeeeeeee";
    let mut rows = counted_codex_rows(ui, "codex_exec");
    let last = rows.len() - 1;
    rows[last]["payload"]["info"]["last_token_usage"] = renamed.clone();
    let start = parse(rows, ui);
    assert_eq!(start.first_request_uncached_input_tokens, None, "UI half");
    assert_eq!(start.start_tokens_unavailable, Some("request1_unproven"));
    assert_eq!(start.start_tokens_method, None);
    // The native half: its usage lacks the literal cached field.
    let native = "019e253c-7777-7000-9000-ffffffffffff";
    let mut rows = counted_codex_rows(native, "codex_exec");
    for row in &mut rows {
        if row["type"] == "token_usage_record" {
            row["payload"]["usage"] = renamed.clone();
        }
    }
    let start = parse(rows, native);
    assert_eq!(
        start.first_request_uncached_input_tokens, None,
        "native half"
    );
    assert_eq!(start.start_tokens_unavailable, Some("request1_unproven"));
    assert_eq!(start.start_tokens_method, None);
}

fn parse_codex_start(dir: &Path, name: &str, rows: Vec<Value>) -> Box<SnapshotSessionStart> {
    let path = write_codex(dir, name, rows);
    crate::start_token_meter::with_test_lend(|| {
        parse_codex_jsonl_file(&path, "2026-10-18T10:05:00Z", "fp".into()).expect("parse")
    })
    .into_iter()
    .next()
    .unwrap_or_else(|| panic!("{name}: no item"))
    .session_start
    .unwrap_or_else(|| panic!("{name}: no session_start"))
}

pub(crate) fn add_desktop_subagent_input(rows: &mut Vec<Value>) {
    rows[0]["payload"]["thread_source"] = json!("subagent");
    rows[0]["payload"]["source"] = json!({"subagent": {
        "thread_spawn": {"parent_thread_id": "root", "agent_path": "/root/worker", "depth": 1}
    }});
    let model_output = rows
        .iter()
        .position(|row| row["payload"]["type"] == "reasoning")
        .expect("fixture has a first response");
    rows.insert(
        model_output,
        json!({"type": "response_item", "payload": {
            "type": "agent_message", "author": "/root", "recipient": "/root/worker",
            "content": [{"type": "encrypted_content", "encrypted_content": "QUJDREVGR0g="}]
        }}),
    );
}

#[test]
fn desktop_subagent_with_encrypted_first_input_keeps_its_input_refusal() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-desktop-subagent");
    let mut rows = counted_codex_rows(CODEX_SESSION, "Codex Desktop");
    add_desktop_subagent_input(&mut rows);
    let start = parse_codex_start(&dir, CODEX_SESSION, rows);
    assert_eq!(start.first_request_uncached_input_tokens, Some(200));
    assert_eq!(start.start_tokens_unavailable, Some("input_not_supported"));
    assert_eq!(start.start_tokens_method, None);
    assert_eq!(start.start_tokens_system, None);
}

/// The observed Desktop opening layout, with synthetic text and tool definitions
/// that preserve the measured part sizes and namespace section lengths.
pub(crate) fn desktop_root_rows(session: &str) -> (Vec<Value>, u64) {
    let system = " x".repeat(5_410);
    let env = " x".repeat(100);
    let count = |text: &str| crate::start_token_meter::count_for_test(text).unwrap();
    let deferred_block = |padding: &str| {
        format!("<tools>\nDeferred tool namespaces:\n- mcp__hub: Read docs. x{padding}\n</tools>")
    };
    let deferred = deferred_block(&" x".repeat(933 - count(&deferred_block("")) as usize));
    let messages = [
        codex_message(
            "developer",
            &[(codex_prelude_footprint::BASE_INSTRUCTIONS_KIND, &system)],
        ),
        codex_message(
            "developer",
            &[
                ("other", &" x".repeat(600)),
                (
                    codex_prelude_footprint::HOST_SKILLS_KIND,
                    &" x".repeat(8_666),
                ),
                ("permissions.instructions", &env),
                ("environments.context", &env),
                ("tools.deferred_namespaces", &deferred),
                ("collaboration_mode.instructions", &env),
            ],
        ),
        codex_message("developer", &[("other", &" x".repeat(600))]),
        codex_message("developer", &[("other", &" x".repeat(600))]),
        codex_message(
            "user",
            &[
                (codex_prelude_footprint::AGENTS_MD_KIND, &" x".repeat(507)),
                ("environments.context", &" x".repeat(355)),
            ],
        ),
        codex_message("developer", &[("other", &" x".repeat(441))]),
        codex_message("user", &[("user.text", &" x".repeat(828))]),
    ];
    let message_tokens = 4 * messages.len() as u64 + 2;
    let namespace_sections = [
        ("local", 7_061),
        ("shell", 79),
        ("edit", 1_105),
        ("mcp__hub", 1_369),
    ];
    let tools: Vec<_> = namespace_sections
        .into_iter()
        .map(|(name, tokens)| {
            let section = |description: &str| {
                format!(
                    "## {name}\n\n// {description}\nnamespace {name} {{\n\n// Run.\ntype run = () => any;\n\n}} // namespace {name}"
                )
            };
            // Include the first padding word when measuring the punctuation boundary.
            let seed = "Tools. x";
            let padding = " x".repeat(tokens - count(&section(seed)) as usize);
            let description = format!("{seed}{padding}");
            assert_eq!(count(&section(&description)), tokens as u64, "{name}");
            json!({"type": "namespace", "name": name, "description": description,
                "tools": [{"type": "function", "name": "run", "description": "Run."}]})
        })
        .collect();
    let namespace_tokens: u64 = namespace_sections
        .into_iter()
        .map(|(_, tokens)| tokens as u64 + 5)
        .sum();
    let input = 28_934;
    let mut rows = counted_codex_rows(session, "Codex Desktop");
    rows[0]["payload"]["source"] = json!("vscode");
    rows[0]["payload"]["thread_source"] = json!("user");
    rows[0]["payload"]["cli_version"] = json!("0.171.0-pre");
    rows[0]["payload"]["base_instructions"]["text"] = json!(system);
    rows[4]["payload"]["state"]["tools"] = json!({"mcp__hub": "Read docs."});
    rows[7] = codex_native_usage(session, input, 0);
    rows[9] = codex_token_count((input, 0, 50), (input, 0, 50));
    rows[9]["payload"]["info"]["model"] = json!("gpt-5.6-sol");
    rows.splice(2..4, messages);
    rows.insert(
        2,
        json!({"type": "response_item", "payload": {
            "type": "additional_tools", "role": "developer", "tools": tools
        }}),
    );

    (rows, message_tokens + namespace_tokens + 30)
}

#[test]
fn desktop_root_opening_matches_request_one_with_zero_residual() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-desktop-opening");
    let (rows, framing) = desktop_root_rows(CODEX_SESSION);
    let start = parse_codex_start(&dir, CODEX_SESSION, rows);
    assert_eq!(start.first_request_uncached_input_tokens, Some(28_934));
    assert_eq!(start.start_tokens_unavailable, None);
    assert_eq!(start.start_tokens_method, Some("o200k_base_v1"));
    let parts = [
        start.start_tokens_system,
        start.start_tokens_instructions,
        start.start_tokens_skills,
        start.start_tokens_mcp_names,
        start.start_tokens_hooks_env,
        start.start_tokens_prompt,
        start.start_tokens_other,
    ]
    .map(Option::unwrap);
    assert_eq!(parts, [5_410, 507, 8_666, 933, 655, 828, 2_241]);
    assert_eq!(parts.iter().sum::<u64>() + framing, 28_934);
}

/// [regress] The owned-row fold counts one whole opening, including builtins,
/// then adds only the proven full-row tokens to the wire.
#[test]
fn codex_full_row_tokens_require_the_exact_first_request() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-codex-full-tokens");
    let make_start =
        |name: &str, delta: u64, native: bool, unknown: bool, duplicate_system: bool| {
            let mut rows = counted_codex_rows(CODEX_SESSION, "codex_exec");
            let opening = &mut rows[2]["payload"];
            let block = "<tools>\nDeferred tool namespaces:\n- mcp__late\n</tools>";
            opening["content"]
                .as_array_mut()
                .unwrap()
                .push(json!({"type":"input_text","text":block}));
            opening["internal_chat_message_metadata_passthrough"]["content_item_kinds"]
                .as_array_mut()
                .unwrap()
                .push(json!("tools.deferred_namespaces"));
            rows[4]["payload"]["state"]["tools"] = json!({"mcp__late":""});
            let text_tokens: u64 = [
                "You are a coding agent.",
                "<permissions>p</permissions>",
                "fix the failing test",
                block,
            ]
            .into_iter()
            .map(|text| crate::start_token_meter::count_for_test(text).unwrap())
            .sum();
            let namespace = |name: &str| {
                json!({"type":"namespace","name":name,"description":"Tools.",
                "tools":[{"type":"function","name":"run","description":"Run."}]})
            };
            let mut builtin = namespace("local");
            if unknown {
                builtin["tools"][0]["parameters"] = json!({"anyOf":[{"type":"string"}]});
            }
            // The first hub namespace takes 31 + 5; the later docs and hub take 31 each.
            // The builtin section is 22 + 5. The System is in the developer message.
            let input =
                text_tokens + (2 + u64::from(duplicate_system)) * 4 + 3 * 31 + 5 + 27 + 32 + delta;
            rows[7] = codex_native_usage(CODEX_SESSION, input, 0);
            rows[9] = codex_token_count((input, 0, 50), (input, 0, 50));
            rows[9]["payload"]["info"]["model"] = json!("gpt-5.6-sol");
            if !native {
                rows.remove(7);
            }
            if duplicate_system {
                rows.insert(
                    3,
                    codex_message(
                        "developer",
                        &[(
                            codex_prelude_footprint::BASE_INSTRUCTIONS_KIND,
                            "You are a coding agent.",
                        )],
                    ),
                );
            }
            rows.insert(
                2,
                json!({"type":"response_item","payload":{"type":"additional_tools",
            "role":"developer","tools":[namespace("mcp__hub"), builtin,
            namespace("mcp__docs"), namespace("mcp__hub")]}}),
            );
            let mut start = parse_codex_start(&dir, name, rows);
            if native {
                assert_eq!(start.start_tokens_method, Some("o200k_base_v1"), "{name}");
            }
            start.apply_mcp_upload_policy(true);
            let wire = serde_json::to_value(start).unwrap();
            wire["start_mcp_servers"].as_array().unwrap().clone()
        };
    let exact = make_start("exact", 0, true, false, false);
    let mut prior = exact.clone();
    for row in &mut prior {
        let tokens = row.as_object_mut().unwrap().remove("full_tokens");
        match row["server"].as_str().unwrap() {
            "mcp__hub" => assert_eq!(tokens, Some(json!(67))),
            "mcp__docs" => assert_eq!(tokens, Some(json!(31))),
            "mcp__late" => {
                assert!(tokens.is_none());
                assert_eq!(row["deferred_tokens"], 5);
            }
            name => panic!("unexpected row {name}"),
        }
    }
    assert_eq!(prior.len(), 3);
    for (case, rows) in [
        ("mismatch", make_start("mismatch", 4, true, false, false)),
        ("unknown", make_start("unknown", 0, true, true, false)),
        (
            "duplicate System",
            make_start("duplicate-system", 0, true, false, true),
        ),
        (
            "no native usage",
            make_start("no-native", 0, false, false, false),
        ),
    ] {
        assert!(
            rows.iter().all(|row| row.get("full_tokens").is_none()),
            "{case}"
        );
        if case != "no native usage" {
            assert_eq!(
                serde_json::to_vec(&rows).unwrap(),
                serde_json::to_vec(&prior).unwrap(),
                "{case}"
            );
        }
    }
}

/// [regress] An unvalidated description is considered for a sole MCP
/// namespace. Its independently rendered count still has to reconcile with
/// the meter within 3 tokens, and the wire carries the same `full_tokens`
/// inside that band. Uncertainty in a builtin prevents the proof entirely.
#[test]
fn single_mcp_namespace_can_reconcile_a_multiline_description() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-single-mcp");
    for (name, delta, builtin_unknown, split, expected) in [
        ("exact", 0, false, false, Some(39)),
        ("unbound-opening", 0, false, false, None),
        ("off-by-four", 4, false, false, None),
        ("banded-over", 3, false, false, Some(39)),
        ("banded-under", -3, false, false, Some(39)),
        ("unknown-builtin", 0, true, false, None),
        ("split", 0, false, true, None),
    ] {
        let long_id = "x".repeat(1025);
        let session = if name == "unbound-opening" {
            long_id.as_str()
        } else {
            CODEX_SESSION
        };
        let mut rows = counted_codex_rows(session, "codex_exec");
        let opening_tokens: u64 = [
            "You are a coding agent.",
            "<permissions>p</permissions>",
            "fix the failing test",
        ]
        .into_iter()
        .map(|text| crate::start_token_meter::count_for_test(text).unwrap())
        .sum();
        let namespace = |name, description| {
            json!({"type":"namespace","name":name,"description":"Tools.",
                "tools":[{"type":"function","name":"run","description":description}]})
        };
        let mut builtin = namespace("local", "Run.\nSecond line.");
        if builtin_unknown {
            builtin["tools"][0]["parameters"] = json!({"oneOf":[{"type":"string"}]});
        }
        let mut tools = vec![builtin, namespace("mcp__hub", "Run.\nSecond line.")];
        if split {
            tools.push(namespace("mcp__docs", "Run."));
        }
        // The multiline builtin section is 25 tokens, plus its 5-token frame.
        let input = (opening_tokens + 8 + 32 + 30 + 39 + u64::from(split) * 31)
            .checked_add_signed(delta)
            .unwrap();
        rows[7] = codex_native_usage(session, input, 0);
        rows[9] = codex_token_count((input, 0, 50), (input, 0, 50));
        rows[9]["payload"]["info"]["model"] = json!("gpt-5.6-sol");
        rows.insert(
            2,
            json!({"type":"response_item","payload":{"type":"additional_tools",
            "role":"developer","tools":tools}}),
        );
        let mut start = parse_codex_start(&dir, name, rows);
        assert_eq!(start.start_tokens_method, Some("o200k_base_v1"), "{name}");
        start.apply_mcp_upload_policy(true);
        let wire = serde_json::to_value(start).unwrap();
        let roster = wire["start_mcp_servers"].as_array().unwrap();
        let counts: Vec<_> = roster
            .iter()
            .filter_map(|row| row["full_tokens"].as_u64())
            .collect();
        assert_eq!(counts, expected.into_iter().collect::<Vec<_>>(), "{name}");
    }
}

/// [behaviour] Each Codex namespace row sends the tokens of its own line
/// from the start's one count of the deferred block: a token across the
/// line's end (`.\n`) is in the block's count and in no row's, a name with no
/// line sends none, and a start sent without its token group sends none.
#[test]
fn codex_namespace_rows_send_their_line_tokens_from_the_block_count() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-codex-row-tokens");
    let block =
        "<tools>\nDeferred tool namespaces:\n- mcp__docs: Read docs.\n- mcp__mail\n</tools>";
    let rows = |session: &str, originator: &str| {
        let mut rows = counted_codex_rows(session, originator);
        let opening = &mut rows[2]["payload"];
        opening["content"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type": "input_text", "text": block}));
        opening["internal_chat_message_metadata_passthrough"]["content_item_kinds"]
            .as_array_mut()
            .unwrap()
            .push(json!("tools.deferred_namespaces"));
        rows[4]["payload"]["state"]["tools"] =
            json!({"mcp__docs": "Read docs.", "mcp__mail": "", "mcp__world_only": ""});
        rows
    };
    let servers = |start: Box<SnapshotSessionStart>| {
        let mut start = *start;
        start.apply_mcp_upload_policy(true);
        serde_json::to_value(start).unwrap()["start_mcp_servers"]
            .as_array()
            .unwrap()
            .clone()
    };
    let row = |servers: &[Value], name: &str| {
        servers
            .iter()
            .find(|row| row["server"] == name)
            .unwrap()
            .clone()
    };
    let counted = parse_codex_start(&dir, CODEX_SESSION, rows(CODEX_SESSION, "codex_exec"));
    assert_eq!(counted.start_tokens_method, Some("o200k_base_v1"));
    assert_eq!(counted.start_tokens_mcp_names, Some(25));
    let sent = servers(counted);
    assert_eq!(
        row(&sent, "mcp__docs"),
        json!({"server": "mcp__docs", "deferred_chars": 23, "deferred_tokens": 8})
    );
    assert_eq!(
        row(&sent, "mcp__mail"),
        json!({"server": "mcp__mail", "deferred_chars": 11, "deferred_tokens": 5})
    );
    assert_eq!(
        row(&sent, "mcp__world_only"),
        json!({"server": "mcp__world_only", "deferred_chars": 0})
    );
    let sum: u64 = sent
        .iter()
        .filter_map(|row| row["deferred_tokens"].as_u64())
        .sum();
    assert!(sum <= 25);
    // A Desktop root with the same opening sends the same parts and row tokens.
    let desktop = "019e253c-7777-7000-9000-cccccccccccc";
    let desktop_start = parse_codex_start(&dir, desktop, rows(desktop, "Codex Desktop"));
    assert_eq!(desktop_start.start_tokens_unavailable, None);
    assert_eq!(desktop_start.start_tokens_method, Some("o200k_base_v1"));
    assert_eq!(desktop_start.start_tokens_mcp_names, Some(25));
    assert_eq!(servers(desktop_start), sent);
    // A gated originator sends the same rows without tokens.
    let gated = parse_codex_start(&dir, desktop, rows(desktop, "unknown"));
    assert_eq!(gated.start_tokens_unavailable, Some("originator_gated"));
    let sent = servers(gated);
    assert_eq!(
        row(&sent, "mcp__docs"),
        json!({"server": "mcp__docs", "deferred_chars": 23})
    );
    assert!(sent.iter().all(|row| row.get("deferred_tokens").is_none()));
}

/// [behaviour] A counted Codex start whose tool section holds no MCP
/// namespace sends the recorded-empty roster: the method beside an empty
/// list, and no row tokens anywhere, beside its token group.
#[test]
fn a_counted_codex_start_without_servers_sends_an_empty_roster_and_no_row_tokens() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-codex-empty-roster-tokens");
    let mut rows = counted_codex_rows(CODEX_SESSION, "codex_exec");
    rows[4]["payload"]["state"]["tools"] = json!({"shell": "Run a command."});
    let mut start = *parse_codex_start(&dir, CODEX_SESSION, rows);
    assert_eq!(start.start_tokens_method, Some("o200k_base_v1"));
    start.apply_mcp_upload_policy(true);
    let sent = serde_json::to_value(&start).unwrap();
    assert_eq!(sent["start_mcp_servers_method"], "mcp_servers_v1");
    assert_eq!(sent["start_mcp_servers"], json!([]));
    assert!(!sent.to_string().contains("deferred_tokens"), "{sent}");
}

#[test]
fn astra_starts_count_when_the_originator_is_supported() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-codex-astra");
    for (model, originator, reason) in [
        ("gpt-6.2-astra", "codex_exec", None),
        ("unlisted-model", "codex_exec", Some("model_not_supported")),
        ("gpt-6.2-astra", "Codex Desktop", None),
        ("gpt-6.2-astra", "codex-tui", Some("originator_gated")),
    ] {
        let mut rows = counted_codex_rows(CODEX_SESSION, originator);
        rows[1]["payload"]["model"] = json!(model);
        rows.last_mut().unwrap()["payload"]["info"]["model"] = json!(model);
        let start = parse_codex_start(&dir, CODEX_SESSION, rows);
        assert_eq!(start.start_tokens_unavailable, reason, "{model}");
        let method = reason.is_none().then_some("o200k_base_v1");
        assert_eq!(start.start_tokens_method, method, "{model}");
    }
}

fn assert_unproven(start: &SnapshotSessionStart, label: &str) {
    assert_eq!(start.first_request_uncached_input_tokens, None, "{label}");
    assert_eq!(start.first_request_cache_read_tokens, None, "{label}");
    assert_eq!(
        start.start_tokens_unavailable,
        Some("request1_unproven"),
        "{label}"
    );
    assert_eq!(start.start_tokens_method, None, "{label}");
    assert_eq!(start.start_tokens_prompt, None, "{label}");
}

/// [money] Request 1 pairs one request's two halves only: an alias cached
/// value, a bare last-usage row that set the first-turn total, a new task,
/// a native turn that is not the UI's, or a refused native record (with no
/// tool output to fence it otherwise) each leave it unproven; an exact
/// replay of the native record does not.
#[test]
fn request_1_pairs_only_one_requests_literal_halves() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-codex-pairing-bounds");
    let row_index = |rows: &[Value], kind: &str| {
        rows.iter()
            .position(|row| row["type"] == kind || row["payload"]["type"] == kind)
            .unwrap()
    };
    // The literal cached value disagrees with the alias the money path reads.
    let session = "019e253c-7777-7000-9000-000000000001";
    let mut rows = counted_codex_rows(session, "codex_exec");
    let last = rows.len() - 1;
    rows[last]["payload"]["info"]["last_token_usage"]["cache_read_tokens"] = json!(0);
    // The native half agrees with the alias, not the literal: only the
    // literal comparison catches it.
    for row in &mut rows {
        if row["type"] == "token_usage_record" {
            row["payload"]["usage"]["cached_input_tokens"] = json!(0);
            row["payload"]["thread_token_usage"]["cached_input_tokens"] = json!(0);
        }
    }
    assert_unproven(
        &parse_codex_start(&dir, session, rows),
        "alias cached value",
    );
    // A bare last-usage row set the first-turn total before the admitted one.
    let session = "019e253c-7777-7000-9000-000000000002";
    let mut rows = counted_codex_rows(session, "codex_exec");
    let native = row_index(&rows, "token_usage_record");
    rows.insert(
        native,
        json!({"type": "event_msg", "payload": {"type": "token_count", "info": {
            "total_token_usage": {"input_tokens": 0, "cached_input_tokens": 0,
                "output_tokens": 0},
            "last_token_usage": {"input_tokens": 1000, "cached_input_tokens": 0,
                "output_tokens": 5}}}}),
    );
    assert_unproven(
        &parse_codex_start(&dir, session, rows),
        "bare watermark row",
    );
    // The native record names another turn.
    let session = "019e253c-7777-7000-9000-000000000004";
    let mut rows = counted_codex_rows(session, "codex_exec");
    let native = row_index(&rows, "token_usage_record");
    rows[native]["payload"]["turn_id"] = json!("turn-9");
    assert_unproven(&parse_codex_start(&dir, session, rows), "native turn");
    // A refused native record, then a valid one, and no tool output between.
    let session = "019e253c-7777-7000-9000-000000000005";
    let mut rows = counted_codex_rows(session, "codex_exec");
    rows.retain(|row| row["payload"]["type"] != "function_call_output");
    let native = row_index(&rows, "token_usage_record");
    let mut refused = rows[native].clone();
    refused["payload"]["usage"]
        .as_object_mut()
        .unwrap()
        .remove("cached_input_tokens");
    rows.insert(native, refused);
    assert_unproven(&parse_codex_start(&dir, session, rows), "refused native");
    // The same native record twice is one half: still proven.
    let session = "019e253c-7777-7000-9000-000000000006";
    let mut rows = counted_codex_rows(session, "codex_exec");
    let native = row_index(&rows, "token_usage_record");
    let again = rows[native].clone();
    rows.insert(native + 1, again);
    let start = parse_codex_start(&dir, session, rows);
    assert_eq!(
        start.first_request_uncached_input_tokens,
        Some(200),
        "replay"
    );
    assert_eq!(start.start_tokens_method, Some("o200k_base_v1"), "replay");
}

/// [money] A new task between the two halves fences request 1.
#[test]
fn a_new_task_between_the_halves_fences_request_1() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-codex-task-fence");
    let session = "019e253c-7777-7000-9000-000000000003";
    let mut rows = counted_codex_rows(session, "codex_exec");
    let last = rows.len() - 1;
    rows.insert(
        last,
        json!({"type": "event_msg", "payload": {"type": "task_started"}}),
    );
    assert_unproven(&parse_codex_start(&dir, session, rows), "task_started");
}

/// A group needs a supported model named before input closed.
#[test]
fn a_start_with_no_model_evidence_sends_no_group() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-codex-model-evidence");
    let session = "019e253c-7777-7000-9000-000000000007";
    let mut rows = counted_codex_rows(session, "codex_exec");
    rows.retain(|row| row["type"] != "turn_context");
    let start = parse_codex_start(&dir, session, rows);
    assert_eq!(start.start_tokens_method, None);
    assert_eq!(start.start_tokens_unavailable, Some("model_not_supported"));
    // The pairing itself is proven: today's breakdown stays.
    assert_eq!(start.first_request_uncached_input_tokens, Some(200));
}

/// [money] A start an earlier build began (a version 1 fact) leaves that
/// state only for a proven group; an early fence keeps it, so finish sends
/// today's rule for the final prefix, never a breakdown decided earlier.
#[test]
fn a_v1_start_stays_v1_unless_a_full_read_proves_a_group() {
    use crate::snapshots::{apply_codex_line, SnapshotAccumulator, SnapshotSource};
    let state_after_seed = |rows: Vec<Value>, stored_header: &Value| {
        let mut acc = SnapshotAccumulator::new(SnapshotSource::Codex);
        // A stored v1 fact, of the session `stored_header` names.
        let mut stored = SessionStartState::default();
        stored.note_codex_session_meta(stored_header);
        stored.set_codex_tokens_for_test(CodexStartTokens::RestoredV1);
        acc.session_start.seed_codex_tokens_from(&stored);
        crate::start_token_meter::with_test_lend(|| {
            for row in &rows {
                apply_codex_line(row, &mut acc);
            }
        });
        let state = acc.session_start.codex_tokens_for_test();
        let first_turn = acc.first_turn_context_tokens;
        let wire = (*std::mem::take(&mut acc.session_start))
            .finish(true, first_turn, CODEX_PARTS_METHOD, None, None, None)
            .expect("a start");
        (state, wire)
    };
    let state_after = |rows: Vec<Value>| {
        let header = rows[0].clone();
        state_after_seed(rows, &header)
    };
    // Today's (base) first-request split, from the rows alone: the first
    // admitted request's input less its cached reads, and the reads.
    let base = |rows: &[Value]| {
        rows.iter()
            .find_map(|row| {
                let last = row.pointer("/payload/info/last_token_usage")?;
                let input = last["input_tokens"].as_u64()?;
                let cached = last["cached_input_tokens"].as_u64()?;
                Some((Some(input - cached), Some(cached)))
            })
            .expect("a request")
    };
    let split = |wire: &SnapshotSessionStart| {
        (
            wire.first_request_uncached_input_tokens,
            wire.first_request_cache_read_tokens,
        )
    };
    let session = "019e253c-7777-7000-9000-000000000008";
    let rows = counted_codex_rows(session, "codex_exec");
    let (proven, wire) = state_after(rows.clone());
    assert!(
        matches!(proven, CodexStartTokens::Sealed(_)),
        "a proven group: {proven:?}"
    );
    assert_eq!(split(&wire), base(&rows), "the group keeps the base split");
    assert_eq!(wire.start_tokens_method, Some("o200k_base_v1"));
    // Tool output before either half fences early; the UI half comes later.
    let mut rows = counted_codex_rows(session, "codex_exec");
    let native = rows
        .iter()
        .position(|row| row["type"] == "token_usage_record")
        .unwrap();
    rows.insert(
        native,
        json!({"type": "response_item", "payload": {"type": "function_call_output", "call_id": "c1", "output": "ok"}}),
    );
    let (fenced, wire) = state_after(rows.clone());
    assert_eq!(fenced, CodexStartTokens::RestoredV1);
    assert_eq!(wire.start_tokens_unavailable, Some("counted_before_update"));
    assert_eq!(
        split(&wire),
        base(&rows),
        "today's rule for the final prefix"
    );
    // Another session's fact at the same path (same directory and start
    // second): the seed is dropped and the fresh start, unproven, omits the
    // split the base build sends for this prefix.
    let mut other = rows[0].clone();
    other["payload"]["id"] = json!("019e253c-7777-7000-9000-0000000000ff");
    let (fresh, wire) = state_after_seed(rows.clone(), &other);
    assert!(
        matches!(fresh, CodexStartTokens::Sealed(_)),
        "a seed from another session does not apply"
    );
    assert_eq!(
        base(&rows),
        (Some(200), Some(800)),
        "the base split is present"
    );
    assert_eq!(wire.start_tokens_unavailable, Some("request1_unproven"));
    assert_eq!(
        split(&wire),
        (None, None),
        "the fresh failing start omits it"
    );
}

/// A close only the opening saw (another thread's native record) is a
/// disagreement: no group, and the proven breakdown stays.
#[test]
fn a_close_only_the_opening_saw_is_unsupported_input() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-codex-close-disagreement");
    let session = "019e253c-7777-7000-9000-00000000000c";
    let mut rows = counted_codex_rows(session, "codex_exec");
    let reasoning = rows
        .iter()
        .position(|row| row["payload"]["type"] == "reasoning")
        .unwrap();
    let mut other = codex_native_usage("019e253c-7777-7000-9000-0000000000ee", 500, 0);
    other["payload"]["response_id"] = json!("resp-other");
    rows.insert(reasoning, other);
    let start = parse_codex_start(&dir, session, rows);
    assert_eq!(start.start_tokens_method, None);
    assert_eq!(start.start_tokens_unavailable, Some("input_not_supported"));
    assert_eq!(start.first_request_uncached_input_tokens, Some(200));
}

/// [money] A native-first pair keeps its record's turn: a later context for
/// another turn fences; and a second record with the same response id but
/// different usage is a conflict, not a replay.
#[test]
fn a_native_turn_and_a_same_id_conflict_fence_request_1() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-codex-native-turn");
    // No turn id before close; the native record names turn-1; a later
    // context names turn-2.
    let session = "019e253c-7777-7000-9000-000000000009";
    let mut rows = counted_codex_rows(session, "codex_exec");
    for row in &mut rows {
        if row["type"] == "turn_context" {
            row["payload"].as_object_mut().unwrap().remove("turn_id");
        }
    }
    let native = rows
        .iter()
        .position(|row| row["type"] == "token_usage_record")
        .unwrap();
    rows.insert(
        native + 1,
        json!({"type": "turn_context", "payload": {"turn_id": "turn-2", "model": "gpt-5.6-sol"}}),
    );
    assert_unproven(&parse_codex_start(&dir, session, rows), "late turn");
    // The same response id again with another output count.
    let session = "019e253c-7777-7000-9000-00000000000a";
    let mut rows = counted_codex_rows(session, "codex_exec");
    let native = rows
        .iter()
        .position(|row| row["type"] == "token_usage_record")
        .unwrap();
    let mut conflict = rows[native].clone();
    conflict["payload"]["usage"]["output_tokens"] = json!(51);
    conflict["payload"]["usage"]["total_tokens"] = json!(1051);
    conflict["payload"]["thread_token_usage"] = conflict["payload"]["usage"].clone();
    rows.insert(native + 1, conflict);
    assert_unproven(&parse_codex_start(&dir, session, rows), "same-id conflict");
}

/// [money] The production scan route lends the meter: a proven `codex_exec`
/// start read by a Codex root scan (no direct parse, no test lend) sends its
/// token group.
#[test]
fn a_root_scan_lends_the_meter_and_counts_a_proven_start() {
    let dir = crate::test_scratch::ScratchDir::new("session-start-codex-scan-route");
    let sessions = dir.join(".codex/sessions");
    let day = sessions.join("2026/10/18");
    std::fs::create_dir_all(&day).expect("create sessions");
    let session = "019e253c-7777-7000-9000-00000000000b";
    write_codex(&day, session, counted_codex_rows(session, "codex_exec"));
    let mut index = crate::snapshots::ScanIndex::default();
    let scan = crate::snapshots::scan_source_roots_with_limit_and_attribution(
        SnapshotSource::Codex,
        std::slice::from_ref(&sessions),
        &mut index,
        "2026-10-18T10:05:00Z",
        crate::snapshots::BACKFILL_WINDOW_DAYS,
        crate::snapshots::MAX_BACKFILL_FILES_PER_SOURCE,
        None,
        None,
        &[],
        false,
    )
    .expect("scan the Codex root");
    assert_eq!(scan.discovered_file_count, 1, "{scan:#?}");
    let start = scan
        .snapshots
        .iter()
        .find_map(|item| item.session_start.as_ref())
        .unwrap_or_else(|| panic!("no session start: {scan:#?}"));
    assert_eq!(start.start_tokens_method, Some("o200k_base_v1"));
    assert_eq!(start.start_tokens_unavailable, None);
    assert_eq!(start.first_request_uncached_input_tokens, Some(200));
}

#[cfg(test)]
impl SessionStartState {
    /// Distinct opening parts and three present requests, so their stored
    /// bytes occur once in a head.
    pub(in crate::snapshots) fn set_grown_for_test(&mut self) {
        for (i, part) in self.parts.iter_mut().enumerate() {
            *part = 7_000_001 + i as u64;
        }
        for (i, request) in self.requests.iter_mut().enumerate() {
            *request = Some(OpeningRequest {
                context_tokens: 9_000_001 + i as u64,
                output_tokens: 8_000_001 + i as u64,
                ..OpeningRequest::default()
            });
        }
    }

    pub(in crate::snapshots) fn parts_for_test(&self) -> Vec<u64> {
        self.parts.to_vec()
    }

    pub(in crate::snapshots) fn set_mcp_schemas_for_test(&mut self, chars: Option<u64>) {
        self.mcp_schemas = chars;
    }

    /// A measured request 1 with `blocks` image and document blocks.
    pub(in crate::snapshots) fn set_start_media_blocks_for_test(&mut self, blocks: u64) {
        self.parts_closed = true;
        self.parts_unmeasurable = false;
        self.start_media_blocks = blocks;
    }

    pub(in crate::snapshots) fn start_media_blocks_for_test(&self) -> u64 {
        self.start_media_blocks
    }

    pub(in crate::snapshots) fn mcp_schemas_for_test(&self) -> Option<u64> {
        self.mcp_schemas
    }

    pub(in crate::snapshots) fn requests_present_for_test(&self) -> Vec<bool> {
        self.requests.iter().map(Option::is_some).collect()
    }

    /// `parts` and `requests` stored as a build with these lengths wrote them.
    pub(in crate::snapshots) fn grown_bytes_for_test(
        &self,
        parts: usize,
        requests: usize,
    ) -> (Vec<u8>, Vec<u8>) {
        (
            crate::durable_tail_codec::grown_bytes_for_test(&self.parts, parts),
            crate::durable_tail_codec::grown_bytes_for_test(&self.requests, requests),
        )
    }

    /// `Part` in stored order. The match is exhaustive, so a new variant
    /// must be listed here.
    pub(in crate::snapshots) fn part_order_for_test() -> Vec<&'static str> {
        let name = |part: Part| match part {
            Part::Tools => "Tools",
            Part::System => "System",
            Part::Instructions => "Instructions",
            Part::Memory => "Memory",
            Part::Skills => "Skills",
            Part::Agents => "Agents",
            Part::McpNames => "McpNames",
            Part::McpInstructions => "McpInstructions",
            Part::HooksEnv => "HooksEnv",
            Part::Prompt => "Prompt",
            Part::Other => "Other",
        };
        let all = [
            Part::Tools,
            Part::System,
            Part::Instructions,
            Part::Memory,
            Part::Skills,
            Part::Agents,
            Part::McpNames,
            Part::McpInstructions,
            Part::HooksEnv,
            Part::Prompt,
            Part::Other,
        ];
        assert_eq!(all.len(), PARTS);
        all.iter()
            .enumerate()
            .map(|(i, part)| {
                assert_eq!(*part as usize, i, "{part:?}");
                name(*part)
            })
            .collect()
    }
}

mod command_files;
mod instruction_files;
