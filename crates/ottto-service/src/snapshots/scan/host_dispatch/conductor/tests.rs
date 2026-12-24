//! Synthetic native lines. No host installation, database or real prompts.
use super::*;
use crate::snapshots::sources::{
    claude::line::apply_claude_code_line, codex::line::apply_codex_line,
};
use crate::snapshots::SnapshotSource::{ClaudeCode, Codex, Pi};
use serde_json::json;

fn hint(supported: bool) -> ActivityHintResponse {
    crate::snapshot_client::decode_activity_hint(json!({
        "source":"codex","server_time":AT,"record_count_15m":0,"record_count_24h":0,
        "local_usage_reconciliation_enabled":true,"backfill_window_days":30,"recommended_scan_after":AFTER,
        "session_attribution_enabled":true,"host_dispatch_supported":supported
    })).unwrap()
}

const CHILD: &str = "00000000-0000-4000-8000-00000000000a";
const AT: &str = "2026-01-01T00:00:00Z";
const AFTER: &str = "2026-01-01T00:00:01Z";
const LATE: &str = "2026-01-01T00:01:01Z";
const ROOT: &str = "fixture/conductor/workspaces";
const CWD: &str = "fixture/conductor/workspaces/repo/branch";
const MARKER: &str = "mcp__conductor__GetWorkspaceDiff";

fn page(cache: &Arc<SharedCache>) -> Page {
    Page(ACTIVE.replace(Some(Active {
        cache: cache.clone(),
        root: Arc::new(ROOT.into()),
    })))
}

fn native(source: SnapshotSource) -> SnapshotAccumulator {
    let mut acc = SnapshotAccumulator::new(source);
    acc.session_start.enable_mcp_roster();
    acc
}

fn child(entry: Value, name: &str, at: &str) -> SnapshotAccumulator {
    let mut acc = native(ClaudeCode);
    apply_claude_code_line(
        &json!({"sessionId": CHILD, "timestamp":at, "entrypoint":entry,
        "entrypointInherited":entry=="claude-desktop", "type":"attachment",
        "attachment":{"type":"deferred_tools_delta","addedNames":[name]}}),
        &mut acc,
    );
    acc
}

fn claude_member(acc: &SnapshotAccumulator) -> Value {
    json!(acc.conductor_claude(Path::new("fixture.jsonl")))
}

/// [behaviour] Require an owned local tool and a nonterminal launcher.
#[test]
fn claude_marker_is_exact_and_fails_closed() {
    let cache = Arc::default();
    let acc = child(json!("sdk-ts"), MARKER, AFTER);
    assert!(claude_member(&acc).is_null());
    let _page = page(&cache);
    for (entry, name, matches) in [
        (json!("sdk-ts"), MARKER, true),
        (
            json!("claude-desktop"),
            "mcp__conductor__GetTerminalOutput",
            true,
        ),
        (json!("sdk-ts"), "mcp__conductor__DiffComment", true),
        (json!("sdk-ts"), "mcp__conductor__GetDiffComments", true),
        (
            json!("sdk-ts"),
            "mcp__conductor_other__GetWorkspaceDiff",
            false,
        ),
        (json!("cli"), MARKER, false),
        (Value::Null, MARKER, false),
        (json!("sdk-ts"), "mcp__conductor__create_session", false),
    ] {
        assert_eq!(
            !claude_member(&child(entry, name, AFTER)).is_null(),
            matches
        );
    }
    for name in [
        "mcp__conductor_app__GetTerminalOutput",
        "mcp__conductor_app__GetWorkspaceDiff",
        "mcp__conductor_app__DiffComment",
        "mcp__conductor_app__GetDiffComments",
    ] {
        assert_eq!(
            claude_member(&child(json!("sdk-ts"), name, AFTER))["app"],
            "conductor"
        );
    }
    let mut mixed = child(json!("sdk-ts"), MARKER, AFTER);
    apply_claude_code_line(
        &json!({"sessionId":CHILD,"type":"attachment","attachment":{"type":"deferred_tools_delta",
            "addedNames":["mcp__conductor__GetTerminalOutput","mcp__conductor_app__DiffComment",
                "mcp__conductor_app__GetDiffComments"]}}),
        &mut mixed,
    );
    assert!(claude_member(&mixed).is_null());
    assert!(!conductor_app(Pi, &acc.origin, &acc.session_start, None));
    let mut copied = native(ClaudeCode);
    apply_claude_code_line(
        &json!({"type":"attachment","forkedFrom":{"sessionId":"parent","messageUuid":"copy"},
        "attachment":{"type":"deferred_tools_delta","addedNames":[MARKER]}}),
        &mut copied,
    );
    assert!(!copied.session_start.has_tool(MARKER));
    let mut full = acc;
    let names: Vec<_> = (0..4096)
        .map(|n| format!("mcp__fixture__tool{n}"))
        .collect();
    apply_claude_code_line(
        &json!({"type":"attachment","attachment":{"type":"deferred_tools_delta","addedNames":names}}),
        &mut full,
    );
    assert!(claude_member(&full).is_null());
}

fn pair(kind: &str, id: &str, agent: &str, text: &str) -> (Value, Value) {
    let request = json!({"sessionId":"creator","timestamp":AT,"type":"assistant",
        "message":{"role":"assistant","content":[{"type":"tool_use","id":id,
        "name":format!("mcp__conductor__{kind}"),"input":{"sessionId":CHILD,"message":text}}]}});
    let body = json!({"session":{"id":CHILD,"agent":agent},"messageError":null,"ignored":true});
    let result = json!({"sessionId":"creator","timestamp":AFTER,"type":"user",
        "message":{"role":"user","content":[{"type":"tool_result","tool_use_id":id,
        "content":[{"type":"text","text":body.to_string()}]}]}});
    (request, result)
}

fn deliver(cache: &Arc<SharedCache>, (request, result): (Value, Value)) {
    for row in [request, result] {
        deliver_row(cache, row);
    }
}

fn deliver_row(cache: &Arc<SharedCache>, row: Value) {
    let _page = page(cache);
    let mut read = 0;
    let mut acc = native(ClaudeCode);
    reading(&mut read, || apply_claude_code_line(&row, &mut acc));
    validated(read, &acc);
}

/// [behaviour] Only a successful owned result binds. An earlier child or
/// inherited start never proves who opened the session.
#[test]
fn claude_links_cross_pages_without_changing_lineage() {
    let cache = Arc::default();
    let _page = page(&cache);
    let mut target = child(json!("sdk-ts"), MARKER, AFTER);
    let base = json!({"app":"conductor","version":1});
    assert_eq!(claude_member(&target), base);
    for case in [
        "error",
        "mismatch",
        "missing",
        "bad input",
        "multiple",
        "copied",
        "wrong tool",
        "trimmed",
        "other namespace",
        "wrong owner",
    ] {
        let (mut request, mut result) = pair("CreateSession", case, "claude", "create");
        let block = &mut result["message"]["content"][0];
        match case {
            "error" => block["is_error"] = json!(true),
            "mismatch" => {
                block["content"][0]["text"] = json!(
                    json!({"session":{"id":"other","agent":"claude"},"messageError":null})
                        .to_string()
                )
            }
            "missing" => {
                block["content"][0]["text"] =
                    json!(json!({"session":{"id":CHILD,"agent":"claude"}}).to_string())
            }
            "bad input" => {
                request["message"]["content"][0]["input"]["sessionId"] = json!(CHILD.to_uppercase())
            }
            "multiple" => block["content"]
                .as_array_mut()
                .unwrap()
                .push(json!({"type":"text","text":"extra"})),
            "copied" => result["forkedFrom"] = json!({"sessionId":"parent","messageUuid":"copy"}),
            "trimmed" => {
                request["message"]["content"][0]["name"] = json!("mcp__conductor__CreateSession ")
            }
            "other namespace" => {
                request["message"]["content"][0]["name"] =
                    json!("mcp__conductor_other__CreateSession")
            }
            "wrong tool" => block["tool_use_id"] = json!("unrelated"),
            _ => result["sessionId"] = json!("other"),
        }
        deliver(&cache, (request, result));
        assert_eq!(claude_member(&target), base, "{case}");
    }
    deliver(&cache, pair("CreateSession", "create", "claude", "start"));
    deliver(&cache, pair("SendSessionMessage", "send", "claude", "next"));
    assert_eq!(
        claude_member(&target),
        json!({"app":"conductor","version":1,"opening_sender":"agent","followup_senders":["agent"]})
    );
    target.claude_fork_parent = Some("parent".into());
    assert!(claude_member(&target).get("opening_sender").is_none());
    let early = child(json!("sdk-ts"), MARKER, "2025-12-31T23:59:59Z");
    assert_eq!(
        claude_member(&early),
        json!({"app":"conductor","version":1,"followup_senders":["agent"]})
    );
    cache.observe_conductor_hint(ClaudeCode, &hint(false));
    cache.observe_conductor_hint(ClaudeCode, &hint(true));
    assert_eq!(claude_member(&early), base);
}

fn rollout(id: &str, origin: &str, cwd: Value, tools: Value, at: &str) -> SnapshotAccumulator {
    let mut acc = native(Codex);
    for row in [
        json!({"type":"session_meta","timestamp":at,"payload":{"id":id,"originator":origin,"source":"vscode","cwd":cwd,"timestamp":at}}),
        json!({"type":"world_state","timestamp":at,"payload":{"full":true,"state":{"tools":tools}}}),
        json!({"type":"turn_context","timestamp":at,"payload":{"cwd":CWD}}),
    ] {
        apply_codex_line(&row, &mut acc);
    }
    acc
}

fn codex_member(acc: &SnapshotAccumulator) -> Option<HostDispatch> {
    dispatch(
        Codex,
        &acc.origin,
        &acc.session_start,
        acc.source_session_id.as_deref()?,
        acc.started_at.as_deref(),
        !acc.codex_is_fork,
    )
}

/// [behaviour] Header cwd, SDK and opening world namespace are independent.
#[test]
fn codex_requires_all_legs_on_the_opening() {
    let _page = page(&Arc::default());
    let tools = json!({"mcp__conductor":"local"});
    for (origin, cwd, world, expected) in [
        ("codex_sdk_ts", json!(CWD), tools.clone(), true),
        (
            "codex_sdk_ts",
            json!(CWD),
            json!({"mcp__conductor_other":"local"}),
            false,
        ),
        ("cli", json!(CWD), tools.clone(), false),
        ("codex_sdk_ts", json!(CWD), json!({}), false),
        ("codex_sdk_ts", Value::Null, tools.clone(), false),
        (
            "codex_sdk_ts",
            json!("fixture/elsewhere"),
            tools.clone(),
            false,
        ),
        (
            "codex_sdk_ts",
            json!("fixture/conductor/workspaces-copy/repo"),
            tools.clone(),
            false,
        ),
        (
            "codex_sdk_ts",
            json!("fixture/conductor/workspaces/../repo"),
            tools,
            false,
        ),
    ] {
        let acc = rollout(CHILD, origin, cwd, world, AFTER);
        assert_eq!(codex_member(&acc).is_some(), expected);
    }
}

fn codex_target(id: &str, opening: &str, at: &str) -> SnapshotAccumulator {
    codex_target_with_followup(id, opening, "follow", at)
}

fn codex_target_with_followup(
    id: &str,
    opening: &str,
    followup: &str,
    at: &str,
) -> SnapshotAccumulator {
    let acc = rollout(
        id,
        "codex_sdk_ts",
        json!(CWD),
        json!({"mcp__conductor":"local"}),
        at,
    );
    with_messages(acc, opening, followup, at)
}

fn with_messages(
    mut acc: SnapshotAccumulator,
    opening: &str,
    followup: &str,
    at: &str,
) -> SnapshotAccumulator {
    let mut read = 0;
    reading(&mut read, || {
        for text in [opening, followup] {
            apply_codex_line(
                &json!({"type":"response_item","timestamp":at,"payload":{"role":"user","type":"message",
            "internal_chat_message_metadata_passthrough":{"content_item_kinds":["user.text"]},
            "content":[{"type":"input_text","text":text}]}}),
                &mut acc,
            );
        }
    });
    validated(read, &acc);
    acc
}

/// [regress] The renamed tools identify both targets and bind both kinds of successful calls.
#[test]
fn conductor_app_namespace_preserves_sender_links() {
    let cache = Arc::default();
    let _page = page(&cache);
    let claude = child(
        json!("sdk-ts"),
        "mcp__conductor_app__GetWorkspaceDiff",
        AFTER,
    );
    let codex = rollout(
        CHILD,
        "codex_sdk_ts",
        json!(CWD),
        json!({"mcp__conductor_app":"local"}),
        AFTER,
    );
    assert!(codex
        .session_start
        .has_opening_namespace("mcp__conductor_app"));
    assert!(!codex.session_start.has_opening_namespace("mcp__conductor"));
    let codex = with_messages(codex, "context start", "follow", AFTER);
    let base = json!({"app":"conductor","version":1});
    assert_eq!(claude_member(&claude), base);
    assert_eq!(json!(codex_member(&codex)), base);
    for agent in ["claude", "codex"] {
        for (kind, text) in [("CreateSession", "start"), ("SendSessionMessage", "follow")] {
            let (mut request, result) = pair(kind, &format!("{agent}-{kind}"), agent, text);
            request["message"]["content"][0]["name"] = json!(format!("mcp__conductor_app__{kind}"));
            deliver(&cache, (request, result));
        }
    }
    let expected = json!({"app":"conductor","version":1,"opening_sender":"agent","followup_senders":["agent"]});
    assert_eq!(claude_member(&claude), expected);
    assert_eq!(json!(codex_member(&codex)), expected);
}

/// [behaviour] Matching is symmetric until the upload boundary and must
/// stay one-to-one on both sides, even when another rollout arrives late.
#[test]
fn codex_links_in_either_order_then_rejects_ambiguity_and_expiry() {
    for reverse in [false, true] {
        let cache = Arc::default();
        let _page = page(&cache);
        let send = || {
            deliver(&cache, pair("CreateSession", "create", "codex", "start"));
            deliver(
                &cache,
                pair("SendSessionMessage", "send", "codex", "follow"),
            );
        };
        if !reverse {
            send();
        }
        let acc = codex_target(CHILD, "context start", AFTER);
        let mut item = SnapshotItem {
            source_session_id: CHILD.into(),
            host_dispatch: codex_member(&acc),
            ..Default::default()
        };
        if reverse {
            send();
        }
        cache.refresh_conductor(Codex, std::slice::from_mut(&mut item));
        assert_eq!(
            json!(item.host_dispatch),
            json!({"app":"conductor","version":1,"opening_sender":"agent","followup_senders":["agent"]})
        );
        deliver(&cache, pair("CreateSession", "second", "codex", "start"));
        let other = codex_target("00000000-0000-4000-8000-00000000000b", "unrelated", AFTER);
        assert_eq!(
            json!(codex_member(&acc)),
            json!({"app":"conductor","version":1})
        );
        assert_eq!(
            json!(codex_member(&other)),
            json!({"app":"conductor","version":1})
        );
        cache
            .conductor
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .expire(Instant::now() + TTL);
        send();
        assert_eq!(
            json!(codex_member(&acc)),
            json!({"app":"conductor","version":1})
        );
    }
}

/// [behaviour] Opening needs a suffix inside the inclusive minute.
/// Follow-ups need exact equality, including whitespace.
#[test]
fn codex_link_boundaries() {
    for (at, opening, expected) in [
        (LATE, "prefix start", false),
        (AFTER, "start suffix", false),
        ("2026-01-01T00:01:00Z", "prefix start", true),
    ] {
        let cache = Arc::default();
        let _page = page(&cache);
        deliver(&cache, pair("CreateSession", "open", "codex", "start"));
        deliver(
            &cache,
            pair("SendSessionMessage", "later", "codex", "follow "),
        );
        let wire = json!(codex_member(&codex_target(CHILD, opening, at)));
        assert_eq!(wire.get("opening_sender").is_some(), expected);
        assert!(wire.get("followup_senders").is_none());
    }
}

/// [behaviour] A prompt read only by a continuation survives until the
/// ordinary page finishes. An off hint without any intervening scan clears it.
#[test]
fn continuation_uses_cached_consent_without_another_host_read() {
    use crate::snapshots::{OwnedSourceScan, ScanIndex};
    use crate::transcript_acquisition::Scope;
    let cache = Arc::new(SharedCache::default());
    let scan = OwnedSourceScan::new_continuation(&[], ScanIndex::default(), AT, 30, 10, None, None)
        .with_sampled_acquisition(cache.clone(), Scope("fixture".into()))
        .with_conductor(Path::new("fixture"), &hint(true));
    let acc = {
        let _step = Page::enter(scan.sampling.as_ref());
        codex_target(CHILD, "context start", AFTER)
    };
    let _step = page(&cache);
    deliver(&cache, pair("CreateSession", "open", "codex", "start"));
    assert_eq!(json!(codex_member(&acc))["opening_sender"], "agent");
    let mut off = hint(true);
    off.session_attribution_enabled = false;
    cache.observe_conductor_hint(Codex, &off);
    cache.observe_conductor_hint(Codex, &hint(true));
    deliver(&cache, pair("CreateSession", "open", "codex", "start"));
    assert_eq!(
        json!(codex_member(&acc)),
        json!({"app":"conductor","version":1})
    );
}

/// [behaviour] A refused file cannot supply either half of a link.
#[test]
fn only_revalidated_reads_can_supply_sender_evidence() {
    let cache = Arc::default();
    let _page = page(&cache);
    let child = child(json!("sdk-ts"), MARKER, AFTER);
    let (request, result) = pair("CreateSession", "pending", "claude", "start");
    for conflict in [true, false] {
        let mut read = 0;
        let mut acc = native(ClaudeCode);
        reading(&mut read, || {
            apply_claude_code_line(&request, &mut acc);
            apply_claude_code_line(&result, &mut acc);
            if conflict {
                apply_claude_code_line(&json!({"sessionId":"another"}), &mut acc);
            }
        });
        assert!(claude_member(&child).get("opening_sender").is_none());
        validated(read, &acc);
        if conflict {
            assert!(claude_member(&child).get("opening_sender").is_none());
        }
    }
    assert_eq!(claude_member(&child)["opening_sender"], "agent");
}

/// [behaviour] An expired competitor cannot turn a tie into a positive.
#[test]
fn ambiguity_survives_expiry_on_either_side() {
    let cache = Arc::default();
    let _page = page(&cache);
    deliver(&cache, pair("CreateSession", "one", "codex", "start"));
    codex_target("00000000-0000-4000-8000-00000000000b", "unrelated", AFTER);
    deliver(&cache, pair("CreateSession", "two", "codex", "start"));
    deliver(
        &cache,
        pair("SendSessionMessage", "send", "codex", "follow"),
    );
    let acc = codex_target(CHILD, "context start", AFTER);
    {
        let mut guard = cache.conductor.lock().unwrap();
        let links = guard.as_mut().unwrap();
        let later = Instant::now() + TTL;
        for call in links.calls.iter_mut().skip(1) {
            call.seen = later;
        }
        for item in links.items.iter_mut().skip(2) {
            item.seen = later;
        }
        links.expire(later);
        assert_eq!((links.calls.len(), links.items.len()), (2, 2));
        assert!(links.items[0].matches(&links.calls[0], &links.suffixes));
        assert!(links.items[1].matches(&links.calls[1], &links.suffixes));
    }
    assert_eq!(
        json!(codex_member(&acc)),
        json!({"app":"conductor","version":1})
    );
}

/// [regress] Even the earliest pending requests, their successful results
/// and the first targets remain eligible throughout a burst.
#[test]
fn all_pending_calls_inside_the_ttl_can_match() {
    let cache = Arc::default();
    let _page = page(&cache);
    let mut results = Vec::new();
    let mut sessions = Vec::new();
    for i in 0..70 {
        let id = format!("00000000-0000-4000-8000-{i:012x}");
        let text = format!("start-{i:03}");
        let (request, result) = pair("CreateSession", &format!("codex-{i}"), "codex", &text);
        deliver_row(&cache, request);
        results.push(result);
        let (mut request, mut result) =
            pair("CreateSession", &format!("claude-{i}"), "claude", &text);
        request["message"]["content"][0]["input"]["sessionId"] = json!(id);
        result["message"]["content"][0]["content"][0]["text"] =
            json!(json!({"session":{"id":id,"agent":"claude"},"messageError":null}).to_string());
        deliver_row(&cache, request);
        results.push(result);
        sessions.push((id, text));
    }
    assert_eq!(
        cache
            .conductor
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .calls
            .len(),
        140
    );
    for row in results {
        deliver_row(&cache, row);
    }
    for (id, text) in &sessions {
        codex_target(id, &format!("context {text}"), AFTER);
    }
    for (id, _) in &sessions {
        for source in [ClaudeCode, Codex] {
            let member = cache.senders(source, id, Some(AFTER), true);
            assert_eq!(json!(member)["opening_sender"], "agent");
        }
    }
    cache
        .conductor
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .expire(Instant::now() + TTL);
    for source in [ClaudeCode, Codex] {
        let member = cache.senders(source, &sessions[0].0, Some(AFTER), true);
        assert!(json!(member).get("opening_sender").is_none());
    }
}

/// [regress] Full hashes distinguish messages that differ past 16 KiB.
/// Opening suffixes can start after arbitrary Unicode context in either order.
#[test]
fn long_messages_match_without_truncation_in_either_order() {
    let text = format!("{}終", "a".repeat(16 * 1024));
    let changed = format!("{}別", "a".repeat(16 * 1024));
    for reverse in [false, true] {
        let cache = Arc::default();
        let _page = page(&cache);
        let send = || {
            deliver(&cache, pair("CreateSession", "start", "codex", &text));
            deliver(&cache, pair("SendSessionMessage", "follow", "codex", &text));
        };
        if !reverse {
            send();
        }
        let acc = codex_target_with_followup(CHILD, &format!("前置{text}"), &text, AFTER);
        let other = codex_target_with_followup(
            "00000000-0000-4000-8000-00000000000b",
            &changed,
            &changed,
            AFTER,
        );
        if reverse {
            send();
        }
        assert_eq!(
            json!(codex_member(&acc)),
            json!({"app":"conductor","version":1,"opening_sender":"agent","followup_senders":["agent"]})
        );
        assert_eq!(
            json!(codex_member(&other)),
            json!({"app":"conductor","version":1})
        );
    }
}

/// [behaviour] Charge live slots exactly once. Expired history leaves no
/// spare storage and no extra visits over the same active tail.
#[test]
fn live_digest_storage_is_charged_once_and_released_on_expiry() {
    use crate::heap_layout_bound::{Counter, HeapLayoutBound};
    use std::mem::{align_of, size_of};
    assert!(size_of::<Call>() <= 208);
    assert!(size_of::<Item>() <= 160);
    assert!(size_of::<Binding>() <= 80);
    assert_eq!(size_of::<Key>(), 32);
    let measure = |count| {
        let cache = Arc::new(SharedCache::default());
        let _page = page(&cache);
        let mut before = Counter::new(usize::MAX);
        cache.heap_bound(&mut before).unwrap();
        for n in 0..count {
            deliver(
                &cache,
                pair("CreateSession", &format!("pending-{n}"), "codex", "text"),
            );
        }
        deliver(&cache, pair("CreateSession", "binding", "claude", "text"));
        codex_target(CHILD, "context text", AFTER);
        let mut after = Counter::new(usize::MAX);
        cache.heap_bound(&mut after).unwrap();
        {
            let mut guard = cache.conductor.lock().unwrap();
            let links = guard.as_mut().unwrap();
            assert_eq!(links.suffixes.keys.len(), "context text".len() - 1);
            assert_eq!(
                after.bytes - before.bytes,
                size_of::<Links>()
                    + align_of::<Links>()
                    + links.calls.capacity() * size_of::<Call>()
                    + links.items.capacity() * size_of::<Item>()
                    + links.claude.capacity() * size_of::<Binding>()
                    + links.suffixes.keys.capacity() * size_of::<Key>()
            );
            links.expire(Instant::now() + TTL);
        }
        deliver(&cache, pair("CreateSession", "tail", "codex", "text"));
        codex_target(CHILD, "context text", AFTER);
        let mut tail = Counter::new(usize::MAX);
        cache.heap_bound(&mut tail).unwrap();
        (after.visits_for_test(), tail.bytes, tail.visits_for_test())
    };
    assert_eq!(measure(65), measure(512));
}
