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
        (json!("cli"), MARKER, false),
        (Value::Null, MARKER, false),
        (json!("sdk-ts"), "mcp__conductor__create_session", false),
    ] {
        assert_eq!(
            !claude_member(&child(entry, name, AFTER)).is_null(),
            matches
        );
    }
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
        let _page = page(cache);
        let mut read = 0;
        let mut acc = native(ClaudeCode);
        reading(&mut read, || apply_claude_code_line(&row, &mut acc));
        validated(read, &acc);
    }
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
    let mut acc = rollout(
        id,
        "codex_sdk_ts",
        json!(CWD),
        json!({"mcp__conductor":"local"}),
        at,
    );
    let mut read = 0;
    reading(&mut read, || {
        for text in [opening, "follow"] {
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
fn ambiguity_survives_eviction_on_either_side() {
    let cache = Arc::default();
    let _page = page(&cache);
    deliver(&cache, pair("CreateSession", "one", "codex", "start"));
    deliver(&cache, pair("CreateSession", "two", "codex", "start"));
    deliver(
        &cache,
        pair("SendSessionMessage", "send", "codex", "follow"),
    );
    let acc = codex_target(CHILD, "context start", AFTER);
    codex_target("00000000-0000-4000-8000-00000000000b", "unrelated", AFTER);
    {
        let mut guard = cache.conductor.lock().unwrap();
        let links = guard.as_mut().unwrap();
        links.calls.pop_front();
        links.items.pop_back();
    }
    assert_eq!(
        json!(codex_member(&acc)),
        json!({"app":"conductor","version":1})
    );
}

/// [behaviour] History length does not grow retained message storage.
#[test]
fn bounded_cache_is_charged_once() {
    use crate::heap_layout_bound::{Counter, HeapLayoutBound};
    assert!(message(&"a".repeat(TEXT_BYTES + 1)).is_none());
    let measure = |count| {
        let cache = Arc::new(SharedCache::default());
        let page = Active {
            cache: cache.clone(),
            root: Arc::new(ROOT.into()),
        };
        let mut before = Counter::new(usize::MAX);
        cache.heap_bound(&mut before).unwrap();
        page.record(|links, seen| {
            let text = "a".repeat(TEXT_BYTES);
            for n in 0..count {
                let session = key(&[&format!("{n}")]);
                push(
                    &mut links.items,
                    Item {
                        read: 0,
                        ambiguous: false,
                        session,
                        opening: true,
                        at: 0,
                        text: message(&text).unwrap(),
                        seen,
                    },
                );
                push(
                    &mut links.calls,
                    Call {
                        id: session,
                        target: session,
                        opening: true,
                        at: 0,
                        text: message(&text),
                        read: 0,
                        result: Some((0, Agent::Codex)),
                        ambiguous: false,
                        seen,
                    },
                );
                push(
                    &mut links.claude,
                    Binding {
                        session,
                        opening: true,
                        at: 0,
                    },
                );
            }
        });
        let mut after = Counter::new(usize::MAX);
        cache.heap_bound(&mut after).unwrap();
        after.bytes - before.bytes
    };
    let retained = measure(LIMIT);
    assert!((2 * LIMIT * TEXT_BYTES..=2 * LIMIT * TEXT_BYTES + 32768).contains(&retained));
    assert_eq!(retained, measure(8 * LIMIT));
}
