//! Emitted-body receipts for Desktop request-one session starts.

use super::super::*;
use crate::snapshots::{add_desktop_subagent_input, desktop_root_rows};

fn desktop_start_receipt(name: &str, mut rows: Vec<Value>, check: impl FnOnce(&Value)) {
    let first_at = "2026-10-27T06:59:00Z";
    rows[0]["payload"]["timestamp"] = json!(first_at);
    rows.insert(
        1,
        json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "turn-1"}}),
    );
    rows.push(
        json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "turn-1"}}),
    );
    let opening: String = rows
        .into_iter()
        .map(|mut row| {
            row["timestamp"] = json!(first_at);
            row.to_string() + "\n"
        })
        .collect();

    codex_start_receipt(name, &opening, (28_934, 0, 50), check);
}

#[test]
fn codex_desktop_root_start() {
    let name = "codex_desktop_root_start";
    if !supported(name) {
        return;
    }
    let (rows, _) = desktop_root_rows(ROOT);
    desktop_start_receipt(name, rows, |start| {
        assert_eq!(start["start_tokens_method"], "o200k_base_v1");
        assert!(start.get("start_tokens_unavailable").is_none());
        for (part, tokens) in [
            ("system", 5_410),
            ("instructions", 507),
            ("skills", 8_666),
            ("mcp_names", 933),
            ("hooks_env", 655),
            ("prompt", 828),
            ("other", 2_241),
        ] {
            assert_eq!(start[format!("start_tokens_{part}")], tokens);
        }
        assert_eq!(start["start_mcp_servers_method"], "mcp_servers_v1");
        let roster = start["start_mcp_servers"].as_array().unwrap();
        let hub = roster
            .iter()
            .find(|row| row["server"] == "mcp__hub")
            .expect("the deferred namespace is emitted");
        assert!(hub["deferred_tokens"].as_u64().is_some_and(|n| n > 0));
        assert_eq!(hub["full_tokens"], 1374);
    });
}

#[test]
fn codex_desktop_subagent_start() {
    let name = "codex_desktop_subagent_start";
    if !supported(name) {
        return;
    }
    let (mut rows, _) = desktop_root_rows(ROOT);
    add_desktop_subagent_input(&mut rows);
    desktop_start_receipt(name, rows, |start| {
        assert_eq!(start["start_tokens_unavailable"], "input_not_supported");
        assert!(start
            .as_object()
            .unwrap()
            .keys()
            .all(|key| !key.starts_with("start_tokens_") || key == "start_tokens_unavailable"));
        let roster = start["start_mcp_servers"].as_array().unwrap();
        assert!(roster.iter().any(|row| row["server"] == "mcp__hub"));
        assert!(roster
            .iter()
            .all(|row| row.get("deferred_tokens").is_none()));
    });
}
