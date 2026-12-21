//! Tool family vectors shared with the session-day reader.
use super::*;
use crate::composition_kinds::{codex_surface, family::CONNECTORS, is_provider, names, provider};
use crate::upload_policy::WINDOW_BUILTINS;

#[test]
fn native_tools_do_not_claim_family_ids() {
    for tool in WINDOW_BUILTINS
        .split_ascii_whitespace()
        .chain(CODEX_AGENT_TOOLS)
        .chain(CODEX_COMMAND_POLLS)
        .chain(CODEX_SHELLS)
        .chain(CODEX_WEB_TOOLS)
        .chain(CODEX_FILE_TOOLS)
        .chain(["exec", "exec_command"])
    {
        assert!(!is_provider(tool), "{tool}");
    }
    // Codex code mode runs its shell commands inside an `exec` cell.
    assert_eq!(&*names::visible("exec", false), "exec");
    for &(id, ..) in CONNECTORS {
        assert_eq!(&*names::masked(id), id);
        for labels in [true, false] {
            assert_eq!(&*names::visible(id, labels), "other");
            assert_eq!(&*names::visible(&format!(" {id} "), labels), "other");
        }
    }
}

fn vectors() -> Vec<Value> {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/context_counter/tool_families.json"
    )))
    .unwrap()
}

#[test]
fn raw_and_stored_tool_families() {
    for case in vectors() {
        let stored = case["stored"].as_str().unwrap();
        let surface = case.get("_meta").and_then(|meta| {
            assert_eq!(case["mac_only"], true);
            let (server, tool) = stored.split_once('/').unwrap();
            codex_surface(server, tool, Some(meta))
        });
        for field in ["raw", "stored"] {
            let name = case[field].as_str().unwrap();
            let found = surface.map(Surface::id).or_else(|| provider(name));
            assert_eq!(found, case["family"].as_str(), "{case}");
        }
    }
}

fn edge(name: &str, part: Part, id: &str) {
    let case = vectors().into_iter().find(|c| c["edge"] == name).unwrap();
    let raw = case["raw"].as_str().unwrap();
    let (server, tool) = split_mcp_name(raw).unwrap();
    assert_eq!(server_part(server, tool, None), part);
    assert_eq!(
        &*names::visible(raw, true),
        case["stored"].as_str().unwrap()
    );
    assert_eq!(&*names::visible(raw, false), id);
}

#[test]
fn preview_uses_the_builtin_browser() {
    edge("preview", Part::Browser, "in_app_browser");
}

#[test]
fn remote_browser_unwraps_before_computer_use() {
    edge("remote_browser", Part::Browser, "in_app_browser");
    edge("plugin_remote_browser", Part::Browser, "in_app_browser");
    edge("fleet", Part::Browser, "in_app_browser");
}

#[test]
fn remote_computer_keeps_its_part() {
    edge("remote_computer", Part::AppControl, "computer_use");
    edge("click", Part::AppControl, "computer_use");
    edge("wrapped_click", Part::AppControl, "computer_use");
    edge("screenshot", Part::Screenshots, "computer_use");
    edge("remote_screenshot", Part::Screenshots, "computer_use");
    edge("plugin_remote_computer", Part::AppControl, "computer_use");
}

#[test]
fn control_chrome_is_a_separate_browser() {
    edge("control_chrome", Part::Browser, "control_chrome");
}

#[test]
fn remote_browser_requires_the_exact_connector() {
    edge("remote_connector", Part::Addon, "openai_browser");
}

#[test]
fn unsafe_operation_never_becomes_a_label() {
    let raw = format!("mcp__Claude_Browser__{}", "x".repeat(80));
    assert_eq!(&*names::visible(&raw, true), "in_app_browser");
}
