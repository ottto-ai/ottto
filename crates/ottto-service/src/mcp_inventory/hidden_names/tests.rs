use super::super::{McpServerInput, McpToolInput};
use super::hide_key_shapes;
use std::collections::BTreeSet;

// Made here, so that the repository holds no such text.
fn shaped() -> String {
    format!("{}p_{}", "gh", "kV7q".repeat(5))
}

fn server(name: &str, plugin: Option<&str>, tools: &[&str]) -> McpServerInput {
    McpServerInput {
        disabled: false,
        server: name.to_string(),
        plugin: plugin.map(str::to_string),
        transport: Some("stdio".to_string()),
        reachable: true,
        loading_mode: "on_demand".to_string(),
        loading_mode_basis: "default".to_string(),
        loading_mode_inferred: true,
        instructions_chars: Some(12),
        tools: tools
            .iter()
            .map(|tool| McpToolInput {
                name: tool.to_string(),
                description: "Lists the pages".to_string(),
                input_schema: serde_json::json!({"type": "object"}),
                always_load: false,
            })
            .collect(),
    }
}

/// [privacy] Every hidden name of a list is its own, also beside a real one
/// that reads like it. Everything but the names stays.
#[test]
fn hidden_names_differ_and_the_rest_of_the_list_stays() {
    let shaped = shaped();
    let (one, two) = (format!("{shaped}_one"), format!("{shaped}_two"));
    let mut servers = vec![
        server(&one, Some(&shaped), &[&one, "list", &two]),
        server("Hidden_Connector 2", Some("docs"), &["HIDDEN-tool", &two]),
        server(&two, None, &[]),
        server("docs", None, &["read"]),
    ];
    let mut expected = servers.clone();
    hide_key_shapes(&mut servers);

    expected[0].server = "hidden connector".to_string();
    expected[0].plugin = None;
    expected[0].tools[0].name = "hidden tool".to_string();
    expected[0].tools[2].name = "hidden tool 2".to_string();
    expected[1].tools[1].name = "hidden tool 2".to_string();
    expected[2].server = "hidden connector 3".to_string();
    assert_eq!(servers, expected);
    let names: BTreeSet<&str> = servers.iter().map(|row| row.server.as_str()).collect();
    assert_eq!(names.len(), servers.len());
}

/// [privacy] A key that starts in the connector's name and ends in the tool's
/// is in neither, but it is in the full name of the tool.
#[test]
fn a_key_across_connector_and_tool_hides_both() {
    let front = format!("{}p_{}", "gh", "kV7q".repeat(2));
    let back = "kV7q".repeat(2);
    let mut servers = vec![server(&front, None, &["list", &back])];
    hide_key_shapes(&mut servers);
    assert_eq!(servers[0].server, "hidden connector");
    assert_eq!(servers[0].tools[0].name, "list");
    assert_eq!(servers[0].tools[1].name, "hidden tool");
}

/// [behaviour] A list without such a name is sent as it was.
#[test]
fn an_ordinary_list_is_unchanged() {
    let mut servers = vec![
        server("docs", Some("docs"), &["read", "list_pages"]),
        server("hidden connector", None, &["hidden tool"]),
    ];
    let before = servers.clone();
    hide_key_shapes(&mut servers);
    assert_eq!(servers, before);
}
