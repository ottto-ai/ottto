use super::super::{
    build_inventory, claude_login_of_server, discover_claude_code, LoadingDecision, LoadingPolicy,
    SnapshotSource,
};
use crate::test_scratch::{write_executable, ScratchDir};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::time::{Duration, Instant};

fn write_json(path: &Path, value: Value) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, value.to_string()).unwrap();
}

fn install_plugin(home: &Path, root: &Path) {
    write_json(
        &home.join(".claude/plugins/installed_plugins.json"),
        json!({"plugins": {"tools@test": [{"installPath": root}]}}),
    );
    write_json(
        &home.join(".claude/settings.json"),
        json!({"enabledPlugins": {"tools@test": true}, "env": {"ENABLE_TOOL_SEARCH": false}}),
    );
}

#[test]
fn refused_cross_project_disable_list_never_starts_a_user_or_plugin_probe() {
    let home = ScratchDir::new("ottto-mcp-cross-project-veto");
    let project = home.join("project");
    let plugin = home.join("plugin");
    let user_command = home.join("user-server");
    let plugin_command = home.join("plugin-server");
    let script = b"#!/bin/sh\ntouch \"$0.ran\"\n";
    write_executable(&user_command, script, 0o700);
    write_executable(&plugin_command, script, 0o700);
    write_json(
        &home.join(".claude.json"),
        json!({
            "mcpServers": {"global": {"command": user_command}},
            "projects": {project.to_str().unwrap(): {}}
        }),
    );
    install_plugin(&home, &plugin);
    write_json(
        &plugin.join(".mcp.json"),
        json!({"mcpServers": {"lint": {"command": plugin_command}}}),
    );
    let settings = project.join(".claude/settings.json");
    write_json(
        &settings,
        json!({"disabledMcpServers": ["global", "plugin:tools:lint"]}),
    );
    let file = fs::OpenOptions::new().write(true).open(&settings).unwrap();
    file.set_len(1024 * 1024 + 1).unwrap();
    let build = || {
        build_inventory(
            &home,
            SnapshotSource::ClaudeCode,
            None,
            Instant::now() + Duration::from_secs(10),
            None,
        )
    };
    let refused = build();
    assert!(refused.metrics.disable_list_unknown);
    assert_eq!(refused.inventory.servers.len(), 2);
    assert!(refused.inventory.servers.iter().all(|row| !row.reachable));
    let user_marker = home.join("user-server.ran");
    let plugin_marker = home.join("plugin-server.ran");
    assert!(!user_marker.exists());
    assert!(!plugin_marker.exists());

    fs::remove_file(&settings).unwrap();
    assert!(!build().metrics.disable_list_unknown);
    assert!(user_marker.exists());
    assert!(plugin_marker.exists());
}

#[test]
fn refused_plugin_project_settings_leave_the_loading_mode_unknown() {
    let home = ScratchDir::new("ottto-mcp-plugin-loading");
    let root = home.join("project");
    install_plugin(&home, &root);
    write_json(
        &root.join(".mcp.json"),
        json!({"mcpServers": {"lint": {"command": "unused"}}}),
    );
    let policy = LoadingPolicy::read(&home, SnapshotSource::ClaudeCode, None);
    let configured = discover_claude_code(&home);
    let server = &configured[0];
    assert_eq!(server.name, "plugin_tools_lint");
    let fallback = LoadingDecision::configured("always_on", "tool_search_disabled");
    assert_eq!(policy.decide(server), fallback);
    let settings = root.join(".claude/settings.local.json");
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    fs::write(&settings, "{ malformed }").unwrap();
    assert_eq!(policy.decide(server), fallback);
    fs::File::create(&settings)
        .unwrap()
        .set_len(1024 * 1024 + 1)
        .unwrap();
    assert_eq!(
        policy.decide(server),
        LoadingDecision::client_default("unknown", "")
    );
}

#[test]
fn installed_plugin_config_accepts_a_regular_symlink_and_refuses_an_oversized_target() {
    let home = ScratchDir::new("ottto-mcp-plugin-target");
    let root = home.join("plugin");
    fs::create_dir(&root).unwrap();
    install_plugin(&home, &root);
    let target = home.join("plugin-mcp.json");
    let text = r#"{"mcpServers":{"lint":{"command":"unused"}}}"#;
    fs::write(&target, text).unwrap();
    symlink(&target, root.join(".mcp.json")).unwrap();
    assert_eq!(discover_claude_code(&home)[0].name, "plugin_tools_lint");

    fs::write(&target, format!("{text}{}", " ".repeat(1024 * 1024))).unwrap();
    assert!(discover_claude_code(&home).is_empty());
}

#[test]
fn mcp_account_read_bounds_the_config_selected_by_the_server() {
    let home = ScratchDir::new("ottto-mcp-account-config");
    let config = home.join(".claude.json");
    let server_env = [(
        "CLAUDE_CONFIG_DIR".into(),
        home.to_str().unwrap().to_string(),
    )]
    .into();
    let slot = claude_login_of_server("claude", &[], &server_env, &BTreeMap::new())
        .unwrap()
        .unwrap();
    let account = r#"{"oauthAccount":{"accountUuid":"fixture-account"}}"#;
    fs::write(&config, format!("{account}{}", " ".repeat(1024 * 1024))).unwrap();
    assert_eq!(
        super::claude_account_hash(&slot),
        Some(ottto_core::claude_account_identifier_hash(
            Some("fixture-account"),
            None,
            None
        ))
    );
    fs::write(
        &config,
        format!("{account}{}", " ".repeat(16 * 1024 * 1024)),
    )
    .unwrap();
    assert_eq!(super::claude_account_hash(&slot), None);
    fs::remove_file(&config).unwrap();
    fs::create_dir(&config).unwrap();
    assert_eq!(
        ottto_core::claude_account::claude_cli_account_identifier_hash_bounded_at(&config),
        Err(ottto_core::bounded_file::Refusal::NotRegular)
    );
    assert_eq!(super::claude_account_hash(&slot), None);
}
