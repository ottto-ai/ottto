// Included in mcp_inventory::tests: plugin-declared servers and the upload
// wire shape, synthetic inputs only.
fn write_json(path: &Path, value: Value) {
    fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
    fs::write(path, value.to_string()).expect("write json");
}

#[test]
fn claude_plugin_servers_need_install_and_enablement() {
    let home = test_home("claude-plugins");
    let cache = home.join(".claude").join("plugins").join("cache").join("m");
    for plugin in ["ask", "off", "cached"] {
        write_json(
            &cache.join(plugin).join(".mcp.json"),
            json!({"mcpServers": {plugin: {"command": "${CLAUDE_PLUGIN_ROOT}/bin/server"}}}),
        );
    }
    let install = |plugin: &str| json!([{"installPath": cache.join(plugin)}]);
    write_json(
        &home
            .join(".claude")
            .join("plugins")
            .join("installed_plugins.json"),
        json!({"plugins": {"ask@m": install("ask"), "off@m": install("off")}}),
    );
    write_json(
        &home.join(".claude").join("settings.json"),
        json!({"enabledPlugins": {"ask@m": true, "off@m": false, "cached@m": true}}),
    );

    let servers = discover_claude_code(&home, &ProjectReads::default());

    assert_eq!(
        servers.len(),
        1,
        "disabled and cache-only plugins add nothing"
    );
    assert_eq!(servers[0].name, "plugin_ask_ask");
    let root = cache.join("ask");
    assert_eq!(servers[0].config_dir.as_deref(), Some(root.as_path()));
    assert!(matches!(
        &servers[0].transport,
        Transport::Stdio { command, .. } if Path::new(command) == root.join("bin").join("server")
    ));
    assert_eq!(
        unreachable_server(&servers[0]).plugin.as_deref(),
        Some("ask")
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn codex_plugin_servers_come_from_the_manifest_declaration() {
    let home = test_home("codex-plugins");
    let codex = home.join(".codex");
    let cache = codex.join("plugins").join("cache").join("m");
    let declared = cache.join("tools").join("1.0");
    write_json(
        &declared.join(".codex-plugin").join("plugin.json"),
        json!({"mcpServers": "./.mcp.json"}),
    );
    write_json(
        &declared.join(".mcp.json"),
        json!({"mcpServers": {
            "lint": {"command": "node", "cwd": "srv"},
            "shared": {"command": "plugin-copy"},
        }}),
    );
    // [regress] a root .mcp.json the manifest does not name declares nothing.
    let undeclared = cache.join("chat").join("1.0");
    write_json(
        &undeclared.join(".codex-plugin").join("plugin.json"),
        json!({}),
    );
    write_json(
        &undeclared.join(".mcp.json"),
        json!({"mcpServers": {"chat": {"command": "chat"}}}),
    );
    fs::write(
        codex.join("config.toml"),
        r#"
[mcp_servers.shared]
command = "explicit"

[plugins."tools@m"]
enabled = true

[plugins."chat@m"]
enabled = true
"#,
    )
    .expect("write config.toml");

    let servers: BTreeMap<String, ConfiguredServer> =
        discover_codex(&home, &ProjectReads::default())
            .into_iter()
            .map(|server| (server.name.clone(), server))
            .collect();

    assert_eq!(
        servers.keys().map(String::as_str).collect::<Vec<_>>(),
        ["lint", "shared"]
    );
    assert!(matches!(
        &servers["shared"].transport,
        Transport::Stdio { command, .. } if command == "explicit"
    ));
    let root = declared.canonicalize().expect("canonical root");
    assert_eq!(servers["lint"].config_dir.as_deref(), Some(root.as_path()));
    // The plugin's server carries the plugin name from `[plugins]`, not its
    // own name; the explicit server that shadows a plugin copy carries none.
    let lint = serde_json::to_value(unreachable_server(&servers["lint"])).unwrap();
    assert_eq!(lint["plugin"], json!("tools"));
    let shared = serde_json::to_value(unreachable_server(&servers["shared"])).unwrap();
    assert!(shared.get("plugin").is_none());

    // Only the explicit server remains for a missing, escaped or looping path.
    let unknown = || {
        let reads = ProjectReads::default();
        assert_eq!(discover_codex(&home, &reads).len(), 1);
        reads.unknown()
    };
    let file = declared.join(".mcp.json");
    fs::remove_file(&file).unwrap();
    assert!(!unknown());
    std::os::unix::fs::symlink(undeclared.join(".mcp.json"), &file).unwrap();
    assert!(!unknown());
    fs::remove_file(&file).unwrap();
    std::os::unix::fs::symlink(".mcp.json", &file).unwrap();
    assert!(unknown(), "resolution failed before the bounded read");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn plugin_label_sends_only_names_the_backend_keeps() {
    let long = "p".repeat(MAX_PLUGIN_LABEL_CHARS);
    let long_accented = "é".repeat(MAX_PLUGIN_LABEL_CHARS);
    let too_long = "p".repeat(MAX_PLUGIN_LABEL_CHARS + 1);
    let kept: [&str; 8] = [
        "review-kit",
        "Review Kit@claude-plugins",
        "outil-révision",
        "review\u{2013}kit",
        "cafe\u{301}",
        "\u{1f527} kit",
        &long,
        &long_accented,
    ];
    for name in kept {
        assert_eq!(plugin_label(name).as_deref(), Some(name), "{name:?}");
    }
    let withheld: [&str; 18] = [
        "",
        &too_long,
        " kit",
        "kit ",
        "kit\t",
        "\u{a0}kit",
        "a/b",
        "a\\b",
        "plugins/cache/m/kit",
        "line\nbreak",
        "bell\u{7}",
        "del\u{7f}",
        "zero\u{200b}width",
        "bidi\u{202e}",
        "ideographic\u{3000}space",
        "private\u{e000}",
        "unassigned\u{378}",
        // Assigned after Unicode 15.0, the baseline: the backend may not know it.
        "new\u{16ea0}",
    ];
    for name in withheld {
        assert_eq!(plugin_label(name), None, "{name:?}");
    }
}

/// A plugin whose name is not a safe label still contributes its server; only
/// the `plugin` key is left out.
#[test]
fn unsafe_plugin_name_is_left_out_of_the_server_row() {
    let home = test_home("claude-plugin-unsafe-name");
    let root = home.join("plugin");
    write_json(
        &root.join(".mcp.json"),
        json!({"mcpServers": {"srv": {"command": "/usr/bin/true"}}}),
    );
    write_json(
        &home
            .join(".claude")
            .join("plugins")
            .join("installed_plugins.json"),
        json!({"plugins": {"a\\b@m": [{"installPath": root}]}}),
    );
    write_json(
        &home.join(".claude").join("settings.json"),
        json!({"enabledPlugins": {"a\\b@m": true}}),
    );

    let servers = discover_claude_code(&home, &ProjectReads::default());

    assert_eq!(servers.len(), 1);
    assert!(matches!(&servers[0].source, ServerSource::Plugin { plugin, .. } if plugin == "a\\b"));
    let row = serde_json::to_value(unreachable_server(&servers[0])).unwrap();
    assert_eq!(row["server"], json!("plugin_a\\b_srv"));
    assert!(row.get("plugin").is_none());
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn handshake_reports_instructions_length_and_tool_always_load() {
    let initialize = json!({"jsonrpc":"2.0","id":1,"result":{"instructions":"héllo"}});
    assert_eq!(instructions_chars(&initialize), Some(5));
    assert_eq!(instructions_chars(&json!({"id":1,"result":{}})), None);
    let tools = parse_tools(&json!({"id":2,"result":{"tools":[
        {"name":"pinned","_meta":{"anthropic/alwaysLoad":true}},
        {"name":"lazy"}
    ]}}));
    assert!(tools[0].always_load);
    assert!(!tools[1].always_load);
    // The default flag is omitted from the payload.
    let wire = serde_json::to_value(&tools[1]).unwrap();
    assert!(wire.get("always_load").is_none());
    assert_eq!(
        serde_json::to_value(&tools[0]).unwrap()["always_load"],
        json!(true)
    );
}

#[test]
fn inventory_payload_matches_backend_schema_shape() {
    let inventory = McpInventoryIngestRequest {
        agent_source: "claude-code".to_string(),
        machine_id: Some("otm_test".to_string()),
        context_window_tokens: DEFAULT_CONTEXT_WINDOW_TOKENS,
        client_version: None,
        tool_search_auto_pct: None,
        servers: vec![McpServerInput {
            plugin: None,
            server: "fetch".to_string(),
            transport: Some("stdio".to_string()),
            reachable: true,
            disabled: false,
            loading_mode: "on_demand".to_string(),
            loading_mode_basis: "client_default".to_string(),
            loading_mode_inferred: true,
            instructions_chars: None,
            tools: vec![McpToolInput {
                name: "fetch".to_string(),
                description: "Fetch a URL".to_string(),
                input_schema: json!({ "type": "object" }),
                always_load: false,
            }],
        }],
        capabilities: vec![McpCapabilityInput {
            capability_id: "browser.chrome".to_string(),
            raw_origin: "chrome@openai-bundled".to_string(),
            availability_state: "enabled".to_string(),
            evidence_source: "agent_config".to_string(),
        }],
    };
    let value = serde_json::to_value(&inventory).unwrap();

    assert_eq!(value["agent_source"], json!("claude-code"));
    assert_eq!(value["machine_id"], json!("otm_test"));
    assert_eq!(value["context_window_tokens"], json!(200_000));
    let server = &value["servers"][0];
    assert_eq!(server["server"], json!("fetch"));
    assert_eq!(server["transport"], json!("stdio"));
    assert_eq!(server["reachable"], json!(true));
    assert_eq!(server["loading_mode"], json!("on_demand"));
    let tool = &server["tools"][0];
    assert_eq!(tool["name"], json!("fetch"));
    assert_eq!(tool["description"], json!("Fetch a URL"));
    assert_eq!(tool["input_schema"], json!({ "type": "object" }));
}

/// The upload carries `plugin` exactly where the backend's acceptance fixture
/// does: set on a plugin's server, absent on any other.
#[test]
fn plugin_field_matches_the_backend_fixture() {
    let fixture: Value = serde_json::from_str(
        r#"{"agent_source":"claude-code","machine_id":"m1","captured_at":"2026-12-08T10:00:00Z","client_version":"2.1.0","servers":[
 {"server":"plugin_review-kit_lint","plugin":"review-kit","transport":"stdio","reachable":true,"loading_mode":"on_demand","loading_mode_basis":"client_default","loading_mode_inferred":true,"disabled":false,"tools":[{"name":"lint","description":"Lint a file","input_schema":{"type":"object"}}]},
 {"server":"context7","transport":"stdio","reachable":true,"loading_mode":"on_demand","loading_mode_basis":"client_default","loading_mode_inferred":true,"disabled":false,"tools":[{"name":"query","description":"Query docs","input_schema":{"type":"object"}}]}
]}"#,
    )
    .unwrap();
    let server = |name: &str, source: ServerSource, tool: &str, description: &str| {
        let configured = ConfiguredServer {
            name: name.to_string(),
            transport: Transport::Stdio {
                command: "srv".to_string(),
                args: Vec::new(),
                cwd: None,
                env: BTreeMap::new(),
            },
            disabled: false,
            always_load: false,
            config_dir: None,
            source,
        };
        McpServerInput {
            reachable: true,
            loading_mode: "on_demand".to_string(),
            loading_mode_basis: "client_default".to_string(),
            loading_mode_inferred: true,
            tools: vec![McpToolInput {
                name: tool.to_string(),
                description: description.to_string(),
                input_schema: json!({"type": "object"}),
                always_load: false,
            }],
            ..unreachable_server(&configured)
        }
    };
    let inventory = McpInventoryIngestRequest {
        agent_source: "claude-code".to_string(),
        machine_id: Some("m1".to_string()),
        context_window_tokens: DEFAULT_CONTEXT_WINDOW_TOKENS,
        client_version: Some("2.1.0".to_string()),
        tool_search_auto_pct: None,
        servers: vec![
            server(
                "plugin_review-kit_lint",
                ServerSource::Plugin {
                    plugin: "review-kit".to_string(),
                    server: "lint".to_string(),
                },
                "lint",
                "Lint a file",
            ),
            server("context7", ServerSource::User, "query", "Query docs"),
        ],
        capabilities: Vec::new(),
    };

    let value = serde_json::to_value(&inventory).unwrap();

    assert_eq!(value["servers"], fixture["servers"]);
    for key in ["agent_source", "machine_id", "client_version"] {
        assert_eq!(value[key], fixture[key], "{key}");
    }
}

/// A server no plugin declared serializes exactly as it did before the
/// `plugin` field existed, so its upload body and inventory hash are unchanged.
/// The bytes and hash below are the ones `main` produced before the field.
#[test]
fn non_plugin_inventory_bytes_are_unchanged() {
    let inventory = sample_inventory("fetch", "fetch");
    // The POST body: `harvest_source` sends this `Value`, encoded as is.
    let body = serde_json::to_value(&inventory).unwrap();
    assert_eq!(
        serde_json::to_string(&body).unwrap(),
        concat!(
            r#"{"agent_source":"claude-code","context_window_tokens":200000,"#,
            r#""machine_id":"otm_test","servers":[{"disabled":false,"#,
            r#""loading_mode":"on_demand","loading_mode_basis":"client_default","#,
            r#""loading_mode_inferred":true,"reachable":true,"server":"fetch","#,
            r#""tools":[{"description":"","input_schema":{"type":"object"},"#,
            r#""name":"fetch"}],"transport":"stdio"}]}"#,
        )
    );
    // The skip-unchanged cache key.
    assert_eq!(
        inventory_hash(&inventory).unwrap(),
        "ff9714b2e9a5e46ea8ff44dc3de1e2fe544bb5a2da19275b319ea043fb4e0133"
    );
    // The `mcp-inventory` dump prints the struct in field order.
    assert_eq!(
        serde_json::to_string(&inventory).unwrap(),
        concat!(
            r#"{"agent_source":"claude-code","machine_id":"otm_test","context_window_tokens":200000,"#,
            r#""servers":[{"disabled":false,"server":"fetch","transport":"stdio","reachable":true,"#,
            r#""loading_mode":"on_demand","loading_mode_basis":"client_default","#,
            r#""loading_mode_inferred":true,"tools":[{"name":"fetch","description":"","#,
            r#""input_schema":{"type":"object"}}]}]}"#,
        )
    );
}

/// Add an installed, enabled Claude Code plugin `kit` whose one server is the
/// mock MCP server of [`mock_cc_home`], behind a wrapper that leaves a marker
/// when it is launched. Returns the marker path.
fn add_mock_plugin(home: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let root = home.join("kit");
    let marker = home.join("kit-launched");
    let wrapper = root.join("server.sh");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\ntouch '{}'\nexec '{}'\n",
            marker.display(),
            home.join("mock_mcp.sh").display()
        ),
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    write_json(
        &root.join(".mcp.json"),
        json!({"mcpServers": {"srv": {"command": wrapper}}}),
    );
    write_json(
        &home
            .join(".claude")
            .join("plugins")
            .join("installed_plugins.json"),
        json!({"plugins": {"kit@m": [{"installPath": root}]}}),
    );
    write_json(
        &home.join(".claude").join("settings.json"),
        json!({"enabledPlugins": {"kit@m": true}}),
    );
    marker
}

/// The plugin name is a label like the server name: uploaded with it while
/// Readable labels are on, and never collected while they are off.
#[test]
fn plugin_name_follows_the_server_name_label_policy() {
    use std::sync::{Arc, Mutex};

    let (home, support_dir) = mock_cc_home("plugin-label-on");
    let launched = add_mock_plugin(&home);
    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let (base, server) = mock_backend(captured.clone(), 3, HintMode::Enabled);
    let client = SnapshotApiClient::new(base.clone());
    run_harvest(
        &client,
        &cc_device("device_test"),
        &base,
        &home,
        &support_dir,
    )
    .expect("labels-on harvest");
    server.join().expect("server thread");
    let requests = captured.lock().unwrap().clone();
    let post = requests
        .iter()
        .find(|r| r.contains("POST /api/v1/mcp/inventory"))
        .expect("an inventory POST");
    let body: Value = serde_json::from_str(&post[post.find("\r\n\r\n").unwrap() + 4..]).unwrap();
    let rows: BTreeMap<&str, &Value> = body["servers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| (row["server"].as_str().unwrap(), row))
        .collect();
    assert_eq!(rows["plugin_kit_srv"]["plugin"], json!("kit"));
    assert_eq!(rows["plugin_kit_srv"]["reachable"], json!(true));
    assert!(rows["echo-srv"].get("plugin").is_none());
    assert!(launched.exists(), "the marker records a launch");
    let _ = fs::remove_dir_all(&home);

    let (home, support_dir) = mock_cc_home("plugin-label-off");
    let launched = add_mock_plugin(&home);
    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let (base, server) = mock_backend(captured.clone(), 2, HintMode::NamesOff);
    let client = SnapshotApiClient::new(base.clone());
    run_harvest(
        &client,
        &cc_device("device_test"),
        &base,
        &home,
        &support_dir,
    )
    .expect("labels-off harvest");
    server.join().expect("server thread");
    let requests = captured.lock().unwrap().clone();
    assert_eq!(inventory_post_count(&requests), 0);
    assert!(!launched.exists(), "the plugin server is never started");
    let _ = fs::remove_dir_all(&home);
}

#[cfg(unix)]
#[test]
fn claude_json_project_disable_blocks_the_launch() {
    let home = test_home("claude-json-disable");
    let marker = home.join("launched");
    let root = home.join("plugin");
    write_json(
        &root.join(".mcp.json"),
        json!({"mcpServers": {"srv": {"command": "/usr/bin/true"}}}),
    );
    write_json(
        &home
            .join(".claude")
            .join("plugins")
            .join("installed_plugins.json"),
        json!({"plugins": {"ask@m": [{"installPath": root}]}}),
    );
    write_json(
        &home.join(".claude").join("settings.json"),
        json!({"enabledPlugins": {"ask@m": true}}),
    );
    let true_server = json!({"command": "/usr/bin/true"});
    write_json(
        &home.join(".claude.json"),
        json!({
            "mcpServers": {
                "off": {"command": "/usr/bin/touch", "args": [marker]},
                "legacy": true_server,
                "single": true_server,
                "on": true_server,
            },
            "projects": {
                "/p/a": {"disabledMcpServers": ["off", "plugin:ask:srv"]},
                "/p/b": {"disabledMcpjsonServers": ["legacy"], "disabledMcpServers": "single"},
            },
        }),
    );

    let servers = discover_claude_code(&home, &ProjectReads::default());

    for name in ["off", "legacy", "single", "plugin_ask_srv"] {
        let server = servers.iter().find(|server| server.name == name);
        assert!(server.expect(name).disabled, "{name}");
    }
    assert!(
        !servers
            .iter()
            .find(|server| server.name == "on")
            .expect("on")
            .disabled
    );
    let off = servers
        .iter()
        .find(|server| server.name == "off")
        .expect("off");
    let (input, deferred) = harvest_server(off, &test_spawn_env());
    assert!(input.disabled && !input.reachable && !deferred);
    assert!(
        !marker.exists(),
        "a server disabled via /mcp is never spawned"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn disabled_servers_are_not_launched() {
    let home = test_home("disabled-not-launched");
    let marker = home.join("launched");
    let server = ConfiguredServer {
        name: "off".to_string(),
        transport: Transport::Stdio {
            command: "/usr/bin/touch".to_string(),
            args: vec![marker.to_string_lossy().into_owned()],
            cwd: None,
            env: BTreeMap::new(),
        },
        disabled: true,
        always_load: false,
        config_dir: None,
        source: ServerSource::UserSettings,
    };

    let (input, deferred) = harvest_server(&server, &test_spawn_env());

    assert!(input.disabled && !input.reachable && !deferred);
    assert!(!marker.exists(), "a disabled server is never spawned");
    let _ = fs::remove_dir_all(&home);
}
