use super::super::{claude_loading_env, discover_servers_in, ProjectReads, SnapshotSource};
use crate::snapshots::SettingsFileRefusal;
use crate::test_scratch::ScratchDir;
use serde_json::{json, Map, Value};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::time::Duration;

thread_local! {
    pub(super) static MANAGED_MCP_REFUSAL: std::cell::Cell<Option<SettingsFileRefusal>> =
        const { std::cell::Cell::new(None) };
}

#[test]
fn managed_mcp_blocks_on_refusal_but_skips_malformed_json() {
    let dir = ScratchDir::new("managed-mcp-bounds");
    let path = dir.join("managed-mcp.json");
    assert!(!super::has_managed_mcp_config(&dir));
    fs::write(&path, "{").unwrap();
    assert!(!super::has_managed_mcp_config(&dir));
    fs::write(&path, vec![b' '; 1024 * 1024 + 1]).unwrap();
    assert!(super::has_managed_mcp_config(&dir));
}

#[test]
fn refused_managed_mcp_is_unknown_and_blocks_strict_probes() {
    let home = ScratchDir::new("managed-mcp-unknown");
    fs::write(
        home.join(".claude.json"),
        r#"{"mcpServers":{"tools":{"command":"unused"}}}"#,
    )
    .unwrap();
    for refusal in [
        SettingsFileRefusal::Busy,
        SettingsFileRefusal::TimedOut,
        SettingsFileRefusal::Io,
        SettingsFileRefusal::Oversized,
        SettingsFileRefusal::ParentNotFolder,
        SettingsFileRefusal::NotRegular,
    ] {
        MANAGED_MCP_REFUSAL.set(Some(refusal));
        assert!(super::has_managed_mcp_config(&home), "{refusal:?}");
        MANAGED_MCP_REFUSAL.set(Some(refusal));
        let reads = ProjectReads::default();
        let servers = discover_servers_in(&home, SnapshotSource::ClaudeCode, Some(&home), &reads);
        assert!(reads.unknown(), "{refusal:?}");
        assert_eq!(servers.len(), 1);
        assert!(!servers[0].disabled, "{refusal:?}");
    }
}

#[test]
fn refused_managed_mcp_preserves_the_last_inventory_until_recovery() {
    use super::super::tests::{
        cc_device, inventory_post_count, mock_backend, mock_cc_home, run_harvest, HintMode,
    };
    use super::super::{cache_path, SnapshotApiClient};
    use std::sync::{Arc, Mutex};

    let (home, support) = mock_cc_home("managed-mcp-retry");
    let captured = Arc::new(Mutex::new(Vec::new()));
    // One token, three hints and two inventory posts.
    let (base, server) = mock_backend(captured.clone(), 6, HintMode::Enabled);
    let client = SnapshotApiClient::new(base.clone());
    let device = cc_device("device_test");
    let harvest = || run_harvest(&client, &device, &base, &home, &support).unwrap();
    let cache = cache_path(&support, SnapshotSource::ClaudeCode);
    let marker = home.join("mock_mcp.sh.started");
    harvest();
    let saved = fs::read(&cache).unwrap();
    fs::remove_file(&marker).unwrap();

    let config = home.join(".claude.json");
    let original = fs::read_to_string(&config).unwrap();
    fs::write(config, original.replace("echo-srv", "new-srv")).unwrap();
    MANAGED_MCP_REFUSAL.set(Some(SettingsFileRefusal::Busy));
    harvest();
    assert!(!marker.exists());
    assert_eq!(inventory_post_count(&captured.lock().unwrap()), 1);
    assert_eq!(fs::read(&cache).unwrap(), saved);

    harvest();
    assert!(marker.exists());
    assert_eq!(inventory_post_count(&captured.lock().unwrap()), 2);
    assert!(captured.lock().unwrap().last().unwrap().contains("new-srv"));
    assert_ne!(fs::read(cache).unwrap(), saved);
    server.join().unwrap();
    fs::remove_dir_all(home).unwrap();
}

/// A project's config files are read only when they are regular files: a
/// `.mcp.json` or settings file that links to an endless device or is a pipe
/// never exhausts memory or blocks discovery and the policy pass. Such a
/// `.mcp.json` declares nothing; such a settings file may hold a veto, so its
/// project's servers are not started. An empty, malformed or non-UTF-8
/// settings file is skipped, as Claude Code skips it, a `.claude` that is a
/// file holds no settings, and an ordinary project still works.
#[test]
fn project_config_files_are_read_bounded() {
    let home = ScratchDir::new("ottto-mcp-project-config");
    let endless = home.join("endless");
    let piped = home.join("piped");
    let normal = home.join("normal");
    let vetoed = home.join("vetoed");
    let empty = home.join("empty");
    let broken = home.join("broken");
    let dotfile = home.join("dotfile");
    let all = [
        &endless, &piped, &normal, &vetoed, &empty, &broken, &dotfile,
    ];
    for dir in all {
        fs::create_dir_all(dir.join(".claude")).expect("create project dir");
    }
    fs::remove_dir(dotfile.join(".claude")).expect("remove .claude folder");
    fs::write(dotfile.join(".claude"), "").expect("write .claude file");
    symlink("/dev/zero", endless.join(".mcp.json")).expect("link .mcp.json");
    symlink("/dev/zero", endless.join(".claude").join("settings.json"))
        .expect("link settings.json");
    let mkfifo = |path: PathBuf| {
        let status = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .expect("run mkfifo");
        assert!(status.success(), "mkfifo {}", path.display());
    };
    mkfifo(piped.join(".mcp.json"));
    mkfifo(vetoed.join(".claude").join("settings.local.json"));
    fs::write(empty.join(".claude").join("settings.local.json"), "").expect("write empty");
    fs::write(broken.join(".claude").join("settings.json"), "{ // x\n}").expect("write broken");
    fs::write(
        broken.join(".claude").join("settings.local.json"),
        b"{\"env\": {\"X\": \"\xff\"}}",
    )
    .expect("write non-UTF-8");
    let named = [
        (&normal, "normal"),
        (&vetoed, "vetoed"),
        (&empty, "empty"),
        (&broken, "broken"),
        (&dotfile, "dotfile"),
    ];
    for (dir, name) in named {
        fs::write(
            dir.join(".mcp.json"),
            json!({ "mcpServers": { name: {"command": "uvx", "args": [name]} } }).to_string(),
        )
        .expect("write .mcp.json");
    }
    fs::write(
        normal.join(".claude").join("settings.json"),
        json!({ "env": { "ENABLE_TOOL_SEARCH": "true" } }).to_string(),
    )
    .expect("write settings.json");
    let names: Vec<&str> = named.iter().map(|(_, name)| *name).collect();
    let approved = json!({ "hasTrustDialogAccepted": true, "enabledMcpjsonServers": names });
    let projects: Map<String, Value> = all
        .iter()
        .map(|dir| (dir.to_string_lossy().into_owned(), approved.clone()))
        .collect();
    fs::write(
        home.join(".claude.json"),
        json!({ "projects": projects }).to_string(),
    )
    .expect("write .claude.json");

    let (sender, receiver) = std::sync::mpsc::channel();
    let (thread_home, thread_normal) = (home.to_path_buf(), normal.clone());
    std::thread::spawn(move || {
        let reads = ProjectReads::default();
        let servers = discover_servers_in(&thread_home, SnapshotSource::ClaudeCode, None, &reads);
        let env = claude_loading_env(&thread_home, Some((&thread_normal, &reads))).unwrap();
        let _ = sender.send((servers, env.enable_tool_search));
    });
    let (servers, enable_tool_search) = receiver
        .recv_timeout(Duration::from_secs(20))
        .expect("discovery returns promptly");

    let rows: Vec<(&str, bool, Option<&Path>)> = servers
        .iter()
        .map(|server| {
            (
                server.name.as_str(),
                server.disabled,
                server.config_dir.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        vec![
            ("broken", false, Some(broken.as_path())),
            ("dotfile", false, Some(dotfile.as_path())),
            ("empty", false, Some(empty.as_path())),
            ("normal", false, Some(normal.as_path())),
            ("vetoed", true, Some(vetoed.as_path())),
        ]
    );
    assert_eq!(enable_tool_search.as_deref(), Some("true"));
}

/// The byte cap: a settings file of exactly 1 MiB is read; one byte more is
/// refused as unreadable, not as malformed.
#[test]
fn project_settings_cap_is_exactly_one_mebibyte() {
    use crate::snapshots::{read_claude_settings_document, ClaudeSettingsDocument};

    const CAP: usize = 1024 * 1024;
    let dir = ScratchDir::new("ottto-mcp-settings-cap");
    let path = dir.join("settings.json");
    let document = |len: usize| format!("{{\"k\":\"{}\"}}", "x".repeat(len - 8));
    fs::write(&path, document(CAP)).expect("write cap-sized settings");
    assert_eq!(fs::metadata(&path).unwrap().len(), CAP as u64);
    assert!(matches!(
        read_claude_settings_document(&path),
        ClaudeSettingsDocument::Parsed(_)
    ));
    fs::write(&path, document(CAP + 1)).expect("write oversized settings");
    assert!(matches!(
        read_claude_settings_document(&path),
        ClaudeSettingsDocument::Failed
    ));
}

/// The reader names why it refused a path, and the MCP policy uses that
/// same outcome: a refusal reads as `Failed` (counted for the log), while a
/// missing path or one under a `.claude` file reads as `Missing`.
#[test]
fn refused_project_config_names_its_reason() {
    use crate::snapshots::{read_bounded_settings_file, ClaudeSettingsDocument, SettingsFileOwner};

    let dir = ScratchDir::new("ottto-mcp-config-refused");
    let oversized = dir.join("oversized.json");
    fs::write(&oversized, vec![b' '; 1024 * 1024 + 1]).expect("write oversized");
    let pipe = dir.join("pipe.json");
    let status = std::process::Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .expect("run mkfifo");
    assert!(status.success());
    let under_file = dir.join(".claude").join("settings.json");
    fs::write(dir.join(".claude"), "").expect("write .claude file");
    let missing = dir.join("missing.json");

    let refusal =
        |path: &Path| read_bounded_settings_file(path, SettingsFileOwner::Workspace).err();
    assert_eq!(
        refusal(&oversized),
        Some(Some(SettingsFileRefusal::Oversized))
    );
    assert_eq!(refusal(&pipe), Some(Some(SettingsFileRefusal::NotRegular)));
    assert_eq!(refusal(&dir), Some(Some(SettingsFileRefusal::NotRegular)));
    assert_eq!(
        refusal(&under_file),
        Some(Some(SettingsFileRefusal::ParentNotFolder))
    );
    assert_eq!(refusal(&missing), Some(None));
    let read = |path: &Path| ProjectReads::default().settings(path);
    for path in [&oversized, &pipe] {
        assert!(matches!(read(path), ClaudeSettingsDocument::Failed));
    }
    for path in [&under_file, &missing] {
        assert!(matches!(read(path), ClaudeSettingsDocument::Missing));
    }
}
