use super::super::{claude_loading_env, discover_servers_in, SnapshotSource};
use crate::test_scratch::ScratchDir;
use serde_json::{json, Map, Value};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// A project's config files are read only when they are regular files: a
/// `.mcp.json` or settings file that links to an endless device or is a pipe
/// never exhausts memory or blocks discovery and the policy pass. Such a
/// `.mcp.json` declares nothing; such a settings file may hold a veto, so its
/// project's servers are not started. An ordinary project still works.
#[test]
fn project_config_that_is_not_a_regular_file_reads_as_missing() {
    let home = ScratchDir::new("ottto-mcp-project-config");
    let endless = home.join("endless");
    let piped = home.join("piped");
    let normal = home.join("normal");
    let vetoed = home.join("vetoed");
    for dir in [&endless, &piped, &normal, &vetoed] {
        fs::create_dir_all(dir.join(".claude")).expect("create project dir");
    }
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
    for (dir, name) in [(&normal, "normal"), (&vetoed, "vetoed")] {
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
    let approved =
        json!({ "hasTrustDialogAccepted": true, "enabledMcpjsonServers": ["normal", "vetoed"] });
    let projects: Map<String, Value> = [&endless, &piped, &normal, &vetoed]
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
        let servers = discover_servers_in(&thread_home, SnapshotSource::ClaudeCode, None);
        let env = claude_loading_env(&thread_home, Some(&thread_normal));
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
            ("normal", false, Some(normal.as_path())),
            ("vetoed", true, Some(vetoed.as_path())),
        ]
    );
    assert_eq!(enable_tool_search.as_deref(), Some("true"));
}
