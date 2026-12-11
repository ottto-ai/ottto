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

/// Every refused project config file has a logged reason and never a path;
/// a path that cannot exist is not a refusal.
#[test]
fn refused_project_config_names_its_reason() {
    use super::super::project_config::refused;

    let dir = ScratchDir::new("ottto-mcp-config-refused");
    let oversized = dir.join("oversized.json");
    fs::write(&oversized, vec![b' '; 1024 * 1024 + 1]).expect("write oversized");
    let pipe = dir.join("pipe.json");
    let status = std::process::Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .expect("run mkfifo");
    assert!(status.success());
    let dotfile = dir.join(".claude");
    fs::write(&dotfile, "").expect("write .claude file");

    assert_eq!(refused(&oversized), Some("oversized"));
    assert_eq!(refused(&pipe), Some("not_regular"));
    assert_eq!(refused(&dir), Some("not_regular"));
    assert_eq!(refused(&dir.join("missing.json")), None);
    assert_eq!(refused(&dotfile.join("settings.json")), None);
}
