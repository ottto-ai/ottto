/// Recent plain `.jsonl` transcripts under `dir`. Recent `.jsonl.zst` archives
/// are counted in `compressed` and never opened.
fn collect_recent_jsonl_files(
    dir: &Path,
    now: SystemTime,
    out: &mut Vec<(PathBuf, SystemTime)>,
    compressed: &mut usize,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if metadata.is_dir() {
            collect_recent_jsonl_files(&path, now, out, compressed);
            continue;
        }
        let plain = path.extension().and_then(|value| value.to_str()) == Some("jsonl");
        let archive = !plain
            && path
                .file_name()
                .and_then(|value| value.to_str())
                .is_some_and(|name| name.ends_with(".jsonl.zst"));
        if !plain && !archive {
            continue;
        }
        let mtime = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        if now.duration_since(mtime).unwrap_or(Duration::ZERO) <= RECENT_WORKSPACE_WINDOW {
            if plain {
                out.push((path, mtime));
            } else {
                *compressed += 1;
            }
        }
    }
}

use super::*;
use std::fs::File;
use std::io::{BufRead, BufReader};

/// [safety] A memory file below a folder with a name of the owner keeps its size
/// and goes by the name of its file, without its path.
#[test]
fn a_memory_file_path_with_a_name_of_the_owner_is_left_out() {
    let owner = crate::upload_policy::owner_names::account().unwrap();
    let row = |path: &str| {
        let cells = ["Project", path, "2k"].map(str::to_string);
        let item = parse_memory_file_row(&cells).unwrap();
        (item.name, item.relative_path, item.tokens)
    };
    let own = |name: &str, path: Option<&str>| (name.to_string(), path.map(str::to_string), 2000);
    let plain = "docs/CLAUDE.md";
    assert_eq!(row(plain), own(plain, Some(plain)));
    let below = format!("team/{owner}/CLAUDE.md");
    assert_eq!(row(&below), own("CLAUDE.md", None));
    assert_eq!(row(&format!("`{below}`")), own("CLAUDE.md", None));
    assert_eq!(row(&format!("team/{owner}")), own("Memory file", None));
    // Cut to the length of a name, a longer part ends as the owner's.
    let long = "x".repeat(255 - owner.len());
    let whole = format!("{long}/{owner}s/CLAUDE.md");
    assert_eq!(row(&whole), own("CLAUDE.md", Some(&whole)));
}

/// Every cwd a transcript names, read whole: the oracle footprint's own
/// reader used before it took cwds from snapshot sync's read.
fn cwd_values_from_jsonl(path: &Path) -> Vec<String> {
    let Ok(file) = File::open(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in BufReader::new(file)
        .lines()
        .map_while(std::result::Result::ok)
    {
        let Ok(value) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if let Some(cwd) = string_at(&value, &["cwd"])
            .or_else(|| string_at(&value, &["payload", "cwd"]))
            .or_else(|| string_at(&value, &["turn_context", "payload", "cwd"]))
        {
            out.push(cwd.to_string());
        }
    }
    out
}

#[cfg(unix)]
use crate::claude_spawn_gate::test_support::{set_probe_fault, ProbeFault, ProbeFixture};

#[cfg(unix)]
fn probe_context(fixture: &ProbeFixture, timeout: Duration) -> Result<String> {
    let mut command = fixture.command();
    let root = &fixture.fake.root;
    configure_claude_context_command(&mut command, root);
    command.current_dir(root);
    capture_claude_context(
        command,
        &ottto_core::ClaudeConfigDirSlot::Default,
        timeout,
        Box::new(()),
    )
}

/// Only the sampled run inside a trusted workspace waits for MCP servers; an
/// empty-folder read is always strict, so a plugin the added workspace
/// switches on never starts its server.
#[test]
fn only_the_sampled_mcp_run_waits_for_mcp_servers() {
    let nonblocking = |command: &Command| -> Vec<_> {
        command
            .get_envs()
            .filter(|(key, _)| *key == "MCP_CONNECTION_NONBLOCKING")
            .map(|(_, value)| value.map(|value| value.to_owned()))
            .collect()
    };
    let strict = |command: &Command| command.get_args().any(|arg| arg == "--strict-mcp-config");
    for sampled in [false, true] {
        let mut command = Command::new("claude");
        let timeout = configure_trusted_context_command(&mut command, sampled);
        if sampled {
            assert_eq!(nonblocking(&command), [Some(std::ffi::OsString::from("0"))]);
            assert_eq!(timeout, CONTEXT_MCP_COMMAND_TIMEOUT);
            assert!(!strict(&command));
        } else {
            assert!(nonblocking(&command).is_empty());
            assert_eq!(timeout, CONTEXT_COMMAND_TIMEOUT);
            assert!(strict(&command));
        }
    }
    let mut command = Command::new("claude");
    let timeout = configure_claude_context_command(&mut command, Path::new("/"));
    assert!(nonblocking(&command).is_empty());
    assert_eq!(timeout, CONTEXT_COMMAND_TIMEOUT);
    assert!(strict(&command));
    // The cycle's one MCP run goes to its first trusted workspace, never to an
    // empty-folder read, however recent.
    use ContextRoute::{EmptyFolder, Workspace};
    let mut sampled = false;
    let picks: Vec<bool> = [EmptyFolder, Workspace, Workspace, EmptyFolder]
        .into_iter()
        .map(|route| {
            let pick = should_include_mcp_servers(route, sampled);
            sampled |= pick;
            pick
        })
        .collect();
    assert_eq!(picks, [false, true, false, false]);
}

#[cfg(unix)]
#[test]
#[serial_test::serial]
fn probe_context_drains_large_complete_output_and_preserves_modes() {
    let payload = json!({"result":"λ".repeat(600_000),"is_error":false}).to_string();
    let fixture = ProbeFixture::new("probe-context-fidelity", "output", payload.as_bytes(), 0);
    let root = &fixture.fake.root;
    for trusted_sampled in [false, true] {
        let mut command = fixture.command();
        if trusted_sampled {
            configure_trusted_context_command(&mut command, true);
        } else {
            configure_claude_context_command(&mut command, root);
        }
        command.current_dir(root);
        assert_eq!(
            capture_claude_context(
                command,
                &ottto_core::ClaudeConfigDirSlot::Default,
                Duration::from_secs(3),
                Box::new(()),
            )
            .unwrap(),
            payload
        );
        let arguments = fs::read_to_string(fixture.fake.root.join("arguments")).unwrap();
        let settings = if trusted_sampled {
            CONTEXT_TRUSTED_SETTINGS
        } else {
            CONTEXT_PROBE_SETTINGS
        };
        assert!(arguments.starts_with(&format!(
            "\n-p\n/context\n--no-session-persistence\n--output-format\njson\n--settings\n{settings}\n--session-id\n"
        )));
        assert_eq!(
            arguments.ends_with(&format!("\n--add-dir\n{}\n", root.display())),
            !trusted_sampled
        );
        assert_eq!(arguments.contains("--strict-mcp-config"), !trusted_sampled);
        assert_eq!(crate::claude_spawn_gate::probe::active_count(), 0);
    }
    fixture.wait_settled();
}

#[cfg(unix)]
#[test]
#[serial_test::serial]
fn probe_context_prelaunch_failures_and_postlaunch_errors_keep_ownership() {
    for fault in [ProbeFault::Prepare, ProbeFault::WorkerStart] {
        let fixture = ProbeFixture::new("probe-context-no-launch", "protected", &[], 0);
        set_probe_fault(fault);
        assert!(probe_context(&fixture, Duration::from_secs(1)).is_err());
        assert!(!fixture.fake.root.join("direct").exists());
        assert_eq!(crate::claude_spawn_gate::probe::active_count(), 0);
    }
    for fault in [ProbeFault::Read, ProbeFault::Status] {
        let fixture = ProbeFixture::new("probe-context-owned-error", "protected", &[], 0);
        set_probe_fault(fault);
        assert!(probe_context(&fixture, Duration::from_secs(1)).is_err());
        fixture.wait_started();
        assert!(ProbeFixture::alive(fixture.pid("direct")));
        assert_eq!(crate::claude_spawn_gate::probe::active_count(), 1);
        for _ in 0..10 {
            assert!(probe_context(&fixture, Duration::from_secs(1))
                .err()
                .unwrap()
                .downcast_ref::<ClaudeContextRefused>()
                .is_some());
        }
        fixture.release();
        fixture.wait_settled();
    }
    let fixture = ProbeFixture::new("probe-context-spawn-error", "output", b"{}", 0);
    fs::remove_file(&fixture.script).unwrap();
    assert!(probe_context(&fixture, Duration::from_secs(1)).is_err());
    assert_eq!(crate::claude_spawn_gate::probe::active_count(), 0);
}

#[cfg(unix)]
#[test]
#[serial_test::serial]
fn probe_context_held_writers_cannot_hold_active_deadline() {
    for mode in ["hold-exit", "protected", "escaped"] {
        let fixture = ProbeFixture::new("probe-context-held-writer", mode, &[], 0);
        let budget = if mode == "escaped" {
            Duration::from_secs(2)
        } else {
            Duration::from_millis(500)
        };
        let started = Instant::now();
        assert!(probe_context(&fixture, budget)
            .err()
            .unwrap()
            .to_string()
            .contains("timed out"));
        assert!(started.elapsed() < budget + Duration::from_secs(1));
        fixture.wait_started();
        if mode == "escaped" {
            let descendant = fixture.fake.root.join("descendant");
            fixture.wait_until(|| fs::metadata(&descendant).is_ok_and(|file| file.len() > 0));
        }
        if mode != "hold-exit" {
            assert_eq!(crate::claude_spawn_gate::probe::active_count(), 1);
            if mode == "protected" {
                assert!(ProbeFixture::alive(fixture.pid("direct")));
            }
            for _ in 0..20 {
                assert!(probe_context(&fixture, Duration::from_secs(1))
                    .err()
                    .unwrap()
                    .downcast_ref::<ClaudeContextRefused>()
                    .is_some());
            }
        }
        fixture.release();
        fixture.wait_settled();
        if mode == "escaped" {
            assert!(ProbeFixture::alive(fixture.pid("descendant")));
            fs::write(fixture.fake.root.join("release"), []).unwrap();
            fixture.wait_until(|| !ProbeFixture::alive(fixture.pid("descendant")));
        }
        assert_eq!(crate::claude_spawn_gate::probe::active_count(), 0);
    }
}

/// A child left running past the deadline keeps what the run holds (its
/// working folder) until it settles, not just until the caller returns.
#[cfg(unix)]
#[test]
#[serial_test::serial]
fn probe_context_hold_outlives_a_child_left_running() {
    struct Flag(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for Flag {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }
    let fixture = ProbeFixture::new("probe-context-hold", "protected", &[], 0);
    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut command = fixture.command();
    let root = &fixture.fake.root;
    configure_claude_context_command(&mut command, root);
    command.current_dir(root);
    assert!(capture_claude_context(
        command,
        &ottto_core::ClaudeConfigDirSlot::Default,
        Duration::from_millis(500),
        Box::new(Flag(Arc::clone(&dropped))),
    )
    .is_err());
    fixture.wait_started();
    assert!(ProbeFixture::alive(fixture.pid("direct")));
    assert!(!dropped.load(std::sync::atomic::Ordering::SeqCst));
    fixture.release();
    fixture.wait_settled();
    fixture.wait_until(|| dropped.load(std::sync::atomic::Ordering::SeqCst));
}

use crate::test_scratch;

fn temp_dir(name: &str) -> PathBuf {
    test_scratch::private_dir(&format!("ottto-context-footprint-{name}"))
}

fn run_git(repo: &Path, args: &[&str]) {
    let status = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?} failed");
}

fn init_git_repo(name: &str) -> PathBuf {
    let repo = temp_dir(name);
    run_git(&repo, &["init"]);
    run_git(&repo, &["config", "user.email", "test@example.com"]);
    run_git(&repo, &["config", "user.name", "Test User"]);
    fs::write(repo.join("README.md"), "test\n").unwrap();
    run_git(&repo, &["add", "README.md"]);
    run_git(&repo, &["commit", "-m", "initial"]);
    repo
}

#[test]
fn parses_claude_context_markdown_tables() {
    let parsed = parse_context_markdown(
        r#"# Context Usage

**Model:** claude-opus-4-8
**Tokens:** 42.2k / 1m (4%)

### Estimated usage by category
| Category | Tokens | Percentage |
|---|---:|---:|
| System prompt | 2.5k | 0.2% |
| System tools (deferred) | 13.9k | 1.4% |
| MCP tools (deferred) | 1.75k | 0.2% |
| Memory files | 22.2k | 2.2% |
| Free space | 957.8k | 95.8% |

### Memory Files
| Type | Path | Tokens |
|---|---|---:|
| Project | /Users/example/private/repo/CLAUDE.md | 22.2k |

### Skills
| Skill | Source | Tokens |
|---|---|---:|
| frontend-flow-change | project | 4.2k |

### Custom Agents
| Agent Type | Source | Tokens |
|---|---|---:|
| reviewer | global | 3.6k |

### MCP Tools
| Tool | Server | Tokens |
|---|---|---:|
| leaks_path | /Users/example/private/server | 999 |
| create_artifact | claude_design | 1.25k |
| read_artifact | claude_design | 500 |
"#,
    )
    .expect("parse");

    assert_eq!(parsed.model, "claude-opus-4-8");
    assert_eq!(parsed.used_tokens, 42_200);
    assert_eq!(parsed.context_window_tokens, 1_000_000);
    assert_eq!(parsed.free_space_tokens, Some(957_800));
    assert_eq!(parsed.categories.len(), 5);
    assert_eq!(parsed.categories[1].loading_mode, "on_demand");
    assert_eq!(parsed.categories[2].name, "MCP tools (deferred)");
    assert_eq!(parsed.categories[2].loading_mode, "on_demand");
    assert_eq!(parsed.memory_files[0].name, "CLAUDE.md");
    assert_eq!(
        parsed.memory_files[0].relative_path.as_deref(),
        Some("CLAUDE.md")
    );
    assert_eq!(parsed.skills[0].name, "frontend-flow-change");
    assert_eq!(parsed.custom_agents[0].name, "reviewer");
    assert_eq!(parsed.mcp_tools.len(), 2);
    assert_eq!(parsed.mcp_tools[0].name, "create_artifact");
    assert_eq!(parsed.mcp_tools[0].server, "claude_design");
    assert_eq!(parsed.mcp_tools[0].tokens, 1_250);
    assert_eq!(parsed.mcp_tools[1].tokens, 500);
    let encoded = serde_json::to_string(&parsed.memory_files).unwrap();
    assert!(!encoded.contains("/Users/example"));
    let encoded_mcp = serde_json::to_string(&parsed.mcp_tools).unwrap();
    assert!(!encoded_mcp.contains("description"));
}

#[test]
fn file_counts_resolve_original_paths_and_trigger_upload_after_token_plateau() {
    let dir = temp_dir("context-footprint-counts");
    let home = dir.join("home");
    let workspace = dir.join("repo");
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir_all(&workspace).unwrap();
    let memory_path = home.join("MEMORY.md");
    fs::write(&memory_path, "x\n".repeat(201)).unwrap();
    fs::write(workspace.join("AGENTS.md"), "synthetic private instruction").unwrap();
    fs::write(home.join(".claude/CLAUDE.md"), "synthetic user instruction").unwrap();
    let markdown = format!("**Tokens:** 10k / 200k (5%)\n### Memory Files\n| AutoMem | {} | 6k |\n| Project | AGENTS.md | 1k |\n| User | ~/.claude/CLAUDE.md | 1k |", memory_path.display());
    let mut parsed = parse_context_markdown(&markdown).unwrap();
    let observed = measure_memory_files(&mut parsed, &workspace, &home, Some(&[7; 32]));
    // Only Project/Local rows, symlink-resolved, feed the inventory.
    assert_eq!(
        observed,
        BTreeSet::from([workspace.join("AGENTS.md").canonicalize().unwrap()])
    );
    assert_eq!(parsed.memory_files[0].file_counts.loaded_lines, Some(200));
    assert_eq!(
        parsed.memory_files[0].file_counts.truncated_by_limit,
        Some(true)
    );
    assert_eq!(parsed.memory_files[1].file_counts.file_bytes, Some(29));
    assert_eq!(parsed.memory_files[2].file_counts.file_bytes, Some(26));
    let before = request_content_hash(&parsed).unwrap();
    let mut request = sample_request();
    request.memory_files = parsed.memory_files.clone();
    let before_upload = request_content_hash_for_request(&request).unwrap();
    fs::write(&memory_path, "x\n".repeat(202)).unwrap();
    let mut changed = parse_context_markdown(&markdown).unwrap();
    measure_memory_files(&mut changed, &workspace, &home, Some(&[7; 32]));
    assert_ne!(before, request_content_hash(&changed).unwrap());
    request.memory_files = changed.memory_files.clone();
    assert_ne!(
        before_upload,
        request_content_hash_for_request(&request).unwrap()
    );
    let encoded = serde_json::to_string(&changed.memory_files).unwrap();
    assert!(!encoded.contains("synthetic"));
    assert!(!encoded.contains(&dir.to_string_lossy().to_string()));
    assert!(!encoded.contains("local_path"));
    assert!(encoded.contains("file_chars"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn context_file_counts_generated_wire_fixture() {
    let dir = temp_dir("context-counts-wire");
    let path = dir.join("MEMORY.md");
    fs::write(&path, "x\n".repeat(300)).unwrap();
    let mut parsed = parse_context_markdown(
        "**Tokens:** 10k / 200k (5%)\n### Memory Files\n| AutoMem | MEMORY.md | 6k |",
    )
    .unwrap();
    measure_memory_files(&mut parsed, &dir, &dir, Some(&[7; 32]));
    let actual = json!({
        "contract_version": "context_footprint_file_counts:v1",
        "max_file_bytes": crate::context_file_counts::MAX_FILE_BYTES,
        "character_unit": "utf16",
        "auto_memory_limit": {"lines": crate::context_file_counts::AUTO_MEMORY_LIMIT.0,
            "chars": crate::context_file_counts::AUTO_MEMORY_LIMIT.1},
        "hash_scheme": "sha256(ottto-context-file-v1\\0 || device_salt_32_bytes || file_bytes):hex64",
        "item": &parsed.memory_files[0],
    });
    if let Some(output) = std::env::var_os("OTTTO_CONTEXT_COUNTS_FIXTURE_OUTPUT") {
        fs::write(
            output,
            serde_json::to_string_pretty(&actual).unwrap() + "\n",
        )
        .unwrap();
    }
    let expected: Value = serde_json::from_str(include_str!(
        "../../../../fixtures/context-footprint/file-counts-v1.json"
    ))
    .unwrap();
    assert_eq!(actual, expected);
    fs::remove_dir_all(dir).unwrap();
}

/// A memory file `/context` prints relative to its working folder (the fixed
/// empty folder) is measured there, not joined to the workspace; absolute
/// paths, as Claude Code prints them for an added folder, are kept.
#[test]
fn relative_memory_paths_resolve_against_claude_working_folder() {
    let dir = temp_dir("context-memory-cwd");
    let home = dir.join("home");
    let probe = dir.join("support").join("claude-empty-cwd");
    let workspace = dir.join("repo");
    fs::create_dir_all(&probe).unwrap();
    fs::create_dir_all(workspace.join("sub")).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::write(workspace.join("CLAUDE.md"), "root instruction").unwrap();
    fs::write(workspace.join("sub/CLAUDE.md"), "nested instruction text").unwrap();
    let markdown = format!(
        "**Tokens:** 10k / 200k (5%)\n### Memory Files\n| Project | ../../repo/CLAUDE.md | 1k |\n| Project | {} | 1k |",
        workspace.join("sub/CLAUDE.md").display()
    );
    let mut parsed = parse_context_markdown(&markdown).unwrap();
    let observed = measure_memory_files(&mut parsed, &probe, &home, Some(&[7; 32]));
    assert_eq!(
        observed,
        BTreeSet::from([
            workspace.join("CLAUDE.md").canonicalize().unwrap(),
            workspace.join("sub/CLAUDE.md").canonicalize().unwrap(),
        ])
    );
    assert_eq!(parsed.memory_files[0].file_counts.file_bytes, Some(16));
    assert_eq!(parsed.memory_files[1].file_counts.file_bytes, Some(23));
    // No raw path is uploaded: a relative one escaping the folder is dropped,
    // an absolute one keeps its file name.
    assert_eq!(parsed.memory_files[0].relative_path, None);
    assert_eq!(
        parsed.memory_files[1].relative_path.as_deref(),
        Some("CLAUDE.md")
    );
    fs::remove_dir_all(dir).unwrap();
}

/// The `/context` read runs an hour before expiry and is refused ten
/// minutes before it (never started), with a 30-minute retry.
#[test]
#[serial_test::serial]
fn context_run_waits_inside_the_quiet_window() {
    use crate::provider_calls::CallKind;
    let fake = crate::claude_spawn_gate::test_support::FakeClaudeEnv::new("context");
    let account = fake.default_account("context-account-uuid");
    let workspace = temp_dir("context-gate-workspace");
    let env = SpawnEnv {
        path: crate::command_env::path_env(),
        provider: BTreeMap::new(),
    };
    let support = fake.root.join("support");
    fake.default_login_expires_in(time::Duration::hours(1));
    run_claude_context(&workspace, None, &env, ContextMcp::default(), &support)
        .expect("admitted an hour out");
    assert_eq!(fake.spawns().len(), 1);
    fake.default_login_expires_in(time::Duration::minutes(10));
    let error = run_claude_context(&workspace, None, &env, ContextMcp::default(), &support)
        .expect_err("refused");
    assert!(error.downcast_ref::<ClaudeContextRefused>().is_some());
    assert_eq!(fake.spawns().len(), 1, "the refused run never started");
    // The started run is logged as a possible Anthropic contact (at
    // least zero requests); the refused one is not logged.
    let lines = crate::provider_calls::test_lines(CallKind::ClaudeContextProbe, &account);
    assert_eq!(lines.len(), 1);
    assert_eq!(
        (
            lines[0].provider.as_str(),
            lines[0].trigger.as_str(),
            lines[0].result.as_str(),
            lines[0].requests_at_least
        ),
        ("anthropic", "schedule", "ok", 0)
    );
    assert_eq!(next_context_cycle_delay(true), Duration::from_secs(30 * 60));
    let _ = fs::remove_dir_all(workspace);
}

/// A fake `claude` that records its working folder, the CLAUDE.md variable and
/// every argument and prints `output`.
#[cfg(unix)]
fn fixed_folder_fake(fake: &crate::claude_spawn_gate::test_support::FakeClaudeEnv, output: &str) {
    fs::write(fake.root.join("output"), output).unwrap();
    test_scratch::write_executable(
        &fake.root.join("bin/claude"),
        format!(
            "#!/bin/sh\nif [ \"$1\" = '--version' ]; then echo fixture; exit 0; fi\n{{\nprintf 'cwd=%s\\n' \"$(pwd -P)\"\nprintf 'claude_md=%s\\n' \"$CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD\"\nfor arg in \"$@\"; do printf 'arg=%s\\n' \"$arg\"; done\n}} >> '{log}'\n/bin/cat '{output}'\n",
            log = fake.root.join("probe-log").display(),
            output = fake.root.join("output").display(),
        )
        .as_bytes(),
        0o755,
    );
}

/// The recorded runs, each as its lines.
#[cfg(unix)]
fn fixed_folder_runs(
    fake: &crate::claude_spawn_gate::test_support::FakeClaudeEnv,
) -> Vec<Vec<String>> {
    let mut runs: Vec<Vec<String>> = Vec::new();
    for line in fs::read_to_string(fake.root.join("probe-log"))
        .unwrap_or_default()
        .lines()
    {
        if line.starts_with("cwd=") {
            runs.push(Vec::new());
        }
        runs.last_mut().unwrap().push(line.to_string());
    }
    runs
}

#[cfg(unix)]
fn fake_spawn_env() -> SpawnEnv {
    SpawnEnv {
        path: crate::command_env::path_env(),
        provider: BTreeMap::new(),
    }
}

/// The `/context` read runs in one fixed, empty, owner-only folder inside the
/// support folder, names the workspace with `--add-dir`, turns hooks off,
/// asks for the workspace's CLAUDE.md files, saves no session, never starts
/// MCP servers (even when asked for the cycle's MCP sample), and reuses an
/// empty working folder.
#[cfg(unix)]
#[test]
#[serial_test::serial]
fn context_read_starts_in_the_fixed_empty_folder_with_the_workspace_added() {
    use std::os::unix::fs::PermissionsExt;
    let fake = crate::claude_spawn_gate::test_support::FakeClaudeEnv::new("context-fixed-cwd");
    fake.default_login_expires_in(time::Duration::hours(1));
    fixed_folder_fake(&fake, "{}");
    let support = fake.root.join("support");
    let workspace = temp_dir("context-fixed-cwd-workspace");
    fs::create_dir_all(workspace.join(".claude")).unwrap();
    fs::write(
        workspace.join(".claude/settings.json"),
        r#"{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"true"}]}]}}"#,
    )
    .unwrap();
    let fixed = support.join(crate::claude_spawn_gate::FIXED_EMPTY_DIR_NAME);
    for sampled in [true, false] {
        assert_eq!(
            run_claude_context(
                &workspace,
                None,
                &fake_spawn_env(),
                ContextMcp {
                    sample: sampled,
                    managed: false
                },
                &support
            )
            .unwrap()
            .stdout,
            "{}"
        );
        // The fixture leaves the folder empty for reuse.
        let metadata = fs::symlink_metadata(&fixed).unwrap();
        assert!(metadata.is_dir());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
        assert!(fs::read_dir(&fixed).unwrap().next().is_none());
    }
    let runs = fixed_folder_runs(&fake);
    assert_eq!(runs.len(), 2);
    let mut sessions = Vec::new();
    let cwd = format!("cwd={}", fixed.canonicalize().unwrap().display());
    for (run, sampled) in runs.iter().zip([true, false]) {
        assert_eq!(run[0], cwd);
        assert_eq!(run[1], "claude_md=1");
        let args: Vec<&str> = run[2..]
            .iter()
            .map(|line| line.strip_prefix("arg=").unwrap())
            .collect();
        let after = |flag: &str| {
            args.iter()
                .position(|arg| *arg == flag)
                .map(|index| args[index + 1])
        };
        assert_eq!(&args[..2], ["-p", "/context"]);
        assert!(args.contains(&"--no-session-persistence"));
        // Hooks and the OpenTelemetry exporters off, as for Verify's run.
        let settings: Value = serde_json::from_str(after("--settings").unwrap()).unwrap();
        assert_eq!(
            settings,
            json!({"disableAllHooks": true, "env": {
                "OTEL_LOGS_EXPORTER": "none",
                "OTEL_TRACES_EXPORTER": "none",
                "OTEL_METRICS_EXPORTER": "none",
            }})
        );
        // A reserved id, fresh per run, that the telemetry relay drops.
        let session = after("--session-id").unwrap();
        assert!(crate::internal_session::is_internal_session_id(session));
        sessions.push(session.to_string());
        assert_eq!(
            &args[args.len() - 2..],
            ["--add-dir", &*workspace.to_string_lossy()]
        );
        assert!(args.contains(&"--strict-mcp-config"), "sampled={sampled}");
    }
    assert_ne!(sessions[0], sessions[1]);
    // The workspace itself is never written to.
    assert!(!workspace.join("written-by-run").exists());
    assert!(!workspace.join(".claude/settings.local.json").exists());
    let _ = fs::remove_dir_all(workspace);
}

/// A fixed folder that is a link, not a folder, not empty or held by another
/// run is refused: nothing starts and nothing in it is changed.
#[cfg(unix)]
#[test]
#[serial_test::serial]
fn context_read_refuses_an_unsafe_fixed_folder_without_starting() {
    let fake = crate::claude_spawn_gate::test_support::FakeClaudeEnv::new("context-fixed-refused");
    fake.default_login_expires_in(time::Duration::hours(1));
    fixed_folder_fake(&fake, "{}");
    let support = fake.root.join("support");
    let workspace = temp_dir("context-fixed-refused-workspace");
    let fixed = support.join(crate::claude_spawn_gate::FIXED_EMPTY_DIR_NAME);
    let elsewhere = fake.root.join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    let refusal = |expected: &str| {
        let error = run_claude_context(
            &workspace,
            None,
            &fake_spawn_env(),
            ContextMcp::default(),
            &support,
        )
        .expect_err("refused");
        let refused = error
            .downcast_ref::<ClaudeContextFolderRefused>()
            .expect("folder refusal");
        assert_eq!(refused.0.code(), expected);
        assert!(fixed_folder_runs(&fake).is_empty(), "nothing started");
    };

    std::os::unix::fs::symlink(&elsewhere, &fixed).unwrap();
    refusal("symlink");
    assert!(fs::symlink_metadata(&fixed)
        .unwrap()
        .file_type()
        .is_symlink());
    fs::remove_file(&fixed).unwrap();

    fs::write(&fixed, "not a folder").unwrap();
    refusal("not_a_directory");
    assert_eq!(fs::read_to_string(&fixed).unwrap(), "not a folder");
    fs::remove_file(&fixed).unwrap();

    fs::create_dir(&fixed).unwrap();
    fs::create_dir(fixed.join(".claude")).unwrap();
    fs::write(fixed.join(".claude/settings.json"), "{}").unwrap();
    refusal("not_empty");
    assert_eq!(
        fs::read_to_string(fixed.join(".claude/settings.json")).unwrap(),
        "{}"
    );
    fs::remove_dir_all(fixed.join(".claude")).unwrap();

    // Held by another run (or its child still settling): retried like a
    // quiet-window refusal, not a folder refusal.
    let held = crate::claude_spawn_gate::fixed_empty_working_dir(&support).unwrap();
    let error = run_claude_context(
        &workspace,
        None,
        &fake_spawn_env(),
        ContextMcp::default(),
        &support,
    )
    .expect_err("held elsewhere");
    assert!(error.downcast_ref::<ClaudeContextRefused>().is_some());
    assert!(fixed_folder_runs(&fake).is_empty(), "nothing started");
    drop(held);

    // A relative workspace would name a folder inside the empty folder.
    assert!(run_claude_context(
        Path::new("."),
        None,
        &fake_spawn_env(),
        ContextMcp::default(),
        &support
    )
    .is_err());
    assert!(fixed_folder_runs(&fake).is_empty(), "nothing started");

    // Once the folder is usable again the next run starts.
    run_claude_context(
        &workspace,
        None,
        &fake_spawn_env(),
        ContextMcp::default(),
        &support,
    )
    .unwrap();
    assert_eq!(fixed_folder_runs(&fake).len(), 1);
    assert!(fs::read_to_string(elsewhere.join("written-by-run")).is_err());
    let _ = fs::remove_dir_all(workspace);
}

/// A `.claude.json` in `config_dir` holding `projects` with these answers.
fn write_claude_json(config_dir: &Path, projects: &[(&Path, bool)]) {
    let projects: serde_json::Map<String, Value> = projects
        .iter()
        .map(|(folder, trusted)| {
            (
                folder.to_string_lossy().into_owned(),
                json!({"hasTrustDialogAccepted": trusted, "allowedTools": []}),
            )
        })
        .collect();
    fs::write(
        config_dir.join(".claude.json"),
        json!({"numStartups": 3, "projects": projects}).to_string(),
    )
    .unwrap();
    // Only this user may write it, whatever the umask.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            config_dir.join(".claude.json"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
}

/// The route and the (read, missing, skipped) file counts.
fn trust_route(home: &Path, workspace: &Path) -> (ContextRoute, (usize, usize, usize)) {
    trust_route_with_slots(home, &[], workspace)
}

fn trust_route_with_slots(
    home: &Path,
    slots: &[PathBuf],
    workspace: &Path,
) -> (ContextRoute, (usize, usize, usize)) {
    let trust = ClaudeFolderTrust::load(home, slots);
    (
        trust.route(workspace),
        (trust.files_read, trust.files_missing, trust.files_skipped),
    )
}

/// A folder counts as trusted when it, or a folder above it, carries Claude
/// Code's accepted trust answer under its resolved path, or when it is a git
/// worktree whose main checkout does. Everything else, including any file
/// that cannot be read, reads from the empty folder.
#[cfg(unix)]
#[test]
#[serial_test::serial]
fn trust_follows_claude_code_answers_and_fails_toward_untrusted() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("context-trust").canonicalize().unwrap();
    let home = dir.join("home");
    let outside = dir.join("outside");
    let repo = outside.join("repo");
    let nested = repo.join("sub/deeper");
    fs::create_dir_all(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir_all(&nested).unwrap();
    use ContextRoute::{EmptyFolder, Workspace};

    // Missing and malformed files: nothing is trusted, and the reason shows.
    assert_eq!(trust_route(&home, &repo), (EmptyFolder, (0, 1, 0)));
    fs::write(home.join(".claude.json"), "{\"projects\": {").unwrap();
    assert_eq!(trust_route(&home, &repo), (EmptyFolder, (0, 0, 1)));

    // The folder itself, and a folder below a trusted one.
    write_claude_json(&home, &[(&repo, true)]);
    assert_eq!(trust_route(&home, &repo), (Workspace, (1, 0, 0)));
    assert_eq!(trust_route(&home, &nested), (Workspace, (1, 0, 0)));
    // A file that stops parsing grants nothing, even right after a good read.
    fs::write(home.join(".claude.json"), "{\"projects\"").unwrap();
    assert_eq!(trust_route(&home, &repo), (EmptyFolder, (0, 0, 1)));
    // A missing key, or an answer that is not `true`, is not trust.
    write_claude_json(&home, &[(&nested, true)]);
    assert_eq!(trust_route(&home, &repo).0, EmptyFolder);
    write_claude_json(&home, &[(&repo, false)]);
    assert_eq!(trust_route(&home, &repo).0, EmptyFolder);

    // Trust given only under a registered Claude account slot counts; a slot
    // file that cannot be parsed is skipped without hiding the others, and
    // the same file named twice is read once.
    let slot = dir.join("slot");
    let broken_slot = dir.join("broken-slot");
    let empty_slot = dir.join("empty-slot");
    for slot_dir in [&slot, &broken_slot, &empty_slot] {
        fs::create_dir_all(slot_dir).unwrap();
        fs::set_permissions(slot_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    write_claude_json(&slot, &[(&repo, true)]);
    fs::write(broken_slot.join(".claude.json"), "not json").unwrap();
    // A slot whose `.claude.json` is a pipe is skipped: opened without
    // blocking, then refused as not a regular file.
    let pipe_slot = dir.join("pipe-slot");
    fs::create_dir_all(&pipe_slot).unwrap();
    fs::set_permissions(&pipe_slot, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(Command::new("mkfifo")
        .arg(pipe_slot.join(".claude.json"))
        .status()
        .unwrap()
        .success());
    let slots = [
        slot.clone(),
        broken_slot.clone(),
        empty_slot,
        pipe_slot,
        slot.clone(),
    ];
    assert_eq!(
        trust_route_with_slots(&home, &slots, &nested),
        (Workspace, (2, 1, 2))
    );
    assert_eq!(trust_route(&home, &nested).0, EmptyFolder);
    write_claude_json(&slot, &[(&repo, false)]);
    assert_eq!(trust_route_with_slots(&home, &slots, &repo).0, EmptyFolder);
    // A slot file is used only when it and its folder are this user's and
    // writable by no one else, and the file is not a link.
    let shared_dir = dir.join("shared-slot");
    let shared_file = dir.join("shared-file-slot");
    let linked_file = dir.join("linked-file-slot");
    for unsafe_slot in [&shared_dir, &shared_file, &linked_file] {
        fs::create_dir_all(unsafe_slot).unwrap();
        fs::set_permissions(unsafe_slot, fs::Permissions::from_mode(0o700)).unwrap();
    }
    write_claude_json(&shared_dir, &[(&repo, true)]);
    fs::set_permissions(&shared_dir, fs::Permissions::from_mode(0o770)).unwrap();
    write_claude_json(&shared_file, &[(&repo, true)]);
    fs::set_permissions(
        shared_file.join(".claude.json"),
        fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    let trusting = dir.join("trusting");
    fs::create_dir_all(&trusting).unwrap();
    write_claude_json(&trusting, &[(&repo, true)]);
    std::os::unix::fs::symlink(
        trusting.join(".claude.json"),
        linked_file.join(".claude.json"),
    )
    .unwrap();
    let unsafe_slots = [shared_dir, shared_file, linked_file];
    assert_eq!(
        trust_route_with_slots(&home, &unsafe_slots, &repo),
        (EmptyFolder, (1, 0, 3))
    );

    // The default file is held to the same rule: a file or a folder others
    // can write grants nothing. It may be a link (a linked dotfiles setup),
    // but only into a folder that is this user's alone.
    let default_file = home.join(".claude.json");
    write_claude_json(&home, &[(&repo, true)]);
    fs::set_permissions(&default_file, fs::Permissions::from_mode(0o664)).unwrap();
    assert_eq!(trust_route(&home, &repo), (EmptyFolder, (0, 0, 1)));
    fs::set_permissions(&default_file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o770)).unwrap();
    assert_eq!(trust_route(&home, &repo), (EmptyFolder, (0, 0, 1)));
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(trust_route(&home, &repo), (Workspace, (1, 0, 0)));
    let dotfiles = dir.join("dotfiles");
    fs::create_dir_all(&dotfiles).unwrap();
    fs::set_permissions(&dotfiles, fs::Permissions::from_mode(0o700)).unwrap();
    write_claude_json(&dotfiles, &[(&repo, true)]);
    fs::remove_file(&default_file).unwrap();
    std::os::unix::fs::symlink(dotfiles.join(".claude.json"), &default_file).unwrap();
    assert_eq!(trust_route(&home, &repo), (Workspace, (1, 0, 0)));
    fs::set_permissions(&dotfiles, fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(trust_route(&home, &repo), (EmptyFolder, (0, 0, 1)));
    fs::remove_file(&default_file).unwrap();

    // Claude Code keys its working folder by the resolved path: a link to a
    // trusted folder resolves to it; a key written through a link never
    // matches.
    let link = dir.join("link-to-repo");
    std::os::unix::fs::symlink(&repo, &link).unwrap();
    write_claude_json(&home, &[(&repo, true)]);
    assert_eq!(trust_route(&home, &link).0, Workspace);
    write_claude_json(&home, &[(&link, true)]);
    assert_eq!(trust_route(&home, &repo).0, EmptyFolder);
    assert_eq!(trust_route(&home, &link).0, EmptyFolder);

    // The home folder's trust is session-only in Claude Code: neither it nor
    // a folder above it counts, for itself or for a folder below it.
    let in_home = home.join("project");
    fs::create_dir_all(&in_home).unwrap();
    write_claude_json(&home, &[(&home, true), (&dir, true)]);
    assert_eq!(trust_route(&home, &home).0, EmptyFolder);
    assert_eq!(trust_route(&home, &in_home).0, EmptyFolder);
    write_claude_json(&home, &[(&in_home, true)]);
    assert_eq!(trust_route(&home, &in_home).0, Workspace);

    // Each git repository needs its own answer, as in Claude Code: trust
    // reaches down from a folder above only to the root of the repository a
    // folder sits in. A clone inside a trusted plain folder, and a clone or a
    // submodule inside a trusted repository, are not trusted by it; a plain
    // folder inside a trusted repository is.
    let code = outside.join("code");
    let clone = code.join("clone");
    fs::create_dir_all(clone.join(".git")).unwrap();
    fs::create_dir_all(clone.join("src")).unwrap();
    write_claude_json(&home, &[(&code, true)]);
    assert_eq!(trust_route(&home, &code).0, Workspace);
    assert_eq!(trust_route(&home, &clone).0, EmptyFolder);
    assert_eq!(trust_route(&home, &clone.join("src")).0, EmptyFolder);
    let parent_repo = outside.join("parent-repo");
    let inner_clone = parent_repo.join("clone");
    let submodule = parent_repo.join("vendor/lib");
    fs::create_dir_all(parent_repo.join(".git/modules/lib")).unwrap();
    fs::create_dir_all(inner_clone.join(".git")).unwrap();
    fs::create_dir_all(submodule.join("src")).unwrap();
    fs::write(submodule.join(".git"), "gitdir: ../../.git/modules/lib\n").unwrap();
    write_claude_json(&home, &[(&parent_repo, true)]);
    assert_eq!(trust_route(&home, &parent_repo.join("vendor")).0, Workspace);
    assert_eq!(trust_route(&home, &inner_clone).0, EmptyFolder);
    assert_eq!(trust_route(&home, &submodule).0, EmptyFolder);
    assert_eq!(trust_route(&home, &submodule.join("src")).0, EmptyFolder);
    // With its own answer a nested repository is trusted, a folder in it too.
    write_claude_json(&home, &[(&code, true), (&clone, true), (&submodule, true)]);
    assert_eq!(trust_route(&home, &clone.join("src")).0, Workspace);
    assert_eq!(trust_route(&home, &submodule.join("src")).0, Workspace);

    // A linked worktree shares its main checkout's trust; an unrelated
    // repository does not.
    let main = init_git_repo("context-trust-main").canonicalize().unwrap();
    let worktree = outside.join("linked");
    let worktree_text = worktree.to_string_lossy().to_string();
    run_git(
        &main,
        &["worktree", "add", "-b", "trust-test", &worktree_text],
    );
    let mode = |path: &Path, mode: u32| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    mode(&worktree, 0o755);
    write_claude_json(&home, &[(&main, true)]);
    assert_eq!(trust_route(&home, &worktree).0, Workspace);
    fs::create_dir_all(worktree.join("sub")).unwrap();
    mode(&worktree.join("sub"), 0o755);
    assert_eq!(trust_route(&home, &worktree.join("sub")).0, Workspace);
    // Only while this user alone controls the worktree's folders: one that
    // others can write (as at a reused path in a shared parent) does not
    // inherit the main checkout's trust.
    mode(&worktree, 0o775);
    assert_eq!(trust_route(&home, &worktree).0, EmptyFolder);
    assert_eq!(trust_route(&home, &worktree.join("sub")).0, EmptyFolder);
    mode(&worktree, 0o755);
    mode(&worktree.join("sub"), 0o777);
    assert_eq!(trust_route(&home, &worktree.join("sub")).0, EmptyFolder);
    assert_eq!(trust_route(&home, &worktree).0, Workspace);
    mode(&worktree.join("sub"), 0o755);
    // A worktree kept inside its trusted main checkout is its own repository
    // root, so it is trusted through the main checkout's record, not as a
    // folder below it.
    let inner = main.join("worktrees-here/inner");
    let inner_text = inner.to_string_lossy().to_string();
    run_git(
        &main,
        &["worktree", "add", "-b", "trust-inner", &inner_text],
    );
    mode(&inner, 0o755);
    assert_eq!(trust_route(&home, &inner).0, Workspace);
    write_claude_json(&home, &[(&main.join("worktrees-here"), true)]);
    assert_eq!(trust_route(&home, &inner).0, EmptyFolder);
    write_claude_json(&home, &[(&main, true)]);
    let other = init_git_repo("context-trust-other");
    assert_eq!(trust_route(&home, &other).0, EmptyFolder);
    // A folder whose own git metadata claims the trusted repository, but
    // which that repository does not list as a worktree, is not trusted.
    let forged = outside.join("forged");
    let forged_gitdir = forged.join("meta");
    fs::create_dir_all(&forged_gitdir).unwrap();
    fs::write(forged.join(".git"), "gitdir: meta\n").unwrap();
    fs::write(forged_gitdir.join("HEAD"), "ref: refs/heads/trust-test\n").unwrap();
    fs::write(
        forged_gitdir.join("commondir"),
        format!("{}\n", main.join(".git").display()),
    )
    .unwrap();
    assert_eq!(
        repository_main_checkout(&forged).and_then(|path| path.canonicalize().ok()),
        Some(main.clone()),
        "the forged metadata names the trusted checkout"
    );
    assert_eq!(trust_route(&home, &forged).0, EmptyFolder);
    // Still not when the trusted repository reads per-worktree config and the
    // forged folder's own `config.worktree` points git at a listed worktree.
    run_git(&main, &["config", "extensions.worktreeConfig", "true"]);
    fs::write(
        forged_gitdir.join("config.worktree"),
        format!("[core]\n\tworktree = {}\n", worktree.display()),
    )
    .unwrap();
    assert_eq!(trust_route(&home, &forged).0, EmptyFolder);
    // Nor a folder whose `.git` file names the listed worktree's own record:
    // that record points back at the real worktree, not at this folder.
    let borrowed = outside.join("borrowed");
    fs::create_dir_all(&borrowed).unwrap();
    let admin = fs::read_to_string(worktree.join(".git")).unwrap();
    fs::write(borrowed.join(".git"), &admin).unwrap();
    assert_eq!(trust_route(&home, &borrowed).0, EmptyFolder);
    assert_eq!(trust_route(&home, &worktree).0, Workspace);
    write_claude_json(&home, &[(&worktree, false)]);
    assert_eq!(trust_route(&home, &worktree).0, EmptyFolder);

    let _ = Command::new("git")
        .arg("-C")
        .arg(&main)
        .args(["worktree", "remove", "--force", &worktree_text])
        .status();
    let _ = fs::remove_dir_all(&main);
    let _ = fs::remove_dir_all(&other);
    let _ = fs::remove_dir_all(&dir);
}

/// Only complete, live records count; a path is matched whole, so a newline in
/// a listed path cannot make another path appear listed.
#[test]
fn worktree_listing_matches_complete_live_records_only() {
    use super::folder_trust::live_worktree_listed;
    let listing = b"worktree /repo\0HEAD 1\0branch refs/heads/main\0\0\
worktree /wt\0HEAD 2\0detached\0\0\
worktree /stale\0HEAD 3\0prunable gitdir file points to non-existent location\0\0\
worktree /odd\n/trusted\0HEAD 4\0\0\
worktree /tail\0HEAD 5\0";
    assert!(live_worktree_listed(listing, "/repo"));
    assert!(live_worktree_listed(listing, "/wt"));
    assert!(!live_worktree_listed(listing, "/stale"));
    assert!(!live_worktree_listed(listing, "/trusted"));
    assert!(live_worktree_listed(listing, "/odd\n/trusted"));
    assert!(
        !live_worktree_listed(listing, "/tail"),
        "an unfinished record"
    );
    assert!(!live_worktree_listed(listing, "/w"));
}

/// A trusted folder is read exactly as before (inside it, hooks on, no added
/// folder, no CLAUDE.md variable) plus only the session exclusion; any other
/// folder is read from the empty folder. Each capture sends its own marker,
/// and both runs carry the reserved session id and save no session.
#[cfg(unix)]
#[test]
#[serial_test::serial]
fn context_capture_runs_and_marks_by_trust() {
    let fake = crate::claude_spawn_gate::test_support::FakeClaudeEnv::new("context-marker");
    fake.default_login_expires_in(time::Duration::hours(1));
    fixed_folder_fake(
        &fake,
        &json!({"result": "**Model:** claude\n**Tokens:** 10k / 200k (5%)", "is_error": false})
            .to_string(),
    );
    let home = fake.root.join("home");
    fs::create_dir_all(&home).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let support = fake.root.join("support");
    let trusted = temp_dir("context-marker-trusted").canonicalize().unwrap();
    let untrusted = temp_dir("context-marker-untrusted");
    write_claude_json(&home, &[(&trusted, true), (&untrusted, false)]);
    let trust = ClaudeFolderTrust::load(&home, &[]);
    let capture = |workspace: &Path, sampled: bool| {
        let mut request = build_request_for_workspace(
            workspace,
            trust.trusted_folder(workspace).as_ref(),
            "machine-a",
            &fake_spawn_env(),
            SnapshotUploadPolicy::MOST_PRIVATE,
            None,
            ContextMcp {
                sample: sampled,
                managed: false,
            },
            &home,
            &support,
            None,
        )
        .unwrap();
        let body = upload_and_capture_body(&mut request, "context-marker-upload");
        let sent: Value = serde_json::from_slice(&body).unwrap();
        (
            request.counter_source.clone(),
            sent["counter_source"].clone(),
        )
    };
    for sampled in [false, true] {
        assert_eq!(
            capture(&trusted, sampled),
            (
                "claude_code_context_v1".to_string(),
                json!("claude_code_context_v1")
            )
        );
    }
    assert_eq!(
        capture(&untrusted, false),
        (
            "claude_code_context_add_dir_v1".to_string(),
            json!("claude_code_context_add_dir_v1")
        )
    );
    // With the file gone every folder reads from the empty folder.
    fs::remove_file(home.join(".claude.json")).unwrap();
    let trust_gone = ClaudeFolderTrust::load(&home, &[]);
    assert_eq!(trust_gone.route(&trusted), ContextRoute::EmptyFolder);

    let runs = fixed_folder_runs(&fake);
    assert_eq!(runs.len(), 3);
    let args = |run: &[String]| -> Vec<String> {
        run[2..]
            .iter()
            .map(|line| line.strip_prefix("arg=").unwrap().to_string())
            .collect()
    };
    for (run, sampled) in runs[..2].iter().zip([false, true]) {
        // Today's command, inside the workspace, with only the session id and
        // the exporters-off settings added.
        assert_eq!(run[0], format!("cwd={}", trusted.display()));
        assert_eq!(run[1], "claude_md=");
        let args = args(run);
        let mut expected = vec![
            "-p",
            "/context",
            "--no-session-persistence",
            "--output-format",
            "json",
            "--settings",
            CONTEXT_TRUSTED_SETTINGS,
            "--session-id",
            &args[8],
        ];
        if !sampled {
            expected.push("--strict-mcp-config");
        }
        assert_eq!(args, expected);
        assert!(crate::internal_session::is_internal_session_id(&args[8]));
        let settings: Value = serde_json::from_str(CONTEXT_TRUSTED_SETTINGS).unwrap();
        assert_eq!(
            settings,
            json!({"env": {
                "OTEL_LOGS_EXPORTER": "none",
                "OTEL_TRACES_EXPORTER": "none",
                "OTEL_METRICS_EXPORTER": "none",
            }})
        );
    }
    let fixed = support.join(crate::claude_spawn_gate::FIXED_EMPTY_DIR_NAME);
    assert_eq!(
        runs[2][0],
        format!("cwd={}", fixed.canonicalize().unwrap().display())
    );
    assert_eq!(runs[2][1], "claude_md=1");
    let empty_args = args(&runs[2]);
    assert!(empty_args.contains(&"--no-session-persistence".to_string()));
    assert!(empty_args.contains(&CONTEXT_PROBE_SETTINGS.to_string()));
    assert_eq!(
        &empty_args[empty_args.len() - 2..],
        [
            "--add-dir".to_string(),
            untrusted.to_string_lossy().into_owned()
        ]
    );
    let _ = fs::remove_dir_all(trusted);
    let _ = fs::remove_dir_all(untrusted);
}

/// The trusted read starts in the directory whose trust was checked, even
/// when the workspace path names another folder by the time Claude starts.
#[cfg(unix)]
#[test]
#[serial_test::serial]
fn trusted_read_starts_in_the_folder_whose_trust_was_checked() {
    use std::os::unix::fs::PermissionsExt;
    let fake = crate::claude_spawn_gate::test_support::FakeClaudeEnv::new("context-trust-bind");
    fake.default_login_expires_in(time::Duration::hours(1));
    fixed_folder_fake(
        &fake,
        &json!({"result": "**Model:** claude\n**Tokens:** 10k / 200k (5%)\n\n### Memory Files\n| Project | CLAUDE.md | 2 |", "is_error": false})
            .to_string(),
    );
    let home = fake.root.join("home");
    fs::create_dir_all(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    let support = fake.root.join("support");
    let trusted = init_git_repo("context-trust-bind-trusted")
        .canonicalize()
        .unwrap();
    let other = init_git_repo("context-trust-bind-other")
        .canonicalize()
        .unwrap();
    let original = "original\n";
    fs::write(trusted.join("CLAUDE.md"), original).unwrap();
    fs::write(other.join("CLAUDE.md"), "other\nother\n").unwrap();
    write_claude_json(&home, &[(&trusted, true)]);
    let workspace = fake.root.join("workspace-link");
    std::os::unix::fs::symlink(&trusted, &workspace).unwrap();
    let trust = ClaudeFolderTrust::load(&home, &[]);
    let folder = trust.trusted_folder(&workspace).expect("trusted");
    fs::remove_file(&workspace).unwrap();
    std::os::unix::fs::symlink(&other, &workspace).unwrap();
    assert_eq!(trust.route(&workspace), ContextRoute::EmptyFolder);

    let capture = |folder: Option<&TrustedFolder>| {
        build_request_for_workspace(
            &workspace,
            folder,
            "machine-a",
            &fake_spawn_env(),
            SnapshotUploadPolicy::default(),
            Some(InventoryPaths::Collect),
            ContextMcp::default(),
            &home,
            &support,
            None,
        )
        .unwrap()
    };
    let request = capture(Some(&folder));
    let runs = fixed_folder_runs(&fake);
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0][0], format!("cwd={}", trusted.display()));
    assert_eq!(
        request.workspace_hash,
        sha256_hex(&[workspace.to_string_lossy().as_ref()])
    );
    assert_eq!(
        request.repository_hash,
        resolve_repository_identity(&trusted, true).repository_hash
    );
    assert_eq!(request.memory_files[0].file_counts.file_lines, Some(1));
    let inventory = request.instruction_inventory.unwrap();
    assert!(inventory.started_at_root);
    assert_eq!(inventory.files.entries.len(), 1);
    let entry = &inventory.files.entries[0];
    assert_eq!(entry.relative_path, "CLAUDE.md");
    assert_eq!(entry.file_bytes, original.len() as u64);
    assert!(entry.observed_at_start);

    fs::rename(&trusted, trusted.with_extension("moved")).unwrap();
    fs::create_dir(&trusted).unwrap();
    let request = capture(Some(&folder));
    assert!(request.repository_hash.is_none());
    assert!(request.instruction_inventory.is_none());
    assert!(request.memory_files[0].file_counts.file_lines.is_none());
    fs::remove_dir(&trusted).unwrap();
    fs::remove_dir_all(trusted.with_extension("moved")).unwrap();
    fs::remove_dir_all(other).unwrap();
}

#[cfg(unix)]
#[test]
#[serial_test::serial]
fn empty_folder_inventory_does_not_report_a_repository_root_start() {
    let fake = crate::claude_spawn_gate::test_support::FakeClaudeEnv::new("context-root-start");
    fake.default_login_expires_in(time::Duration::hours(1));
    fixed_folder_fake(
        &fake,
        &json!({"result": "**Model:** claude\n**Tokens:** 10k / 200k (5%)", "is_error": false})
            .to_string(),
    );
    let home = fake.root.join("home");
    fs::create_dir_all(&home).unwrap();
    let support = fake.root.join("support");
    let workspace = init_git_repo("context-root-start-workspace")
        .canonicalize()
        .unwrap();
    write_claude_json(&home, &[(&workspace, true)]);
    let trust = ClaudeFolderTrust::load(&home, &[]);
    let trusted = trust.trusted_folder(&workspace).unwrap();
    for (folder, expected) in [(Some(&trusted), true), (None, false)] {
        let request = build_request_for_workspace(
            &workspace,
            folder,
            "machine-a",
            &fake_spawn_env(),
            SnapshotUploadPolicy::MOST_PRIVATE,
            Some(InventoryPaths::Withhold),
            ContextMcp::default(),
            &home,
            &support,
            None,
        )
        .unwrap();
        assert_eq!(
            request.instruction_inventory.unwrap().started_at_root,
            expected
        );
    }
    fs::remove_dir_all(workspace).unwrap();
}

#[cfg(unix)]
#[test]
#[serial_test::serial]
fn managed_mcp_policy_blocks_every_strict_capture_before_spawn() {
    let fake = crate::claude_spawn_gate::test_support::FakeClaudeEnv::new("context-managed-mcp");
    fake.default_login_expires_in(time::Duration::hours(1));
    fixed_folder_fake(&fake, "{}");
    let home = fake.root.join("home");
    let workspace = fake.root.join("workspace");
    let support = fake.root.join("support");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir(&workspace).unwrap();
    let workspace = workspace.canonicalize().unwrap();
    write_claude_json(&home, &[(&workspace, true)]);
    let trust = ClaudeFolderTrust::load(&home, &[]);
    let trusted = trust.trusted_folder(&workspace).unwrap();
    let run = |folder, sample| {
        run_claude_context(
            &workspace,
            folder,
            &fake_spawn_env(),
            ContextMcp {
                sample,
                managed: true,
            },
            &support,
        )
    };
    for (folder, sample) in [(None, false), (None, true), (Some(&trusted), false)] {
        assert!(run(folder, sample)
            .unwrap_err()
            .downcast_ref::<ContextManagedMcpBlocked>()
            .is_some());
    }
    assert!(fixed_folder_runs(&fake).is_empty());
    assert!(!crate::claude_spawn_gate::fixed_empty_dir_path(&support).exists());
    assert_eq!(run(Some(&trusted), true).unwrap().stdout, "{}");
    assert_eq!(fixed_folder_runs(&fake).len(), 1);
}

#[cfg(unix)]
#[test]
#[serial_test::serial]
fn fixed_folder_preserves_unexpected_contents_and_refuses_reuse() {
    use crate::claude_spawn_gate::{
        fixed_empty_working_dir, FixedEmptyDirRefusal, FIXED_EMPTY_DIR_NAME,
    };
    let root = temp_dir("context-fixed-contents").canonicalize().unwrap();
    let support = root.join("support");
    fs::create_dir(&support).unwrap();
    let fixed = support.join(FIXED_EMPTY_DIR_NAME);
    let outside = root.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("sentinel"), "keep").unwrap();

    let held = fixed_empty_working_dir(&support).unwrap();
    let child = fixed.join("child");
    fs::create_dir(&child).unwrap();
    fs::rename(&child, root.join("original-child")).unwrap();
    fs::create_dir(&child).unwrap();
    fs::write(child.join("sentinel"), "preserve the restored file").unwrap();
    std::os::unix::fs::symlink(&outside, fixed.join("dir-link")).unwrap();
    drop(held);
    assert_eq!(
        fs::read_to_string(child.join("sentinel")).unwrap(),
        "preserve the restored file"
    );
    assert_eq!(fs::read_link(fixed.join("dir-link")).unwrap(), outside);
    assert_eq!(
        fs::read_to_string(outside.join("sentinel")).unwrap(),
        "keep"
    );
    assert!(matches!(
        fixed_empty_working_dir(&support),
        Err(FixedEmptyDirRefusal::NotEmpty)
    ));

    fs::remove_dir_all(&fixed).unwrap();
    let held = fixed_empty_working_dir(&support).unwrap();
    let moved = root.join("moved");
    fs::rename(&fixed, &moved).unwrap();
    fs::create_dir(&fixed).unwrap();
    fs::write(fixed.join("sentinel"), "keep").unwrap();
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "pwd -P"]);
    held.start_in(&mut command).unwrap();
    let output = command.output().unwrap();
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim_end(),
        moved.to_string_lossy()
    );
    drop(held);
    assert_eq!(fs::read_to_string(fixed.join("sentinel")).unwrap(), "keep");
    fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
#[serial_test::serial]
fn one_opaque_entry_prevents_reusing_the_fixed_folder() {
    use crate::claude_spawn_gate::{
        fixed_empty_dir_path, fixed_empty_working_dir, FixedEmptyDirRefusal,
    };
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    let root = temp_dir("context-fixed-opaque-entry");
    let fixed = fixed_empty_dir_path(&root);
    fs::create_dir(&fixed).unwrap();
    fs::set_permissions(&fixed, fs::Permissions::from_mode(0o755)).unwrap();
    let entry = fixed.join(std::ffi::OsStr::from_bytes(b"opaque-\xff"));
    fs::write(&entry, "keep").unwrap();
    assert!(matches!(
        fixed_empty_working_dir(&root),
        Err(FixedEmptyDirRefusal::NotEmpty)
    ));
    assert_eq!(fs::read_to_string(&entry).unwrap(), "keep");
    assert_eq!(
        fs::metadata(&fixed).unwrap().permissions().mode() & 0o777,
        0o755
    );
    fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "macos")]
#[test]
#[serial_test::serial]
fn acl_grants_refuse_trust_files_and_the_fixed_folder() {
    use crate::claude_spawn_gate::{
        fixed_empty_dir_path, fixed_empty_working_dir, FixedEmptyDirRefusal,
    };
    let root = temp_dir("context-fixed-acl").canonicalize().unwrap();
    let home = root.join("home");
    let workspace = root.join("workspace");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir(&workspace).unwrap();
    write_claude_json(&home, &[(&workspace, true)]);
    assert_eq!(trust_route(&home, &workspace).0, ContextRoute::Workspace);
    drop(fixed_empty_working_dir(&root).unwrap());

    let fixed = fixed_empty_dir_path(&root);
    let chmod = |path: &Path, args: &[&str]| {
        let status = Command::new("/bin/chmod")
            .args(args)
            .arg(path)
            .status()
            .unwrap();
        assert!(status.success());
    };
    for path in [&home, &fixed] {
        chmod(path, &["+a", "everyone deny delete"]);
    }
    assert_eq!(trust_route(&home, &workspace).0, ContextRoute::Workspace);
    drop(fixed_empty_working_dir(&root).unwrap());

    chmod(
        &home.join(".claude.json"),
        &["+a", "everyone allow readattr"],
    );
    chmod(&fixed, &["+a#", "1", "everyone allow readattr"]);
    assert_eq!(
        trust_route(&home, &workspace),
        (ContextRoute::EmptyFolder, (0, 0, 1))
    );
    assert!(matches!(
        fixed_empty_working_dir(&root),
        Err(FixedEmptyDirRefusal::Unavailable)
    ));
    for path in [&home, &fixed] {
        chmod(path, &["-N"]);
    }
    fs::remove_dir_all(root).unwrap();
}

/// A pass in which every read failed still retries in 30 minutes when some
/// reads were refused (for example while a read that timed out still holds
/// the empty folder), and after six hours otherwise.
#[test]
fn an_all_failed_pass_keeps_its_refusal_retry() {
    let inputs = FootprintInputs::default();
    for (refused, expected) in [
        (1, CONTEXT_REFUSED_RETRY_INTERVAL),
        (0, CONTEXT_FOOTPRINT_INTERVAL),
    ] {
        let mut schedule = ContextSchedule {
            harvested: [true, false],
            due: Some(Instant::now()),
        };
        let mut harvest = |_: [bool; 2]| -> Result<ContextHarvestOutcome> {
            Err(anyhow::Error::new(ContextHarvestFailed { refused }))
        };
        context_cycle(&inputs, &mut schedule, &mut harvest);
        let left = schedule
            .due
            .unwrap()
            .saturating_duration_since(Instant::now());
        assert!(left > expected - Duration::from_secs(60) && left <= expected);
    }
}

/// [safety] The home folder of the process, here also a repository, has no name
/// of its own. Its ids and the names of the folders in it stay.
#[test]
fn a_home_folder_goes_by_one_name_as_a_folder_and_as_a_repository() {
    const INSIDE: &str = "HOME_LABEL_TEST";
    let Some(repo) = std::env::var_os(INSIDE).map(PathBuf::from) else {
        let repo = init_git_repo("alex");
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["a_home_folder_goes_by_one_name_as_a_folder_and_as_a_repository"])
            .env(INSIDE, &repo)
            .env("HOME", &repo)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{text}");
        assert!(text.contains("1 passed"), "{text}");
        fs::remove_dir_all(repo).unwrap();
        return;
    };
    let label = owner_names::HOME_LABEL.map(str::to_string);
    let inside = repo.join("backend");
    fs::create_dir_all(&inside).unwrap();
    assert_eq!(workspace_label(&repo), label);
    assert_eq!(workspace_label(&inside).as_deref(), Some("backend"));
    let git = repo.join(".git").canonicalize().unwrap();
    let hash = Some(sha256_hex(&[git.to_str().unwrap()]));
    // Written another way: a link with the same name.
    let links = repo.join("links");
    fs::create_dir_all(&links).unwrap();
    let link = links.join(repo.file_name().unwrap());
    std::os::unix::fs::symlink(&repo, &link).unwrap();
    assert_eq!(workspace_label(&link), label);
    let account = ottto_core::session_launch::launch_user().unwrap().home;
    let link = links.join(account.file_name().unwrap());
    std::os::unix::fs::symlink(&account, &link).unwrap();
    assert_eq!(workspace_label(&link), label);
    for folder in [&repo, &inside] {
        let found = resolve_repository_identity(folder, true);
        assert_eq!(
            (&found.repository_label, &found.repository_hash),
            (&label, &hash)
        );
        // A name saved with this repository, and one saved with another.
        let mut saved = found;
        saved.repository_label = Some("alex".to_string());
        assert_eq!(saved.clone().with_home_label().repository_label, label);
        saved.repository_hash = Some("f".repeat(64));
        assert_eq!(saved.clone().with_home_label(), saved);
    }
    // Also when the repository is no longer there.
    fs::remove_dir_all(&git).unwrap();
    let saved = Some("alex".to_string());
    assert_eq!(owner_names::saved_name(saved, hash.as_deref()), label);
    // A link with the owner's name that leads nowhere has none.
    let gone = links.join("gone").join(account.file_name().unwrap());
    assert_eq!(workspace_label(&gone), None);
}

#[test]
fn repository_identity_groups_root_and_subdir_without_raw_paths() {
    let repo = init_git_repo("repo-identity-root");
    let subdir = repo.join("backend");
    fs::create_dir_all(&subdir).unwrap();

    let root_identity = resolve_repository_identity(&repo, true);
    let subdir_identity = resolve_repository_identity(&subdir, true);

    assert_eq!(
        root_identity.repository_hash,
        subdir_identity.repository_hash
    );
    assert_eq!(root_identity.repository_hash.as_ref().unwrap().len(), 64);
    assert_eq!(
        root_identity.repository_label.as_deref(),
        repo.file_name().and_then(|name| name.to_str())
    );
    assert_eq!(
        root_identity.repository_label_source.as_deref(),
        Some("git_root")
    );
    assert_eq!(
        root_identity.repository_identity_source.as_deref(),
        Some("git_common_dir")
    );
    assert_eq!(
        root_identity.workspace_kind.as_deref(),
        Some("repository_root")
    );
    assert_eq!(
        subdir_identity.workspace_kind.as_deref(),
        Some("repository_subdir")
    );
    let encoded = serde_json::to_string(&root_identity.repository_label).unwrap();
    assert!(!encoded.contains("/Users/"));
    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn repository_identity_withholds_labels_unless_a_hint_allows_them() {
    let repo = init_git_repo("repo-identity-hint-policy");
    let hint = |labels: bool| {
        crate::snapshot_client::decode_activity_hint(serde_json::json!({
            "source": "claude_code", "server_time": "2026-10-25T10:00:00Z",
            "record_count_15m": 0, "record_count_24h": 0,
            "local_usage_reconciliation_enabled": true, "backfill_window_days": 183,
            "workspace_labels_enabled": labels,
            "recommended_scan_after": "2026-10-25T10:05:00Z",
        }))
        .unwrap()
    };
    let identity = |hint: Option<&ActivityHintResponse>| {
        let policy = hint.map_or(SnapshotUploadPolicy::MOST_PRIVATE, |hint| {
            SnapshotUploadPolicy::from_hint(hint)
        });
        resolve_repository_identity(&repo, policy.workspace())
    };

    // Policy ON keeps today's labelled identity.
    let on = identity(Some(&hint(true)));
    assert_eq!(on, resolve_repository_identity(&repo, true));
    assert!(on.repository_label.is_some());
    // Policy OFF and a failed hint fetch both withhold the labels.
    let withheld = resolve_repository_identity(&repo, false);
    assert_eq!(identity(Some(&hint(false))), withheld);
    assert_eq!(identity(None), withheld);
    assert!(withheld.repository_label.is_none());
    assert!(withheld.repository_label_source.is_none());
    assert_eq!(withheld.repository_hash, on.repository_hash);
    let _ = fs::remove_dir_all(&repo);
}

/// [regress] An existing folder with a failed Git lookup is distinct from a missing cwd.
#[test]
fn repository_identity_marks_non_git_without_repository_hash() {
    let dir = temp_dir("repo-identity-non-git");

    let identity = resolve_repository_identity(&dir, true);

    assert!(identity.repository_hash.is_none());
    assert!(identity.repository_label.is_none());
    assert!(identity.repository_label_source.is_none());
    assert!(identity.repository_identity_source.is_none());
    assert_eq!(identity.workspace_kind.as_deref(), Some("non_git"));
    let missing = resolve_repository_identity(&dir.join("missing"), true);
    assert_eq!(missing.workspace_kind.as_deref(), Some("unknown"));
    fs::write(dir.join(".git"), "gitdir: missing-metadata\n").unwrap();
    let broken = resolve_repository_identity(&dir, true);
    assert_eq!(broken.workspace_kind.as_deref(), Some("non_git"));
    // Only Git's own exit 128 is non-Git evidence.
    for error in [GitOutputError::Exit(1), GitOutputError::Failed] {
        assert_eq!(unresolved_git_kind(&error), "unknown");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn repository_identity_groups_linked_worktree_to_common_repo() {
    let repo = init_git_repo("repo-identity-worktree");
    let worktree = temp_dir("repo-identity-worktree-linked");
    fs::remove_dir_all(&worktree).unwrap();
    let worktree_text = worktree.to_string_lossy().to_string();
    run_git(
        &repo,
        &["worktree", "add", "-b", "context-test", &worktree_text],
    );

    let root_identity = resolve_repository_identity(&repo, true);
    let worktree_identity = resolve_repository_identity(&worktree, true);

    assert_eq!(
        root_identity.repository_hash,
        worktree_identity.repository_hash
    );
    assert_eq!(
        worktree_identity.repository_identity_source.as_deref(),
        Some("git_worktree")
    );
    assert_eq!(
        worktree_identity.workspace_kind.as_deref(),
        Some("linked_worktree")
    );
    // The label must name the main checkout, not the throwaway worktree
    // directory the user happens to be working from.
    assert_eq!(
        worktree_identity.repository_label,
        root_identity.repository_label
    );
    let worktree_dir_name = worktree.file_name().unwrap().to_str().unwrap();
    assert_ne!(
        worktree_identity.repository_label.as_deref(),
        Some(worktree_dir_name)
    );
    let _ = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["worktree", "remove", "--force", &worktree_text])
        .status();
    let _ = fs::remove_dir_all(&repo);
}

/// Discovery before the projection: every recent file is parsed whole,
/// then deduplicated by repository and truncated to one cycle.
fn discover_all_files_oracle(home: &Path, now: SystemTime) -> Vec<WorkspaceCandidate> {
    let mut files = Vec::new();
    collect_recent_jsonl_files(
        &home.join(".claude").join("projects"),
        now,
        &mut files,
        &mut 0,
    );
    files.sort_by_key(|item| std::cmp::Reverse(item.1));
    let mut by_path: BTreeMap<String, WorkspaceCandidate> = BTreeMap::new();
    for (file, mtime) in files {
        for cwd in cwd_values_from_jsonl(&file) {
            let path = PathBuf::from(&cwd);
            if !path.is_dir() {
                continue;
            }
            by_path
                .entry(path.to_string_lossy().to_string())
                .and_modify(|candidate| {
                    if candidate.last_seen < mtime {
                        candidate.last_seen = mtime;
                    }
                })
                .or_insert(WorkspaceCandidate {
                    path,
                    last_seen: mtime,
                });
        }
    }
    let mut candidates: Vec<_> = by_path.into_values().collect();
    candidates.sort_by_key(|candidate| std::cmp::Reverse(candidate.last_seen));
    let mut by_scope: BTreeMap<String, WorkspaceCandidate> = BTreeMap::new();
    for candidate in candidates {
        let scope = resolve_repository_identity(&candidate.path, false)
            .repository_hash
            .unwrap_or_else(|| frozen_path_scope(&candidate.path));
        by_scope
            .entry(scope)
            .and_modify(|existing| {
                if existing.last_seen < candidate.last_seen {
                    *existing = candidate.clone();
                }
            })
            .or_insert(candidate);
    }
    let mut out: Vec<_> = by_scope.into_values().collect();
    out.sort_by_key(|candidate| std::cmp::Reverse(candidate.last_seen));
    out.truncate(MAX_WORKSPACES_PER_CYCLE);
    out
}

/// The path scope bytes as shipped before the projection: SHA-256 of the
/// lossy path text followed by one NUL byte, lowercase hex.
fn frozen_path_scope(path: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(path.to_string_lossy().as_bytes());
    hasher.update([0u8]);
    format!("{:x}", hasher.finalize())
}

/// Writes one transcript per entry, naming its cwds, with the given age.
fn write_discovery_transcripts(home: &Path, now: SystemTime, files: &[(u64, Vec<&Path>)]) {
    let project = home.join(".claude").join("projects").join("-early-stop");
    fs::create_dir_all(&project).unwrap();
    for (index, (age_secs, cwds)) in files.iter().enumerate() {
        let path = project.join(format!("session-{index:03}.jsonl"));
        let text: String = cwds
            .iter()
            .map(|cwd| format!("{}\n", json!({"type": "user", "cwd": cwd})))
            .collect();
        fs::write(&path, text).unwrap();
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(now - Duration::from_secs(*age_secs))
            .unwrap();
    }
}

/// Feeds each transcript's lines to one pass observer, as a Full read of
/// snapshot sync delivers them.
fn project_transcripts(projection: &Arc<CwdProjection>, files: &[(PathBuf, SystemTime)]) {
    let mut observer = projection.observer();
    for (path, mtime) in files {
        let view = claude_view(path, *mtime, DeliveryMode::Full);
        assert_eq!(observer.begin(&view), Want::Lines);
        for line in fs::read_to_string(path).unwrap().lines() {
            let value = serde_json::from_str::<Value>(line).ok();
            observer.line(
                &view,
                &PhysicalLine {
                    end: 0,
                    value: value.as_ref(),
                },
            );
        }
        observer.end(&view, &DeliveryEnd::Complete);
    }
}

fn claude_view(path: &Path, mtime: SystemTime, mode: DeliveryMode) -> FileView {
    let (object, _) = FileObject::of(&File::open(path).unwrap()).unwrap();
    FileView {
        source: SnapshotSource::ClaudeCode,
        root: Some(0),
        start: 0,
        object,
        mtime: Some(mtime),
        mode,
    }
}

fn discover_with_counts(home: &Path, now: SystemTime) -> (Vec<WorkspaceCandidate>, usize) {
    let mut files = Vec::new();
    collect_recent_jsonl_files(
        &home.join(".claude").join("projects"),
        now,
        &mut files,
        &mut 0,
    );
    let projection = Arc::new(CwdProjection::default());
    project_transcripts(&projection, &files);
    let mut path_scopes = 0;
    let cwds = projection.recent_cwds(now, |_| true);
    let mut found = discover_workspaces(cwds, &mut path_scopes, repository_scope);
    found.truncate(MAX_WORKSPACES_PER_CYCLE);
    (found, path_scopes)
}

/// Regression: each source's first harvest waits for its own first
/// delivery. A Codex start that arrives first is harvested alone and keeps
/// its cadence while Claude is pending; Claude's later delivery is harvested
/// alone, once, then both follow the 6 h cadence.
#[test]
fn startup_harvest_waits_for_first_delivery_then_keeps_cadence() {
    let home = temp_dir("startup-wake");
    let now = SystemTime::now();
    let dir = home.join("work").join("repo");
    let codex_dir = home.join("codex");
    fs::create_dir_all(&dir).unwrap();
    fs::create_dir_all(&codex_dir).unwrap();
    write_discovery_transcripts(&home, now, &[(60, vec![dir.as_path()])]);
    let mut files = Vec::new();
    let projects = home.join(".claude").join("projects");
    collect_recent_jsonl_files(&projects, now, &mut files, &mut 0);
    let projection = Arc::new(CwdProjection::default());
    let codex = crate::codex_prelude_footprint::CodexPreludeFeed::new(projection.inputs());
    let codex = Arc::new(codex);
    // Each harvest records, per harvested source, how much it could see.
    let cycle = |mut schedule: ContextSchedule| {
        let (projection, codex) = (Arc::clone(&projection), Arc::clone(&codex));
        std::thread::spawn(move || {
            let mut seen = Vec::new();
            context_cycle(
                &projection.1,
                &mut schedule,
                &mut |[claude_on, codex_on]: [bool; 2]| {
                    seen.push([
                        claude_on
                            .then(|| projection.recent_cwds(SystemTime::now(), |_| true).len()),
                        codex_on.then(|| codex.done_for_test().len()),
                    ]);
                    Ok(ContextHarvestOutcome::default())
                },
            );
            (seen, schedule)
        })
    };
    let six_hours = |schedule: &ContextSchedule| {
        let due = schedule.due.unwrap();
        let left = due.saturating_duration_since(Instant::now());
        left > CONTEXT_FOOTPRINT_INTERVAL - Duration::from_secs(60)
            && left <= CONTEXT_FOOTPRINT_INTERVAL
    };

    // Codex delivers first: only Codex is harvested.
    let waiting = cycle(ContextSchedule::default());
    crate::codex_prelude_footprint::tests::deliver_fresh_start(&codex, &codex_dir);
    let (seen, mut schedule) = waiting.join().unwrap();
    assert_eq!(seen, [[None, Some(1)]]);
    assert_eq!(schedule.harvested, [false, true]);
    assert!(six_hours(&schedule));
    // A pending Claude does not hold Codex's cadence.
    schedule.due = Some(Instant::now());
    let (seen, schedule) = cycle(schedule).join().unwrap();
    assert_eq!(seen, [[None, Some(1)]]);
    assert!(six_hours(&schedule));
    // Claude's first delivery: Claude alone, once; the next cadence is 6 h out.
    let waiting = cycle(schedule);
    project_transcripts(&projection, &files);
    let (seen, mut schedule) = waiting.join().unwrap();
    assert_eq!(seen, [[Some(1), None]]);
    assert_eq!(schedule.harvested, [true, true]);
    assert!(six_hours(&schedule));
    // Then the 6 h cadence harvests both.
    schedule.due = Some(Instant::now());
    let (seen, schedule) = cycle(schedule).join().unwrap();
    assert_eq!(seen, [[Some(1), Some(1)]]);
    assert!(six_hours(&schedule));
    fs::remove_dir_all(home).unwrap();
}

#[test]
fn projected_discovery_matches_reading_every_file() {
    let home = temp_dir("early-stop");
    let now = SystemTime::now();
    let dirs: Vec<PathBuf> = (0..15)
        .map(|index| {
            let dir = home.join("work").join(format!("dir-{index:02}"));
            fs::create_dir_all(&dir).unwrap();
            dir
        })
        .collect();
    let missing = home.join("work").join("missing");
    let mut files: Vec<(u64, Vec<&Path>)> = dirs
        .iter()
        .enumerate()
        .map(|(index, dir)| (60 * (index as u64 + 1), vec![dir.as_path()]))
        .collect();
    // A cwd that no longer exists is not a workspace.
    files[0].1.insert(0, missing.as_path());
    // The oldest file also names a newer workspace; it cannot move it.
    files[14].1.push(dirs[0].as_path());
    write_discovery_transcripts(&home, now, &files);

    let (found, path_scopes) = discover_with_counts(&home, now);

    assert_eq!(found, discover_all_files_oracle(&home, now));
    assert_eq!(
        found.iter().map(|c| c.path.clone()).collect::<Vec<_>>(),
        dirs[..MAX_WORKSPACES_PER_CYCLE].to_vec()
    );
    assert_eq!(path_scopes, 15);
    fs::remove_dir_all(home).unwrap();
}

#[test]
fn discovery_counts_repository_scopes_not_directories() {
    let repo = init_git_repo("early-stop-scopes");
    let now = SystemTime::now();
    let mut subdirs: Vec<PathBuf> = (0..11)
        .map(|index| {
            let dir = repo.join(format!("pkg-{index:02}"));
            fs::create_dir_all(&dir).unwrap();
            dir
        })
        .collect();
    // A linked worktree is the same repository scope as its main checkout.
    let worktree = temp_dir("early-stop-scopes-worktree");
    fs::remove_dir_all(&worktree).unwrap();
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "early-stop",
            worktree.to_string_lossy().as_ref(),
        ],
    );
    subdirs.push(worktree.clone());
    let others: Vec<PathBuf> = (0..13)
        .map(|index| {
            let dir = repo.join("..").join(format!(
                "{}-plain-{index:02}",
                repo.file_name().unwrap().to_string_lossy()
            ));
            fs::create_dir_all(&dir).unwrap();
            fs::canonicalize(dir).unwrap()
        })
        .collect();
    let home = temp_dir("early-stop-scopes-home");
    // Twelve newest files name twelve directories of one repository: one
    // scope, so the plain directories fill the cycle.
    let mut files: Vec<(u64, Vec<&Path>)> = subdirs
        .iter()
        .enumerate()
        .map(|(index, dir)| (60 * (index as u64 + 1), vec![dir.as_path()]))
        .collect();
    for (index, dir) in others.iter().enumerate() {
        files.push((6_000 + 60 * index as u64, vec![dir.as_path()]));
    }
    // An old file names the repository root: the newest subdirectory
    // still represents the repository.
    files.push((90_000, vec![repo.as_path()]));
    write_discovery_transcripts(&home, now, &files);

    let (found, path_scopes) = discover_with_counts(&home, now);

    assert_eq!(found, discover_all_files_oracle(&home, now));
    assert_eq!(found[0].path, subdirs[0]);
    assert_eq!(found.len(), MAX_WORKSPACES_PER_CYCLE);
    assert_eq!(path_scopes, 13);
    for dir in others {
        let _ = fs::remove_dir_all(dir);
    }
    let _ = fs::remove_dir_all(&worktree);
    let _ = fs::remove_dir_all(&repo);
    let _ = fs::remove_dir_all(&home);
}

fn deliver(observer: &mut CwdObserver, view: &FileView, lines: &[Value], end: DeliveryEnd) {
    let want = observer.begin(view);
    if want == Want::Lines {
        for value in lines {
            observer.line(
                view,
                &PhysicalLine {
                    end: 0,
                    value: Some(value),
                },
            );
        }
        observer.line(
            view,
            &PhysicalLine {
                end: 0,
                value: None,
            },
        );
    }
    observer.end(view, &end);
}

fn projected(projection: &CwdProjection, view: &FileView) -> Option<Vec<String>> {
    let projection = projection.lock();
    let file = projection.files.get(&view.object)?;
    Some(file.cwds.iter().map(|(cwd, _)| cwd.clone()).collect())
}

#[test]
fn observer_full_replaces_tail_adds_in_last_occurrence_order() {
    let root = temp_dir("cwd-observer-modes");
    let path = root.join("session.jsonl");
    fs::write(&path, "").unwrap();
    let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
    let projection = Arc::new(CwdProjection::default());
    let full = claude_view(&path, at, DeliveryMode::Full);
    let tail = FileView {
        mode: DeliveryMode::Tail,
        ..full
    };
    // Field precedence as footprint's reader had it; repeats move to the end.
    let lines = [
        json!({"cwd": "/a"}),
        json!({"payload": {"cwd": "/b"}}),
        json!({"turn_context": {"payload": {"cwd": "/c"}}}),
        json!({"cwd": "/a", "payload": {"cwd": "/ignored"}}),
        json!({"cwd": 17}),
    ];
    deliver(
        &mut projection.observer(),
        &full,
        &lines,
        DeliveryEnd::Complete,
    );
    assert_eq!(projected(&projection, &full).unwrap(), ["/b", "/c", "/a"]);

    let more: Vec<Value> = (0..7).map(|i| json!({"cwd": format!("/t{i}")})).collect();
    deliver(
        &mut projection.observer(),
        &tail,
        &more,
        DeliveryEnd::Complete,
    );
    let mut expected = vec!["/a".to_string()];
    expected.extend((0..7).map(|i| format!("/t{i}")));
    assert_eq!(projected(&projection, &full).unwrap(), expected);

    let unchanged = FileView {
        mode: DeliveryMode::Unchanged,
        ..full
    };
    deliver(
        &mut projection.observer(),
        &unchanged,
        &[],
        DeliveryEnd::Complete,
    );
    assert_eq!(projected(&projection, &full).unwrap(), expected);

    deliver(
        &mut projection.observer(),
        &full,
        &[json!({"cwd": "/z"})],
        DeliveryEnd::Complete,
    );
    assert_eq!(projected(&projection, &full).unwrap(), ["/z"]);
    assert_eq!(projection.lock().passes, 4);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn observer_drops_long_cwds_skips_other_sources_and_counts_incomplete() {
    let root = temp_dir("cwd-observer-limits");
    let path = root.join("session.jsonl");
    fs::write(&path, "").unwrap();
    let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
    let projection = Arc::new(CwdProjection::default());
    let view = claude_view(&path, at, DeliveryMode::Full);
    let long = format!("/{}", "x".repeat(OBSERVED_CWD_MAX_BYTES));
    let at_cap = format!("/{}", "y".repeat(OBSERVED_CWD_MAX_BYTES - 1));
    deliver(
        &mut projection.observer(),
        &view,
        &[json!({"cwd": long}), json!({"cwd": at_cap})],
        DeliveryEnd::Incomplete,
    );
    assert_eq!(projected(&projection, &view).unwrap(), [at_cap]);
    let state = projection.lock();
    assert_eq!((state.cwd_dropped, state.incomplete_files), (1, 1));
    drop(state);

    // A file under a stopped folder's root adds no cwd and no count.
    let before = projected(&projection, &view);
    let mut observer = projection.observer().skipping(vec![0]);
    assert_eq!(observer.begin(&view), Want::Skip);
    observer.end(&view, &DeliveryEnd::Incomplete);
    assert_eq!(projected(&projection, &view), before);
    assert_eq!(projection.lock().incomplete_files, 1);

    let codex = FileView {
        source: SnapshotSource::Codex,
        ..view
    };
    let mut observer = projection.observer();
    assert_eq!(observer.begin(&codex), Want::Skip);
    observer.end(&codex, &DeliveryEnd::Incomplete);
    assert_eq!(projection.lock().incomplete_files, 1);

    // A Tail of a file this process never projected missed its prefix.
    let tail = root.join("tail.jsonl");
    fs::write(&tail, "").unwrap();
    let tail = claude_view(&tail, at, DeliveryMode::Tail);
    deliver(
        &mut projection.observer(),
        &tail,
        &[json!({"cwd": "/short"})],
        DeliveryEnd::Complete,
    );
    assert_eq!(projection.lock().incomplete_files, 2);
    // Short cwds are charged their slots and capacity, not only text.
    let state = projection.lock();
    let entry = &state.files[&tail.object];
    assert!(projected_bytes(entry) >= PROJECTED_FILE_BYTES + std::mem::size_of::<String>() + 6);
    drop(state);

    // A file whose read named no cwd is still remembered, so its later
    // Unchanged reads are no missed prefix.
    let empty = root.join("empty.jsonl");
    fs::write(&empty, "").unwrap();
    let empty = claude_view(&empty, at, DeliveryMode::Full);
    deliver(
        &mut projection.observer(),
        &empty,
        &[json!({})],
        DeliveryEnd::Complete,
    );
    assert_eq!(
        projected(&projection, &empty).unwrap(),
        Vec::<String>::new()
    );
    let unchanged = FileView {
        mode: DeliveryMode::Unchanged,
        ..empty
    };
    deliver(
        &mut projection.observer(),
        &unchanged,
        &[],
        DeliveryEnd::Complete,
    );
    assert_eq!(projection.lock().incomplete_files, 2);

    // An Unchanged read of a file this process never saw (a durable
    // restore after restart) missed its lines: counted once.
    let restored = root.join("restored.jsonl");
    fs::write(&restored, "").unwrap();
    let restored = claude_view(&restored, at, DeliveryMode::Unchanged);
    for _ in 0..2 {
        deliver(
            &mut projection.observer(),
            &restored,
            &[],
            DeliveryEnd::Complete,
        );
    }
    assert_eq!(projection.lock().incomplete_files, 3);
    assert_eq!(
        projected(&projection, &restored).unwrap(),
        Vec::<String>::new()
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn projection_rebuilds_its_map_after_evictions_and_pruning() {
    // The per-file charge covers a map of twice its files plus eight only
    // while one slot (entry and control byte at 7/8 load) is under 128 bytes.
    const _: () = assert!((std::mem::size_of::<(FileObject, ProjectedFile)>() + 1) * 8 / 7 < 128);
    let within_charge = |state: &Projection| {
        state.files.capacity() <= state.table_slots
            && state.table_slots <= 2 * state.files.len() + 8
            && state.bytes <= PROJECTION_MAX_BYTES
    };
    let root = temp_dir("cwd-projection-churn");
    let start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    let projection = Arc::new(CwdProjection::default());
    let mut observer = projection.observer();
    let short = [json!({"cwd": "/s"})];
    for index in 0..2_000 {
        let path = root.join(format!("short-{index:04}.jsonl"));
        fs::write(&path, "").unwrap();
        let view = claude_view(&path, start, DeliveryMode::Full);
        deliver(&mut observer, &view, &short, DeliveryEnd::Complete);
        assert!(within_charge(&projection.lock()));
    }
    assert_eq!(projection.lock().files.len(), 2_000);

    // Newer large files evict the short ones, whose tombstones lower the
    // reported capacity; the table's slots stay bounded throughout.
    let large: Vec<Value> = (0..OBSERVED_CWDS_PER_FILE)
        .map(|i| json!({"cwd": format!("/{i}{}", "c".repeat(OBSERVED_CWD_MAX_BYTES - 2))}))
        .collect();
    for index in 0..130u64 {
        let path = root.join(format!("large-{index:03}.jsonl"));
        fs::write(&path, "").unwrap();
        let view = claude_view(
            &path,
            start + Duration::from_secs(index + 1),
            DeliveryMode::Full,
        );
        deliver(&mut observer, &view, &large, DeliveryEnd::Complete);
        assert!(within_charge(&projection.lock()));
    }
    let state = projection.lock();
    assert_eq!((state.files.len(), state.evicted_files), (126, 2_004));
    drop(state);

    // A cycle that forgets every file releases the table.
    let later = start + RECENT_WORKSPACE_WINDOW * 2;
    assert!(projection.recent_cwds(later, |_| true).is_empty());
    let state = projection.lock();
    assert_eq!(
        (state.bytes, state.table_slots, state.files.capacity()),
        (0, 0, 0)
    );
    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn source_disabled_refusal_is_not_a_receipt() {
    let support = temp_dir("footprint-source-disabled");
    let (client, server) = crate::snapshot_client::config_upload_backend(
        r#"{"accepted":false,"reason":"source_disabled"}"#,
    );
    let mut request = sample_request();
    let error = upload_if_changed(
        &client,
        &|| Ok("synthetic-relay".to_string()),
        &|| true,
        &support,
        "synthetic-destination",
        &mut request,
        FootprintRules {
            policy: Default::default(),
            names_withheld: false,
            codex_skill_list: false,
        },
    )
    .unwrap_err();
    assert!(server
        .join()
        .unwrap()
        .starts_with("POST /api/v1/context-footprint/snapshot "));
    assert!(error.is::<crate::snapshot_client::UploadRefused>());
    assert!(!cache_path(&support, &request.workspace_hash).exists());

    let (client, server) = crate::snapshot_client::config_upload_backend(
        r#"{"accepted":false,"reason":"source_disabled"}"#,
    );
    request.agent_source = "codex".to_string();
    let error = crate::codex_prelude_footprint::upload_if_changed(
        &client,
        "synthetic-relay",
        &support,
        "synthetic-destination",
        &mut request,
        FootprintRules {
            policy: Default::default(),
            names_withheld: false,
            codex_skill_list: false,
        },
        Some(1),
    )
    .unwrap_err();
    server.join().unwrap();
    assert!(error.is::<crate::snapshot_client::UploadRefused>());
    assert!(!support
        .join(crate::codex_prelude_footprint::STATE_DIR)
        .join(format!("{}.json", request.workspace_hash))
        .exists());
    fs::remove_dir_all(support).unwrap();
}

fn sample_request() -> ContextFootprintIngestRequest {
    ContextFootprintIngestRequest {
        agent_source: "claude-code".to_string(),
        machine_id: "machine-a".to_string(),
        workspace_hash: "workspace-a".to_string(),
        workspace_label: Some("example-repo".to_string()),
        workspace_label_source: Some("directory_name".to_string()),
        repository_hash: Some("repo-a".to_string()),
        repository_label: Some("example-repo".to_string()),
        repository_label_source: Some("git_root".to_string()),
        repository_identity_source: Some("git_common_dir".to_string()),
        workspace_kind: Some("repository_root".to_string()),
        config_hash: "config-a".to_string(),
        captured_at: "2026-07-05T00:00:00Z".to_string(),
        collector_version: "0.1.69".to_string(),
        counter_source: "claude_code_context_v1".to_string(),
        model: "claude".to_string(),
        used_tokens: 10,
        context_window_tokens: 100,
        pct_context: 10.0,
        free_space_tokens: Some(90),
        categories: vec![ContextFootprintCategoryInput {
            name: "Free space".to_string(),
            tokens: 90,
            pct: 90.0,
            loading_mode: "unknown".to_string(),
        }],
        memory_files: Vec::new(),
        skills: Vec::new(),
        custom_agents: Vec::new(),
        mcp_tools: Vec::new(),
        instruction_inventory: None,
        codex_login: None,
        codex_skill_list: None,
        names_withheld: None,
    }
}

#[test]
fn request_upload_cache_hash_tracks_repository_identity_and_label_policy() {
    let base = sample_request();
    let mut legacy_shape = base.clone();
    legacy_shape.repository_hash = None;
    legacy_shape.repository_label = None;
    legacy_shape.repository_label_source = None;
    legacy_shape.repository_identity_source = None;
    legacy_shape.workspace_kind = None;
    let mut labels_disabled = base.clone();
    labels_disabled.workspace_label = None;
    labels_disabled.workspace_label_source = None;
    labels_disabled.repository_label = None;
    labels_disabled.repository_label_source = None;

    let base_hash = request_content_hash_for_request(&base).unwrap();
    assert_eq!(base_hash.len(), 64);
    assert_ne!(
        base_hash,
        request_content_hash_for_request(&legacy_shape).unwrap()
    );
    assert_ne!(
        base_hash,
        request_content_hash_for_request(&labels_disabled).unwrap()
    );
}

#[test]
fn instruction_inventory_rides_upload_digest_only_when_present() {
    let without = sample_request();
    // Without a block the digest is the previous algorithm's, unchanged.
    let previous = serde_json::to_vec(&json!({
        "cache_schema": "context_footprint_request_v3",
        "agent_source": &without.agent_source,
        "machine_id": &without.machine_id,
        "workspace_hash": &without.workspace_hash,
        "workspace_label": &without.workspace_label,
        "workspace_label_source": &without.workspace_label_source,
        "repository_hash": &without.repository_hash,
        "repository_label": &without.repository_label,
        "repository_label_source": &without.repository_label_source,
        "repository_identity_source": &without.repository_identity_source,
        "workspace_kind": &without.workspace_kind,
        "config_hash": &without.config_hash,
        "collector_version": &without.collector_version,
        "counter_source": &without.counter_source,
        "model": &without.model,
        "used_tokens": without.used_tokens,
        "context_window_tokens": without.context_window_tokens,
        "pct_context": without.pct_context,
        "free_space_tokens": without.free_space_tokens,
        "categories": &without.categories,
        "memory_files": &without.memory_files,
        "skills": &without.skills,
        "custom_agents": &without.custom_agents,
        "mcp_tools": &without.mcp_tools,
    }))
    .unwrap();
    assert_eq!(
        request_content_hash_for_request(&without).unwrap(),
        sha256_bytes(&previous)
    );
    let encoded = serde_json::to_value(&without).unwrap();
    assert!(encoded.get("instruction_inventory").is_none());
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../fixtures/context-footprint/instruction-inventory-v1.json"
    ))
    .unwrap();
    let inventory: InstructionInventory = serde_json::from_value(
        fixture["variants"]["default_mode"]["instruction_inventory"].clone(),
    )
    .unwrap();
    let mut with = without.clone();
    with.instruction_inventory = Some(inventory.clone());
    assert_eq!(
        serde_json::to_value(&with).unwrap()["instruction_inventory"],
        fixture["variants"]["default_mode"]["instruction_inventory"]
    );
    let mut resized = with.clone();
    resized
        .instruction_inventory
        .as_mut()
        .unwrap()
        .files
        .entries[3]
        .file_bytes += 1;
    let hashes = [&without, &with, &resized]
        .map(|request| request_content_hash_for_request(request).unwrap());
    assert_ne!(hashes[0], hashes[1]);
    assert_ne!(hashes[1], hashes[2]);
    // Identical captures keep one digest; each state change uploads once.
    assert_eq!(hashes[1], request_content_hash_for_request(&with).unwrap());
    let mut withheld = without.clone();
    withheld.instruction_inventory = Some(
        serde_json::from_value(fixture["variants"]["labels_off"]["instruction_inventory"].clone())
            .unwrap(),
    );
    let withheld_hash = request_content_hash_for_request(&withheld).unwrap();
    assert_eq!(
        withheld_hash,
        request_content_hash_for_request(&withheld).unwrap()
    );
    assert!(!hashes.contains(&withheld_hash));
}

#[test]
fn instruction_paths_need_an_explicit_labels_on_hint() {
    let hint = |extra: &str| {
        crate::snapshot_client::decode_activity_hint(
                serde_json::from_str(&format!(
                    r#"{{"source":"claude_code","server_time":"2026-10-22T10:00:00Z","last_data_at":null,
                    "record_count_15m":0,"record_count_24h":0,"local_usage_reconciliation_enabled":true,
                    "backfill_window_days":183,"recommended_scan_after":"2026-10-22T10:05:00Z"{extra}}}"#
                ))
                .unwrap(),
            )
            .unwrap()
    };
    let omitted = hint("");
    // Labels keep their legacy default; the inventory does not.
    assert!(omitted.workspace_labels_enabled);
    assert_eq!(inventory_paths(Some(&omitted)), None);
    assert_eq!(
        inventory_paths(Some(&hint(r#","workspace_labels_enabled":false"#))),
        Some(InventoryPaths::Withhold)
    );
    assert_eq!(
        inventory_paths(Some(&hint(r#","workspace_labels_enabled":true"#))),
        Some(InventoryPaths::Collect)
    );
    assert_eq!(inventory_paths(None), None);
}

#[test]
fn capped_git_output_drains_large_output_and_refuses_over_cap() {
    let repo = init_git_repo("git-capped");
    let blob = repo.join("blob");
    fs::write(&blob, "x".repeat(300_000)).unwrap();
    let output = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["hash-object", "-w", "blob"])
        .output()
        .unwrap();
    let id = String::from_utf8(output.stdout).unwrap().trim().to_string();
    let args = ["cat-file", "-p", id.as_str()];
    assert_eq!(
        git_stdout_capped(&repo, &args, GIT_STDOUT_MAX_BYTES)
            .unwrap()
            .len(),
        300_000
    );
    assert_eq!(
        git_stdout_capped(&repo, &args, 100_000),
        Err(GitOutputError::TooLarge)
    );
    assert_eq!(
        git_stdout_capped(&repo, &["cat-file", "-p", "missing"], 1024),
        Err(GitOutputError::Exit(128))
    );
    // The timed-out git is killed and reaped; its sleeping alias child cannot hold the caller.
    let alias = "alias.slow=!echo $$ $PPID >slow.pids; exec sleep 30";
    let started = Instant::now();
    let slow = git_stdout_capped(&repo, &["-c", alias, "slow"], 1024);
    assert_eq!(slow, Err(GitOutputError::TimedOut));
    assert!(started.elapsed() < Duration::from_secs(15)); // a waiting caller takes 30 s
    let pids = fs::read_to_string(repo.join("slow.pids")).unwrap();
    let (descendant, git) = pids.trim().split_once(' ').unwrap();
    let probe = Command::new("kill").args(["-0", git]).output();
    let _ = Command::new("kill").arg(descendant).output();
    assert!(!probe.unwrap().status.success(), "git {git} reaped");
    // Non-ASCII output keeps the 4,096-character (not byte) result.
    fs::write(repo.join("wide"), "\u{e9}".repeat(5000)).unwrap();
    let output = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["hash-object", "-w", "wide"])
        .output()
        .unwrap();
    let wide = String::from_utf8(output.stdout).unwrap().trim().to_string();
    assert_eq!(
        git_stdout(&repo, &["cat-file", "-p", wide.as_str()]),
        Some("\u{e9}".repeat(4096))
    );
    fs::remove_dir_all(repo).unwrap();
}

#[test]
fn git_probes_turn_off_the_folders_fsmonitor() {
    let injected = ["GIT_CONFIG_KEY_7", "GIT_CONFIG_VALUE_7"];
    let command = git_command(
        Path::new("/repo"),
        &["ls-files", "-z"],
        injected.map(std::ffi::OsString::from),
    )
    .unwrap();
    let argv: Vec<&std::ffi::OsStr> = command.get_args().collect();
    assert_eq!(
        argv,
        [
            "-c",
            "core.fsmonitor=",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "protocol.allow=never",
            "-c",
            "credential.helper=",
            "-c",
            "fetch.bundleURI=",
            "-C",
            "/repo",
            "ls-files",
            "-z"
        ]
    );
    let envs: BTreeMap<_, _> = command.get_envs().collect();
    let os = std::ffi::OsStr::new;
    let set: BTreeMap<_, _> = envs
        .iter()
        .filter_map(|(name, value)| Some((*name, (*value)?)))
        .collect();
    assert_eq!(set.len(), 4);
    assert_eq!(set[os("GIT_NO_LAZY_FETCH")], os("1"));
    assert_eq!(set[os("GIT_TERMINAL_PROMPT")], os("0"));
    assert_eq!(set[os("GIT_ASKPASS")], os(""));
    let protocol = set[os("GIT_ALLOW_PROTOCOL")].to_str().unwrap();
    assert_eq!(protocol.len(), 32);
    assert!(protocol.bytes().all(|byte| byte.is_ascii_hexdigit()));
    // Config the daemon's environment would inject is never passed on.
    for name in GIT_CONFIG_ENV.into_iter().chain(injected) {
        assert_eq!(envs.get(os(name)), Some(&None), "{name}");
    }

    // A folder whose own config names an fsmonitor command: plain git runs
    // it while reading the index; the daemon's probe does not. The fixture's
    // git ignores host config; the hook is named relative to the worktree
    // and names its marker from its own path, so no temp path reaches a shell.
    let repo = temp_dir("git-fsmonitor");
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "git {args:?} failed");
    };
    git(&["init", "-q"]);
    fs::write(repo.join("README.md"), "test\n").unwrap();
    git(&["add", "README.md"]);
    let hook = repo.join("fsmonitor-hook");
    let marker = repo.join("fsmonitor-hook.ran");
    test_scratch::write_executable(&hook, b"#!/bin/sh\ntouch \"$0.ran\"\n", 0o755);
    git(&["config", "core.fsmonitor", "./fsmonitor-hook"]);
    git(&["ls-files", "-z"]);
    assert!(
        marker.exists(),
        "plain git ls-files runs the folder's fsmonitor"
    );
    fs::remove_file(&marker).unwrap();

    let listed = git_stdout_capped(&repo, &["ls-files", "-z"], GIT_STDOUT_MAX_BYTES).unwrap();
    assert_eq!(listed, b"README.md\0");
    assert_eq!(
        git_stdout(&repo, &["rev-parse", "--is-inside-work-tree"]).as_deref(),
        Some("true")
    );
    assert!(!marker.exists(), "the probe never runs the fsmonitor");
    fs::remove_dir_all(repo).unwrap();
}

/// Use cat-file to request a missing object on the installed Git. Check the
/// transport marker both with normal probe settings and with lazy fetching
/// enabled to exercise the protocol restriction independently.
#[test]
fn git_probes_never_fetch_through_a_repository_configured_transport() {
    let repo = temp_dir("git-lazy-fetch");
    let git = |args: &[&str]| {
        Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_NO_LAZY_FETCH")
            .env_remove("GIT_ALLOW_PROTOCOL")
            .output()
            .unwrap()
    };
    assert!(git(&["init", "-q"]).status.success());
    for (key, value) in [
        ("core.repositoryformatversion", "1"),
        ("extensions.partialClone", "origin"),
        ("remote.origin.promisor", "true"),
        ("remote.origin.url", "ext::sh -c touch% lazy-fetch.ran"),
        ("protocol.ext.allow", "always"),
    ] {
        assert!(git(&["config", key, value]).status.success(), "{key}");
    }
    let missing = "1".repeat(40);
    let marker = repo.join("lazy-fetch.ran");
    assert!(!git(&["cat-file", "-p", &missing]).status.success());
    assert!(marker.exists(), "plain git fetches through the transport");
    fs::remove_file(&marker).unwrap();

    let probe = git_stdout_capped(&repo, &["cat-file", "-p", &missing], 1024);
    assert!(matches!(probe, Err(GitOutputError::Exit(_))), "{probe:?}");
    assert!(!marker.exists(), "the probe did not run the transport");
    let names = std::env::vars_os().map(|(name, _)| name);
    let output = git_command(&repo, &["cat-file", "-p", &missing], names)
        .unwrap()
        .env("GIT_NO_LAZY_FETCH", "0")
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("transport 'ext' not allowed"), "{stderr}");
    assert!(!marker.exists());
    fs::remove_dir_all(repo).unwrap();
}

/// A git call is bounded by its caller's deadline: none starts after it, and
/// a running one is stopped at it rather than at the default timeout.
#[test]
fn git_output_stops_at_the_callers_deadline() {
    let repo = init_git_repo("git-deadline");
    let started = Instant::now();
    assert_eq!(
        git_stdout_capped_until(&repo, &["rev-parse", "HEAD"], 1024, started),
        Err(GitOutputError::TimedOut)
    );
    let alias = "alias.slow=!exec sleep 5";
    let deadline = Instant::now() + Duration::from_millis(300);
    assert_eq!(
        git_stdout_capped_until(&repo, &["-c", alias, "slow"], 1024, deadline),
        Err(GitOutputError::TimedOut)
    );
    assert!(started.elapsed() < GIT_COMMAND_TIMEOUT);
    fs::remove_dir_all(repo).unwrap();
}

/// Every git process the daemon starts goes through `git_command`: no other
/// production source spawns git.
#[test]
fn every_daemon_git_process_is_built_by_git_command() {
    fn production_sources(dir: &Path, out: &mut Vec<(PathBuf, String)>) {
        for entry in fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if path.is_dir() {
                if name != "tests" {
                    production_sources(&path, out);
                }
            } else if name.ends_with(".rs")
                && name != "tests.rs"
                && !name.ends_with("_tests.rs")
                && !name.starts_with("tests_")
                && !name.starts_with("test_")
            {
                let text = fs::read_to_string(&path).unwrap();
                // An inline test module ends the production part of a file.
                let end = text.find("\nmod tests {").unwrap_or(text.len());
                out.push((path, text[..end].to_string()));
            }
        }
    }
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    production_sources(&manifest.join("src"), &mut files);
    production_sources(&manifest.join("../ottto-core/src"), &mut files);
    assert!(files.len() > 100, "{}", files.len());
    // Built here so this file does not match its own search.
    let spawns = [
        format!("Command::new({:?})", "git"),
        format!("\"{}", "git-"),
        format!("{}\"", "/bin/git"),
    ];
    let found: Vec<String> = files
        .iter()
        .flat_map(|(path, text)| {
            spawns
                .iter()
                .filter(|needle| text.contains(needle.as_str()))
                .map(move |needle| format!("{}: {needle}", path.display()))
        })
        .collect();
    let builder = manifest.join("src/context_footprint.rs");
    assert_eq!(found, [format!("{}: {}", builder.display(), spawns[0])]);
    let text = &files.iter().find(|(path, _)| *path == builder).unwrap().1;
    assert_eq!(text.matches(&spawns[0]).count(), 1);
    let body = &text[text.find("fn git_command(").unwrap()..];
    let body = &body[..body.find("\n}\n").unwrap()];
    assert!(body.contains(&spawns[0]), "{body}");
}

/// With names on, no id is sent as a name. The rows as read keep two servers
/// apart, which the counts sent with names off need.
#[test]
fn a_footprint_names_no_server_by_id() {
    let row = |first: char| {
        let id = format!("{first}2345678-abcd-4234-8234-123456789abc");
        parse_mcp_tool_row(&[format!("mcp__{id}__read"), id, "12".into()]).unwrap()
    };
    let mut rows = [row('1'), row('2')];
    assert_ne!(rows[0].server, rows[1].server);
    name_connectors(&mut rows);
    for row in rows {
        assert_eq!(row.name, "mcp__other connector__read");
        assert_eq!((row.server.as_str(), row.tokens), ("other connector", 12));
    }
}

fn context_markdown_with_mcp_tools(count: usize) -> String {
    let mut markdown = String::from(
        "**Model:** claude\n**Tokens:** 10k / 200k (5%)\n\n### MCP Tools\n| Tool | Server | Tokens |\n|---|---|---:|\n",
    );
    for row in expected_mcp_rows(count) {
        markdown.push_str(&format!(
            "| {} | {} | {} |\n",
            row.name, row.server, row.tokens
        ));
    }
    markdown
}

fn expected_mcp_rows(count: usize) -> Vec<ContextFootprintMcpToolInput> {
    (0..count)
        .map(|index| {
            let server = format!("server_{:02}", index % 24);
            ContextFootprintMcpToolInput {
                name: format!("mcp__{server}__tool_{index:04}"),
                server,
                tokens: 120,
            }
        })
        .collect()
}

/// Uploads `request` and returns the request body that was sent.
fn upload_and_capture_body(request: &mut ContextFootprintIngestRequest, name: &str) -> Vec<u8> {
    let support = temp_dir(name);
    let (client, server) = crate::snapshot_client::config_upload_backend(r#"{"accepted":true}"#);
    let uploaded = upload_if_changed(
        &client,
        &|| Ok("synthetic-relay".to_string()),
        &|| true,
        &support,
        "synthetic-destination",
        request,
        FootprintRules {
            policy: Default::default(),
            names_withheld: false,
            codex_skill_list: false,
        },
    )
    .expect("upload");
    assert!(uploaded);
    let http = server.join().unwrap();
    fs::remove_dir_all(support).unwrap();
    let (_, body) = http.split_once("\r\n\r\n").expect("request body");
    body.as_bytes().to_vec()
}

#[test]
fn every_mcp_tool_row_is_parsed_and_sent() {
    // A real Claude Code /context listed 552 tools. Every row it prints is
    // parsed and sent, with no row limit (the parser kept only 500 before).
    for (count, name) in [
        (501, "footprint-mcp-501"),
        (552, "footprint-mcp-552"),
        (5_001, "footprint-mcp-5001"),
    ] {
        let expected = expected_mcp_rows(count);
        let parsed = parse_context_markdown(&context_markdown_with_mcp_tools(count))
            .expect("parse")
            .mcp_tools;
        assert_eq!(parsed, expected, "{count} rows");
        let mut request = sample_request();
        request.mcp_tools = parsed;
        let body = upload_and_capture_body(&mut request, name);
        assert_eq!(request.mcp_tools, expected);
        let sent: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(sent["mcp_tools"].as_array().unwrap().len(), count);
        assert_eq!(sent["mcp_tools"], serde_json::to_value(&expected).unwrap());
    }
}

#[test]
fn captures_of_at_most_500_mcp_rows_upload_unchanged() {
    for count in [0, 1, 499, 500] {
        let parsed = parse_context_markdown(&context_markdown_with_mcp_tools(count))
            .expect("parse")
            .mcp_tools;
        assert_eq!(parsed, expected_mcp_rows(count), "{count} rows");
        let mut request = sample_request();
        request.mcp_tools = parsed;
        let before = request.clone();
        let hash = request_content_hash_for_request(&request).unwrap();
        let expected = serde_json::to_vec(&serde_json::to_value(&request).unwrap()).unwrap();
        let body = upload_and_capture_body(&mut request, &format!("footprint-mcp-old-{count}"));
        assert_eq!(request, before);
        assert_eq!(body, expected);
        assert_eq!(request_content_hash_for_request(&request).unwrap(), hash);
    }
}

#[test]
fn codex_prelude_does_not_post_after_a_folder_change() {
    use crate::{snapshot_roots::confirmed, snapshots::SnapshotSource};
    let support = temp_dir("prelude-roster-change");
    let roster = confirmed::Scope::capture(&support, &support, SnapshotSource::Codex).unwrap();
    let mut request = sample_request();
    request.agent_source = "codex".to_owned();
    confirmed::tests::change_roster(&support, SnapshotSource::Codex);
    let client = crate::snapshot_client::SnapshotApiClient::new("http://127.0.0.1:9".to_owned());
    assert!(!crate::codex_prelude_footprint::upload_checked(
        &|| roster.current(),
        &client,
        "synthetic-relay",
        &support,
        "synthetic-destination",
        &mut request,
        FootprintRules {
            policy: Default::default(),
            names_withheld: false,
            codex_skill_list: false
        },
        Some(1)
    )
    .unwrap());
    fs::remove_dir_all(support).unwrap();
}

/// [behaviour] Existing skill labels identify the plugin. A synced directory
/// wins over installation, and missing metadata leaves the origin unknown.
#[test]
fn qualified_skill_origins_use_local_plugin_metadata() {
    let home = temp_dir("skill-origins");
    let plugins = home.join(".claude/plugins");
    fs::create_dir_all(plugins.join("synced/account/studio")).unwrap();
    fs::write(
        plugins.join("installed_plugins.json"),
        br#"{"plugins":{"studio@market":[{}],"local@market":[{}]}}"#,
    )
    .unwrap();
    let mut skills = [
        "studio:draw",
        "local:read",
        "unknown:test",
        "..:test",
        "other",
    ]
    .map(|name| {
        parse_named_item_row(&[name.into(), "source".into(), "42".into()], "skill").unwrap()
    });
    annotate_skill_origins(&mut skills, &home);
    let wire = serde_json::to_value(skills).unwrap();
    assert_eq!(wire[0]["source"], "source");
    assert_eq!(wire[0]["origin"], "claude_ai_synced");
    assert_eq!(wire[1]["origin"], "installed");
    for item in &wire.as_array().unwrap()[2..] {
        assert!(item.get("origin").is_none());
    }
    fs::remove_dir_all(home).unwrap();
}

mod account_switch;
#[cfg(unix)]
mod settings_unread;

mod key_shapes;
