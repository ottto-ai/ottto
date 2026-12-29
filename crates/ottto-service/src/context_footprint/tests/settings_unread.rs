//! A pass whose settings request fails sends nothing, and one whose settings
//! name a start goes by it. Each case runs a whole pass of Claude Code and of
//! Codex against a local server. The last case is a pass whose lists name rows
//! by an id.
use super::*;
use crate::codex_prelude_footprint::{self, CodexPreludeFeed};
use crate::snapshot_client::{decode_activity_hint, read_http_bytes};
use crate::upload_policy::remembered_policy;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const APPS: [SnapshotSource; 2] = [SnapshotSource::ClaudeCode, SnapshotSource::Codex];
const WORKSPACE: &str = "synthetic-workspace";

fn settings(app: SnapshotSource, titles: bool, folders: bool) -> Value {
    json!({
        "source": app.api_slug(), "server_time": "2026-12-20T00:00:00Z",
        "record_count_15m": 0, "record_count_24h": 0,
        "local_usage_reconciliation_enabled": true, "backfill_window_days": 183,
        "recommended_scan_after": "2026-12-20T00:05:00Z",
        "session_titles_enabled": titles, "workspace_labels_enabled": folders,
    })
}

/// Answers the settings request with names on, or with an error while `down`,
/// and accepts everything else. Counts the errors and keeps the start sizes.
struct Backend {
    base: String,
    down: Arc<AtomicBool>,
    scan_off: Arc<AtomicBool>,
    /// The settings name a start today.
    starts_today: Arc<AtomicBool>,
    failed: Arc<AtomicUsize>,
    sent: Arc<Mutex<Vec<String>>>,
    server: Option<std::thread::JoinHandle<()>>,
}

impl Backend {
    fn new(app: SnapshotSource) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let down = Arc::new(AtomicBool::new(true));
        let scan_off = Arc::new(AtomicBool::new(false));
        let disabled = scan_off.clone();
        let starts_today = Arc::new(AtomicBool::new(false));
        let fresh = starts_today.clone();
        let failed = Arc::new(AtomicUsize::new(0));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let (failing, failures, bodies) = (down.clone(), failed.clone(), sent.clone());
        let server = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let bytes = read_http_bytes(&mut stream);
                if bytes.is_empty() {
                    return; // `drop` connects without a request.
                }
                let request = crate::snapshot_sync::decoded_http_request(&bytes);
                let line = request.lines().next().unwrap_or_default();
                let (status, body) = if line.contains("/relay-token") {
                    (200, json!({"token": "synthetic-relay"}))
                } else if line.contains("/activity-hints") {
                    if failing.load(Ordering::SeqCst) {
                        failures.fetch_add(1, Ordering::SeqCst);
                        (500, json!({}))
                    } else {
                        let mut answer = settings(app, true, true);
                        if disabled.load(Ordering::SeqCst) {
                            answer["context_footprint_harvest_enabled"] = json!(false);
                            answer["agent_memory_inventory_contract"] =
                                json!("agent_memory_inventory.v1");
                        }
                        if fresh.load(Ordering::SeqCst) {
                            let now = OffsetDateTime::now_utc().format(&Rfc3339).unwrap();
                            answer["history_start_at"] = json!(now);
                        }
                        (200, answer)
                    }
                } else {
                    assert!(line.starts_with("POST /api/v1/context-footprint/snapshot "));
                    bodies.lock().unwrap().push(request.clone());
                    (200, json!({"accepted": true}))
                };
                let body = body.to_string();
                write!(
                    stream,
                    "HTTP/1.1 {status} Scripted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        Self {
            base,
            down,
            scan_off,
            starts_today,
            failed,
            sent,
            server: Some(server),
        }
    }

    fn sent(&self) -> Vec<String> {
        self.sent.lock().unwrap().clone()
    }
}

impl Drop for Backend {
    fn drop(&mut self) {
        if TcpStream::connect(self.base.trim_start_matches("http://")).is_err() {
            return; // Nothing would wake the server for the join.
        }
        let ended = self.server.take().unwrap().join();
        if !std::thread::panicking() {
            ended.unwrap();
        }
    }
}

/// One Mac with one recently used folder and a saved setting.
struct Case {
    app: SnapshotSource,
    fake: crate::claude_spawn_gate::test_support::FakeClaudeEnv,
    backend: Backend,
    device: LocalDeviceBinding,
    home: PathBuf,
    support: PathBuf,
    cwds: Arc<CwdProjection>,
    starts: Arc<CodexPreludeFeed>,
}

impl Case {
    fn new(app: SnapshotSource, titles: bool, folders: bool) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let fake = crate::claude_spawn_gate::test_support::FakeClaudeEnv::new("settings-unread");
        fake.default_login_expires_in(time::Duration::hours(1));
        fixed_folder_fake(
            &fake,
            &json!({"result": "**Model:** claude\n**Tokens:** 10k / 200k (5%)", "is_error": false})
                .to_string(),
        );
        let root = fake.root.canonicalize().unwrap();
        let (home, support) = (root.join("home"), root.join("support"));
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
        let workspace = root.join(WORKSPACE);
        fs::create_dir(&workspace).unwrap();
        fs::create_dir_all(home.join(".codex/sessions")).unwrap();
        let device = LocalDeviceBinding {
            device_id: "device-synthetic".to_string(),
            machine_id: Some("otm_test".to_string()),
            sources: vec!["claude_code".to_string(), "codex".to_string()],
        };
        ottto_core::FileDeviceStore::default()
            .save(&device)
            .unwrap();

        let backend = Backend::new(app);
        let identity = destination_identity(&device, "otm_test", &backend.base);
        let claude = org_disabled_marker_path(&support);
        let codex = support
            .join(codex_prelude_footprint::STATE_DIR)
            .join("org_disabled");
        let quoted = serde_json::to_string(&identity).unwrap();
        // Allowed now, and still allowed when an answer is missing.
        for answer in [Some(true), None] {
            assert!(harvest_allowed(&claude, &identity, answer));
            assert!(harvest_allowed(&codex, &quoted, answer));
        }
        let saved = decode_activity_hint(settings(app, titles, folders)).unwrap();
        remembered_policy(&support, &identity, Some(&saved));
        let read = remembered_policy(&support, &identity, None);
        assert_eq!(
            (read.workspace(), read.names()),
            (folders, titles && folders)
        );

        let cwds = Arc::new(CwdProjection::default());
        let transcript = root.join("session.jsonl");
        let now = SystemTime::now();
        let line = json!({
            "type": "user", "cwd": workspace,
            "timestamp": OffsetDateTime::from(now).format(&Rfc3339).unwrap(),
        });
        fs::write(&transcript, format!("{line}\n")).unwrap();
        project_transcripts(&cwds, &[(transcript, now)]);
        let starts = Arc::new(CodexPreludeFeed::default());
        let codex_home = home.join(".codex");
        codex_prelude_footprint::tests::deliver_start_in(&starts, &codex_home, &workspace, None);
        Self {
            app,
            fake,
            backend,
            device,
            home,
            support,
            cwds,
            starts,
        }
    }

    fn pass(&self) {
        let base = &self.backend.base;
        let client = SnapshotApiClient::new(base.clone());
        let (device, home, support) = (&self.device, &self.home, &self.support);
        if self.app == SnapshotSource::Codex {
            codex_prelude_footprint::harvest_source(
                &client,
                device,
                "device-secret",
                "otm_test",
                base,
                home,
                support,
                &self.starts,
            )
            .unwrap();
        } else {
            harvest_source(
                &client,
                device,
                "device-secret",
                "otm_test",
                base,
                home,
                support,
                &self.cwds,
            )
            .unwrap();
        }
    }
}

/// Every file below `dir` with its content.
fn files(dir: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut found = std::collections::BTreeMap::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files(&path));
        } else {
            found.insert(path.clone(), fs::read(&path).unwrap());
        }
    }
    found
}

/// [regress] A pass whose settings request failed sent start sizes under the
/// saved setting. It sends nothing, with names on or off, starts no Claude and
/// changes no file; the next pass sends the folder.
#[test]
#[serial_test::serial]
fn a_failed_settings_request_holds_everything_for_the_next_pass() {
    for app in APPS {
        for (titles, folders) in [(true, true), (false, true), (true, false), (false, false)] {
            let case = Case::new(app, titles, folders);
            let before = files(&case.support);
            case.pass();
            assert_eq!(case.backend.failed.load(Ordering::SeqCst), 1, "{app:?}");
            assert!(case.backend.sent().is_empty(), "{app:?} {titles} {folders}");
            assert_eq!(files(&case.support), before, "{app:?}");
            assert!(fixed_folder_runs(&case.fake).is_empty(), "{app:?}");

            case.backend.down.store(false, Ordering::SeqCst);
            case.pass();
            let sent = case.backend.sent();
            assert_eq!(sent.len(), 1, "{app:?}");
            assert!(sent[0].contains(WORKSPACE), "{app:?}");
        }
    }
}

/// [privacy] Even with a valid memory contract and readable T3 settings,
/// turning Context scan off stops the pass before the inventory.
#[test]
#[serial_test::serial]
fn context_scan_off_stops_the_memory_inventory() {
    let case = Case::new(SnapshotSource::ClaudeCode, true, true);
    let dir = case.home.join(".t3/userdata");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("settings.json"), "{}").unwrap();
    case.backend.down.store(false, Ordering::SeqCst);
    case.backend.scan_off.store(true, Ordering::SeqCst);
    case.pass();
    assert!(case.backend.sent().is_empty());
    let state = case.support.join(STATE_DIR);
    assert!(!state.join("memory_inventory.json").exists());
}

/// [behaviour] No start is saved and the settings name one: the folder used
/// today waits for the first whole day after it.
#[test]
#[serial_test::serial]
fn a_pass_goes_by_the_start_the_settings_name() {
    for app in APPS {
        let case = Case::new(app, true, true);
        case.backend.down.store(false, Ordering::SeqCst);
        case.backend.starts_today.store(true, Ordering::SeqCst);
        case.pass();
        assert!(case.backend.sent().is_empty(), "{app:?}");
        case.backend.starts_today.store(false, Ordering::SeqCst);
        case.pass();
        assert_eq!(case.backend.sent().len(), 1, "{app:?}");
    }
}

/// [behaviour] A whole pass sends no id that a skill, an agent or their source
/// has. The other rows and the kinds' totals go up as read.
#[test]
#[serial_test::serial]
fn a_pass_leaves_out_the_rows_an_id_names() {
    const ID: &str = "12345678-abcd-4234-8234-123456789abc";
    let claude = format!(
        "**Model:** claude\n**Tokens:** 10k / 200k (5%)\n\n\
         ### Estimated usage by category\n| Category | Tokens | Percentage |\n|---|---:|---:|\n\
         | Skills | 300 | 0.2% |\n| Custom agents | 200 | 0.1% |\n\n\
         ### Skills\n| Skill | Source | Tokens |\n|---|---|---:|\n\
         | {ID}:report | Plugin ({ID}) | 100 |\n| pdf | Plugin ({ID}) | 120 |\n\
         | deploy | User | 80 |\n\n\
         ### Custom Agents\n| Agent Type | Source | Tokens |\n|---|---|---:|\n\
         | {ID}:reviewer | Plugin ({ID}) | 50 |\n| planner | User | 150 |\n"
    );
    let codex = format!(
        "### Available skills\n- {ID}:report: Reports. (file: r0/SKILL.md)\n\
         - deploy: Ship it. (file: r1/SKILL.md)\n"
    );
    for app in APPS {
        let mut case = Case::new(app, true, true);
        case.backend.down.store(false, Ordering::SeqCst);
        let answer = json!({"result": claude, "is_error": false}).to_string();
        fixed_folder_fake(&case.fake, &answer);
        let workspace = case.home.parent().unwrap().join(WORKSPACE);
        case.starts = Arc::new(CodexPreludeFeed::default());
        codex_prelude_footprint::tests::deliver_start_in(
            &case.starts,
            &case.home.join(".codex"),
            &workspace,
            Some(&codex),
        );
        case.pass();

        let sent = case.backend.sent();
        assert_eq!(sent.len(), 1, "{app:?}");
        assert!(!sent[0].contains(ID), "{app:?}");
        let body = sent[0].split_once("\r\n\r\n").unwrap().1;
        let body: Value = serde_json::from_str(body).unwrap();
        let rows = |kind: &str| -> Vec<(String, Option<String>, u64)> {
            let rows = body[kind].as_array().unwrap().iter();
            rows.map(|row| {
                (
                    row["name"].as_str().unwrap().to_owned(),
                    row["source"].as_str().map(str::to_owned),
                    row["tokens"].as_u64().unwrap(),
                )
            })
            .collect()
        };
        let total = |kind: &str| {
            let mut categories = body["categories"].as_array().unwrap().iter();
            categories.find(|row| row["name"] == kind).unwrap()["tokens"].clone()
        };
        let user = || Some("User".to_owned());
        if app == SnapshotSource::Codex {
            let line = "- deploy: Ship it. (file: r1/SKILL.md)";
            let other = Some("Other".to_owned());
            let deploy = ("deploy".to_owned(), other, line.len() as u64);
            assert_eq!(rows("skills"), [deploy]);
            assert_eq!(total("Skills"), codex.len());
        } else {
            let skills = [
                ("pdf".to_owned(), None, 120),
                ("deploy".to_owned(), user(), 80),
            ];
            assert_eq!(rows("skills"), skills);
            assert_eq!(rows("custom_agents"), [("planner".to_owned(), user(), 150)]);
            assert_eq!(
                (total("Skills"), total("Custom agents")),
                (json!(300), json!(200))
            );
        }
    }
}
