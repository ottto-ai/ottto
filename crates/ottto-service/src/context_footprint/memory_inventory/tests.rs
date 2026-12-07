use super::scan::{claude_project_folder, RootSpec, LIMITS};
use super::wire::*;
use super::*;
use crate::snapshot_client::{config_upload_backend, decode_activity_hint};
use crate::test_scratch;
use serde_json::{json, Value};

const NAMES_ON_FIXTURE: &str = include_str!(
    "../../../../../fixtures/context-footprint/agent-memory-inventory-v1-names-on.json"
);
const NAMES_OFF_FIXTURE: &str = include_str!(
    "../../../../../fixtures/context-footprint/agent-memory-inventory-v1-names-off.json"
);
/// The same digests are pinned by the receiver's copy of these fixtures.
const NAMES_ON_FIXTURE_SHA256: &str =
    "1394266d29f4c639c70b7d767f37d864ac22ea8de5157cdf25e4a40ebd5bb56e";
const NAMES_OFF_FIXTURE_SHA256: &str =
    "1d1591f214ecf89d48f14fa750e526d5ab2f61dfd3bf336d34319053859b3867";
const SLOT_A: &str = "claude_slot_0123456789abcdef0123456789abcdef";
const SLOT_B: &str = "claude_slot_fedcba9876543210fedcba9876543210";
const SECRET: &str = "synthetic-device-secret";
const ACCEPTED: &str = r#"{"accepted":true,"stores":1,"notes":1}"#;

fn sha256_text(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

fn fixture_body(names_on: bool) -> Inventory {
    let repository = "3f1e2d4c5b6a79880716253443526170819a8b7c6d5e4f3a2b1c0d9e8f7a6b5c";
    let path = |path: &str| names_on.then(|| path.to_string());
    let notes = vec![
        NoteRow {
            file: "feedback_style.md".to_string(),
            name: Some("style".to_string()),
            description: Some("Prefer short answers".to_string()),
            note_type: Some(NoteType::Feedback),
            bytes: 812,
            modified_day: Some("2026-11-25".to_string()),
            linked_from_index: true,
        },
        NoteRow {
            file: "project_notes.md".to_string(),
            name: None,
            description: None,
            note_type: None,
            bytes: 400,
            modified_day: Some("2026-11-20".to_string()),
            linked_from_index: false,
        },
    ];
    Inventory {
        schema: SCHEMA,
        scanned_at: "2026-12-07T10:00:00Z".to_string(),
        collector_version: "0.1.277".to_string(),
        machine_id: "machine-fixture".to_string(),
        names_withheld: !names_on,
        coverage: Coverage {
            config_roots_found: 3,
            config_roots_scanned: 2,
            skipped: vec![Skipped {
                root_id: SLOT_A.to_string(),
                path: None,
                reason: SkipReason::NotPermitted,
            }],
        },
        config_roots: vec![
            RootRow {
                root_id: "default".to_string(),
                kind: RootKind::Default,
                path: path("~/.claude"),
                outside_home: false,
                account_identifier_hash: Some("acct-hash-fixture-0001".to_string()),
                organization_identifier_hash: Some("org-hash-fixture-0001".to_string()),
                auto_memory: AutoMemory {
                    enabled: Some(true),
                    source: Some(AutoMemorySource::Default),
                },
            },
            RootRow {
                root_id: SLOT_A.to_string(),
                kind: RootKind::OtttoSlot,
                path: None,
                outside_home: true,
                account_identifier_hash: None,
                organization_identifier_hash: None,
                auto_memory: AutoMemory::default(),
            },
            RootRow {
                root_id: SLOT_B.to_string(),
                kind: RootKind::CustomEnv,
                path: path(&format!(
                    "~/Library/Application Support/Ottto/claude-accounts/{SLOT_B}"
                )),
                outside_home: false,
                account_identifier_hash: None,
                organization_identifier_hash: None,
                auto_memory: AutoMemory {
                    enabled: Some(false),
                    source: Some(AutoMemorySource::UserSettings),
                },
            },
        ],
        stores: vec![StoreRow {
            store_id: if names_on {
                "a1b2c3d4e5f6a7b8"
            } else {
                "0f1e2d3c4b5a6978"
            }
            .to_string(),
            root_ids: vec!["default".to_string(), SLOT_B.to_string()],
            repository: Some(RepositoryRow {
                workspace_hash: repository.to_string(),
                display_name: path("example-repo"),
            }),
            note_count: 3,
            total_bytes: 1332,
            index: IndexRow {
                present: true,
                bytes: Some(120),
                lines: Some(3),
                chars_utf16: Some(118),
                loaded_lines: Some(3),
                truncated_by_limit: Some(false),
                limit_rule: Some(LIMIT_RULE),
                modified_day: path("2026-11-27"),
            },
            notes: if names_on { notes } else { Vec::new() },
            notes_truncated: names_on,
            notes_withheld: (!names_on).then_some(3),
        }],
    }
}

/// [contract] The body's exact bytes for both names settings match the wire
/// fixtures the receiver pins by the same SHA-256.
#[test]
fn bodies_match_the_pinned_wire_fixtures() {
    for (names_on, fixture, sha256) in [
        (true, NAMES_ON_FIXTURE, NAMES_ON_FIXTURE_SHA256),
        (false, NAMES_OFF_FIXTURE, NAMES_OFF_FIXTURE_SHA256),
    ] {
        assert_eq!(
            sha256_text(fixture),
            sha256,
            "fixture edited without the pin"
        );
        let body = serde_json::to_string_pretty(&fixture_body(names_on)).unwrap() + "\n";
        assert_eq!(body, fixture, "names_on={names_on}");
    }
}

struct Tree {
    base: PathBuf,
    home: PathBuf,
    outside: PathBuf,
    support: PathBuf,
}

impl Tree {
    fn new(name: &str) -> Self {
        let base = test_scratch::private_dir(&format!("ottto-memory-inventory-{name}"));
        let tree = Self {
            home: base.join("home"),
            outside: base.join("outside"),
            support: base.join("support"),
            base,
        };
        for dir in [&tree.home, &tree.outside, &tree.support] {
            fs::create_dir_all(dir).unwrap();
        }
        tree
    }

    fn default_root(&self) -> PathBuf {
        self.home.join(".claude")
    }

    fn store(&self, root: &Path, project: &str) -> PathBuf {
        let memory = root.join("projects").join(project).join("memory");
        fs::create_dir_all(&memory).unwrap();
        memory
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn spec(root_id: &str, kind: RootKind, dir: &Path) -> RootSpec {
    RootSpec {
        root_id: root_id.to_string(),
        kind,
        dir: dir.to_path_buf(),
        account_identifier_hash: None,
        organization_identifier_hash: None,
    }
}

fn note(memory: &Path, file: &str, frontmatter: &str) {
    fs::write(
        memory.join(file),
        format!("---\n{frontmatter}\n---\nbody text\n"),
    )
    .unwrap();
}

fn body_of(tree: &Tree, specs: &[RootSpec], names_on: bool) -> Inventory {
    let scan = scan::scan(
        specs,
        &tree.home,
        names_on,
        &LIMITS,
        &tree.base.join("managed.json"),
    );
    let salt = store_salt(SECRET);
    let keys: Vec<String> = scan
        .stores
        .iter()
        .map(|store| salted_store_id(&salt, &store.canonical_dir))
        .collect();
    let bindings = vec![None; keys.len()];
    build_body(
        specs,
        scan,
        &keys,
        &bindings,
        names_on,
        "machine-a",
        "2026-12-07T10:00:00Z",
    )
    .unwrap()
}

/// A store with an index, safe and unsafe notes, and an empty project folder.
fn populated(tree: &Tree) -> PathBuf {
    let memory = tree.store(&tree.default_root(), "-home-me-repo");
    fs::write(
        memory.join("MEMORY.md"),
        "- [Style](feedback_style.md)\n- other\n",
    )
    .unwrap();
    note(
        &memory,
        "feedback_style.md",
        "name: style\ndescription: \"Prefer short answers\"\nmetadata:\n  type: feedback",
    );
    note(
        &memory,
        "project_long.md",
        &format!(
            "name: {}\ndescription: {}\ntype: project",
            "n".repeat(300),
            "d".repeat(300)
        ),
    );
    note(
        &memory,
        "reference_paths.md",
        "name: paths\ndescription: see /Users/someone/secret/file\ntype: reference",
    );
    note(
        &memory,
        "user_tab.md",
        "name: tab\there\ndescription: |\n  block",
    );
    note(&memory, "bad\u{202E}name.md", "name: hidden");
    fs::write(memory.join("notes.txt"), "not a note").unwrap();
    tree.store(&tree.default_root(), "-home-me-empty");
    memory
}

/// [privacy] Names on: note rows carry frontmatter only (cut, unsafe values
/// dropped, unsafe file names dropped and flagged); no store path, project
/// folder name or note text is in the body.
#[test]
fn names_on_lists_safe_frontmatter_and_never_paths_or_text() {
    let tree = Tree::new("names-on");
    populated(&tree);
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let body = body_of(&tree, &specs, true);
    assert_eq!(body.config_roots[0].path.as_deref(), Some("~/.claude"));
    assert!(!body.config_roots[0].outside_home);
    assert_eq!(body.stores.len(), 1, "the empty memory folder is not a row");
    let store = &body.stores[0];
    assert_eq!(store.note_count, 5);
    assert_eq!(store.notes.len(), 4);
    assert!(store.notes_truncated, "the bidi file name is not listed");
    assert_eq!(store.store_id.len(), 16);
    assert!(store.index.present);
    assert_eq!(store.index.lines, Some(2));
    assert_eq!(store.index.limit_rule, Some(LIMIT_RULE));
    assert!(store.index.modified_day.is_some());
    let row = |file: &str| store.notes.iter().find(|row| row.file == file).unwrap();
    let style = row("feedback_style.md");
    assert_eq!(style.name.as_deref(), Some("style"));
    assert_eq!(style.description.as_deref(), Some("Prefer short answers"));
    assert_eq!(style.note_type, Some(NoteType::Feedback));
    assert!(style.linked_from_index);
    let long = row("project_long.md");
    assert_eq!(long.name.as_ref().unwrap().chars().count(), 128);
    assert_eq!(long.description.as_ref().unwrap().chars().count(), 200);
    assert!(!long.linked_from_index);
    let paths = row("reference_paths.md");
    assert_eq!(paths.description, None, "a home path drops the field");
    assert_eq!(paths.name.as_deref(), Some("paths"));
    let tab = row("user_tab.md");
    assert_eq!(tab.name, None, "a control character drops the field");
    assert_eq!(tab.description, None, "a block scalar is not single-line");
    let text = serde_json::to_string(&body).unwrap();
    for forbidden in [
        "projects",
        "-home-me-repo",
        "body text",
        tree.base.to_str().unwrap(),
    ] {
        assert!(!text.contains(forbidden), "{forbidden}");
    }
}

/// [privacy] Names off: counts, hashes and a device-salted store id only.
#[test]
fn names_off_sends_counts_and_a_salted_store_id_only() {
    let tree = Tree::new("names-off");
    let memory = populated(&tree);
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let body = body_of(&tree, &specs, false);
    assert!(body.names_withheld);
    assert_eq!(body.config_roots[0].path, None);
    assert!(!body.config_roots[0].outside_home);
    let store = &body.stores[0];
    let salted = salted_store_id(&store_salt(SECRET), &memory.canonicalize().unwrap());
    assert_eq!(store.store_id, salted);
    assert_ne!(
        store.store_id,
        public_store_id(&memory.canonicalize().unwrap())
    );
    assert_eq!(store.notes, Vec::new());
    assert_eq!(store.notes_withheld, Some(5));
    assert_eq!(store.note_count, 5);
    assert!(!store.notes_truncated);
    assert_eq!(store.index.modified_day, None);
    let text = serde_json::to_string(&body).unwrap();
    for forbidden in [
        "feedback_style",
        "Prefer short",
        "~/.claude",
        "display_name",
    ] {
        assert!(!text.contains(forbidden), "{forbidden}");
    }
}

/// [contract] A root outside home is sent with `outside_home` and no path,
/// with names on.
#[test]
fn outside_home_root_sends_a_null_path() {
    let tree = Tree::new("outside");
    let root = tree.outside.join("claude-config");
    let memory = tree.store(&root, "-x-repo");
    note(&memory, "a.md", "name: a");
    let specs = [spec(SLOT_A, RootKind::CustomEnv, &root)];
    let body = body_of(&tree, &specs, true);
    assert_eq!(body.config_roots[0].path, None);
    assert!(body.config_roots[0].outside_home);
    assert_eq!(body.stores.len(), 1);
    assert_eq!(body.coverage.config_roots_scanned, 1);
}

/// [behaviour] An unreadable root and a missing root are listed in
/// `coverage.skipped` and send no stores; the readable root still does.
#[test]
fn unreadable_and_missing_roots_are_skipped_with_a_reason() {
    use std::os::unix::fs::PermissionsExt;
    let tree = Tree::new("skipped");
    populated(&tree);
    let locked_root = tree.home.join("locked");
    let locked = tree.store(&locked_root, "-x-locked");
    note(&locked, "a.md", "name: a");
    let projects = locked_root.join("projects");
    fs::set_permissions(&projects, fs::Permissions::from_mode(0o000)).unwrap();
    let specs = [
        spec("default", RootKind::Default, &tree.default_root()),
        spec(SLOT_A, RootKind::OtttoSlot, &locked_root),
        spec(SLOT_B, RootKind::CustomEnv, &tree.home.join("gone")),
    ];
    let body = body_of(&tree, &specs, true);
    fs::set_permissions(&projects, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(body.coverage.config_roots_found, 3);
    assert_eq!(body.coverage.config_roots_scanned, 1);
    assert_eq!(
        body.coverage.skipped,
        vec![
            Skipped {
                root_id: SLOT_A.to_string(),
                path: Some("~/locked".to_string()),
                reason: SkipReason::NotPermitted,
            },
            Skipped {
                root_id: SLOT_B.to_string(),
                path: Some("~/gone".to_string()),
                reason: SkipReason::Missing,
            },
        ]
    );
    assert_eq!(body.stores.len(), 1);
    assert_eq!(body.stores[0].root_ids, vec!["default".to_string()]);
}

fn row(file: String, description_chars: usize) -> NoteRow {
    NoteRow {
        file,
        name: Some("n".repeat(100)),
        description: Some("d".repeat(description_chars)),
        note_type: Some(NoteType::Project),
        bytes: 1,
        modified_day: Some("2026-12-01".to_string()),
        linked_from_index: false,
    }
}

fn empty_store(store_id: String, note_count: u64) -> StoreRow {
    StoreRow {
        store_id,
        root_ids: vec!["default".to_string()],
        repository: None,
        note_count,
        total_bytes: 0,
        index: IndexRow::default(),
        notes: Vec::new(),
        notes_truncated: false,
        notes_withheld: None,
    }
}

/// [behaviour] Note rows stop at 2,000 per store and at the 1 MiB budget, in
/// store order; `note_count` stays exact and cut stores are flagged.
#[test]
fn note_rows_respect_the_row_cap_and_the_body_budget() {
    let mut body = fixture_body(true);
    body.stores = (0..3)
        .map(|store| empty_store(format!("{store:016x}"), 3_000))
        .collect();
    let rows: Vec<Vec<NoteRow>> = (0..3)
        .map(|store| {
            (0..3_000)
                .map(|n| row(format!("note-{store}-{n:05}.md"), 200))
                .collect()
        })
        .collect();
    fill_notes(&mut body, rows, BODY_BUDGET_BYTES).unwrap();
    let size = encoded_len(&body).unwrap();
    assert!(size <= BODY_BUDGET_BYTES, "{size}");
    assert!(size > BODY_BUDGET_BYTES - 1_000, "the budget is filled");
    assert_eq!(body.stores[0].notes.len(), MAX_NOTE_ROWS_PER_STORE);
    assert!(body.stores[1].notes.len() < MAX_NOTE_ROWS_PER_STORE);
    assert_eq!(body.stores[2].notes.len(), 0, "rows after the budget stop");
    for store in &body.stores {
        assert!(store.notes_truncated);
        assert_eq!(store.note_count, 3_000);
    }
    assert_eq!(body.stores[1].notes[0].file, "note-1-00000.md");

    let mut small = fixture_body(true);
    small.stores = vec![empty_store("00".repeat(8), 2)];
    let rows = vec![vec![
        row("a.md".to_string(), 10),
        row("b.md".to_string(), 10),
    ]];
    fill_notes(&mut small, rows, BODY_BUDGET_BYTES).unwrap();
    assert!(
        !small.stores[0].notes_truncated,
        "a store that fits is not flagged"
    );
    assert!(fill_notes(&mut fixture_body(true), Vec::new(), 100).is_err());
}

fn hint(names: bool, contract: bool) -> ActivityHintResponse {
    decode_activity_hint(json!({
        "source": "claude_code", "server_time": "2026-12-07T00:00:00Z",
        "record_count_15m": 0, "record_count_24h": 0,
        "local_usage_reconciliation_enabled": true, "backfill_window_days": 183,
        "recommended_scan_after": "2026-12-07T00:05:00Z",
        "session_titles_enabled": names, "workspace_labels_enabled": names,
        "agent_memory_inventory_contract": contract.then_some(SCHEMA),
    }))
    .unwrap()
}

/// One `run` with `specs` and `cwds`. With `accept`, a stub receiver answers
/// one upload and its request is returned; otherwise any upload panics.
fn pass_once(
    tree: &Tree,
    hint: &ActivityHintResponse,
    specs: &[RootSpec],
    cwds: BTreeMap<String, SystemTime>,
    now: SystemTime,
    accept: bool,
) -> (Outcome, Option<Value>) {
    let specs: Vec<RootSpec> = specs
        .iter()
        .map(|root| RootSpec {
            root_id: root.root_id.clone(),
            kind: root.kind,
            dir: root.dir.clone(),
            account_identifier_hash: root.account_identifier_hash.clone(),
            organization_identifier_hash: root.organization_identifier_hash.clone(),
        })
        .collect();
    let (client, server) = if accept {
        let (client, server) = config_upload_backend(ACCEPTED);
        (client, Some(server))
    } else {
        (
            SnapshotApiClient::new("http://127.0.0.1:9".to_string()),
            None,
        )
    };
    let mint_ok = || -> Result<String> { Ok("synthetic-relay".to_string()) };
    let mint_never = || -> Result<String> { panic!("no upload expected") };
    let mint: &dyn Fn() -> Result<String> = if accept { &mint_ok } else { &mint_never };
    let pass = Pass {
        client: &client,
        mint_relay_token: mint,
        support_dir: &tree.support,
        identity: "synthetic-destination",
        home: &tree.home,
        machine_id: "machine-a",
        device_secret: SECRET,
        hint,
        policy: SnapshotUploadPolicy::from_hint(hint),
    };
    let outcome = run(
        &pass,
        || Ok(specs),
        || cwds,
        now,
        &tree.base.join("managed.json"),
    );
    let request = server.map(|server| {
        let request = server.join().unwrap();
        assert!(request.starts_with("POST /api/v1/agent-memory/inventory "));
        let body = &request[request.find("\r\n\r\n").unwrap() + 4..];
        serde_json::from_str(body).unwrap()
    });
    (outcome, request)
}

const HOUR: Duration = Duration::from_secs(60 * 60);

/// [behaviour] Uploads on change at most every 6 hours, never when nothing
/// changed, and re-posts an unchanged body after 7 days.
#[test]
fn uploads_on_change_at_most_every_six_hours_and_reposts_weekly() {
    let tree = Tree::new("cadence");
    let memory = populated(&tree);
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let on = hint(true, true);
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let once = |now, accept| pass_once(&tree, &on, &specs, BTreeMap::new(), now, accept);

    let (outcome, request) = once(t0, true);
    assert_eq!(outcome.status, "uploaded");
    let request = request.unwrap();
    assert_eq!(request["schema"], SCHEMA);
    assert_eq!(request["stores"][0]["note_count"], 5);
    assert_eq!(
        once(t0 + Duration::from_secs(60), false).0.status,
        "ceiling"
    );
    assert_eq!(once(t0 + 7 * HOUR, false).0.status, "unchanged");

    note(&memory, "project_new.md", "name: new");
    let t1 = t0 + 7 * HOUR + Duration::from_secs(60);
    let (outcome, request) = once(t1, true);
    assert_eq!(outcome.status, "uploaded");
    assert_eq!(request.unwrap()["stores"][0]["note_count"], 6);

    note(&memory, "project_newer.md", "name: newer");
    assert_eq!(
        once(t1 + HOUR, false).0.status,
        "ceiling",
        "a change waits for the 6 h ceiling"
    );
    fs::remove_file(memory.join("project_newer.md")).unwrap();
    assert_eq!(once(t1 + 3 * 24 * HOUR, false).0.status, "unchanged");
    assert_eq!(
        once(t1 + 8 * 24 * HOUR, true).0.status,
        "uploaded",
        "weekly re-post"
    );
}

/// [behaviour] The hint gate: without the exact contract nothing is scanned,
/// written or sent.
#[test]
fn no_contract_in_the_hint_sends_nothing() {
    let tree = Tree::new("gate");
    populated(&tree);
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let (outcome, _) = pass_once(
        &tree,
        &hint(true, false),
        &specs,
        BTreeMap::new(),
        SystemTime::now(),
        false,
    );
    assert_eq!(outcome.status, "contract_off");
    assert!(!record_path(&tree.support).exists());
}

/// [behaviour] A corrupt or missing record only costs one scan and upload;
/// turning names off is sent at the next pass despite the ceiling.
#[test]
fn corrupt_record_rescans_once_and_names_off_skips_the_ceiling() {
    let tree = Tree::new("record");
    populated(&tree);
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let path = record_path(&tree.support);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, b"{not json").unwrap();
    let on = hint(true, true);
    let (outcome, _) = pass_once(&tree, &on, &specs, BTreeMap::new(), t0, true);
    assert_eq!(outcome.status, "uploaded");
    let later = t0 + Duration::from_secs(60);
    assert_eq!(
        pass_once(&tree, &on, &specs, BTreeMap::new(), later, false)
            .0
            .status,
        "ceiling"
    );

    let (outcome, request) = pass_once(
        &tree,
        &hint(false, true),
        &specs,
        BTreeMap::new(),
        later,
        true,
    );
    assert_eq!(outcome.status, "uploaded");
    assert_eq!(request.unwrap()["names_withheld"], true);

    let mut oversized = Record::default();
    for n in 0..=LIMITS.stores {
        oversized.bindings.insert(
            format!("{n:016x}"),
            LedgerBinding {
                repository_hash: "r".repeat(64),
                display_name: None,
            },
        );
    }
    oversized.save(&path);
    assert!(
        Record::load(&path).bindings.is_empty(),
        "over the cap reads as empty"
    );
}

fn run_git(repo: &Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?} failed");
}

/// [behaviour] A store binds to its repository from recent cwd evidence; the
/// record keeps the binding through a restart (no cwds) so nothing is
/// re-sent, and forgetting the folder drops its stores and record entries.
#[test]
fn bindings_survive_a_restart_and_forgotten_roots_are_pruned() {
    let tree = Tree::new("binding");
    let repo = tree.home.join("work").join("example-repo");
    fs::create_dir_all(&repo).unwrap();
    run_git(&repo, &["init", "-q"]);
    let main = repository_main_checkout(&repo).unwrap();
    let folder = claude_project_folder(&main).unwrap();
    let slot = tree.home.join("slot");
    let memory = tree.store(&slot, &folder);
    note(&memory, "a.md", "name: a");
    let specs = [
        spec("default", RootKind::Default, &tree.default_root()),
        spec(SLOT_A, RootKind::OtttoSlot, &slot),
    ];
    let identity = crate::snapshots::cached_repository_identity(&repo);
    let expected = identity.repository_hash.clone().unwrap();
    let on = hint(true, true);
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let cwds = BTreeMap::from([(repo.to_string_lossy().to_string(), t0)]);

    let (outcome, request) = pass_once(&tree, &on, &specs, cwds, t0, true);
    assert_eq!(outcome.status, "uploaded");
    assert_eq!(outcome.git_lookups, 1);
    let request = request.unwrap();
    assert_eq!(
        request["stores"][0]["repository"]["workspace_hash"],
        expected
    );
    assert_eq!(
        request["stores"][0]["repository"]["display_name"],
        "example-repo"
    );
    let record = Record::load(&record_path(&tree.support));
    assert_eq!(record.bindings.len(), 1);
    let kept = serde_json::to_string(&record.bindings).unwrap();
    assert!(!kept.contains(&folder) && !kept.contains(tree.base.to_str().unwrap()));

    let restarted = t0 + 7 * HOUR;
    let (outcome, _) = pass_once(&tree, &on, &specs, BTreeMap::new(), restarted, false);
    assert_eq!(
        outcome.status, "unchanged",
        "the kept binding keeps the body"
    );

    let forgotten = restarted + 7 * HOUR;
    let (outcome, request) = pass_once(&tree, &on, &specs[..1], BTreeMap::new(), forgotten, true);
    assert_eq!(outcome.status, "uploaded");
    assert_eq!(request.unwrap()["stores"], json!([]));
    assert!(Record::load(&record_path(&tree.support))
        .bindings
        .is_empty());
}

#[test]
fn project_folder_names_follow_claude_code() {
    assert_eq!(
        claude_project_folder(Path::new("/Users/me/private/my.repo_x")).as_deref(),
        Some("-Users-me-private-my-repo-x")
    );
    assert_eq!(
        claude_project_folder(&PathBuf::from(format!("/{}", "a".repeat(250)))),
        None
    );
}

/// [behaviour] Resident memory: a pass over a large tree peaks well under
/// 4 MiB of heap on its thread and keeps nothing once it returns.
#[test]
fn a_large_scan_is_bounded_and_keeps_nothing() {
    let tree = Tree::new("memory");
    for store in 0..2 {
        let memory = tree.store(&tree.default_root(), &format!("-x-repo-{store}"));
        fs::write(memory.join("MEMORY.md"), "- index\n".repeat(150)).unwrap();
        for n in 0..2_100 {
            note(
                &memory,
                &format!("project_note_{n:05}.md"),
                &format!(
                    "name: note {n}\ndescription: {}\ntype: project",
                    "d".repeat(180)
                ),
            );
        }
    }
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    // Process-wide statics the text checks build once are not the pass's.
    drop(body_of(&tree, &specs, true));
    let (size, stats) = crate::retry_allocation_probe::measure(|| {
        let body = body_of(&tree, &specs, true);
        assert!(body.stores.iter().all(|store| store.notes_truncated));
        encoded_len(&body).unwrap()
    });
    assert!(size <= BODY_BUDGET_BYTES);
    assert!(
        stats.requested_peak < 4 * 1024 * 1024,
        "peak {}",
        stats.requested_peak
    );
    assert!(stats.requested_live <= 0, "live {}", stats.requested_live);
}
