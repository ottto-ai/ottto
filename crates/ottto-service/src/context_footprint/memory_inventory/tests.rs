use super::scan::{
    checked, claude_project_folder, parse_frontmatter, sensitive_text, Frontmatter, Limits,
    RootSpec, LIMITS,
};
use super::wire::*;
use super::*;
use crate::snapshot_client::{config_upload_backend, decode_activity_hint};
use crate::test_scratch;
use serde_json::{json, Value};
use std::fs;

const NAMES_ON_FIXTURE: &str = include_str!(
    "../../../../../fixtures/context-footprint/agent-memory-inventory-v1-names-on.json"
);
const NAMES_OFF_FIXTURE: &str = include_str!(
    "../../../../../fixtures/context-footprint/agent-memory-inventory-v1-names-off.json"
);
/// The receiver's fixtures, byte for byte; it pins the same digests.
const NAMES_ON_FIXTURE_SHA256: &str =
    "a827fab49d69f2c87d7aa87fffa8136dd7c8f17ca088a91279aeefce0fdfb987";
const NAMES_OFF_FIXTURE_SHA256: &str =
    "cbb7f9bbc6dc7e4ac7a357b5e8456de1026322d78d22dbc64c72a91196027716";
/// The receiver's shared text-rule cases, byte for byte; it pins the same
/// digest.
const PLAIN_TEXT_CASES: &str =
    include_str!("../../../../../fixtures/context-footprint/plain-text-cases.v1.json");
const PLAIN_TEXT_CASES_SHA256: &str =
    "4288192199e1ca27c77aa5382a3a7f7ccaa46b3b43b483320aec720f4a9f8511";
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
                account_identifier_hash: billing_identity_hash(
                    "anthropic",
                    "account",
                    "fixture-account",
                ),
                organization_identifier_hash: billing_identity_hash(
                    "anthropic",
                    "organization",
                    "fixture-organization",
                ),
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
        &LIMITS,
        &tree.base.join("managed.json"),
        names_on,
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
    // The same salted id with names on.
    assert_eq!(body_of(&tree, &specs, true).stores[0].store_id, salted);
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
/// `coverage.skipped` and send no stores; the readable root still does. A
/// missing root sends no path (its real location is unproven).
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
                path: None,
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
    let mut offered = [0usize; 3];
    fill_notes(&mut body, BODY_BUDGET_BYTES, |position, take| {
        for row in rows[position].iter().cloned() {
            offered[position] += 1;
            if !take(row) {
                break;
            }
        }
        Some(false)
    })
    .unwrap();
    assert_eq!(offered[2], 0, "no row is produced once the budget is full");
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
    let rows = [row("a.md".to_string(), 10), row("b.md".to_string(), 10)];
    fill_notes(&mut small, BODY_BUDGET_BYTES, |_, take| {
        for row in rows.iter().cloned() {
            take(row);
        }
        Some(false)
    })
    .unwrap();
    assert!(
        !small.stores[0].notes_truncated,
        "a store that fits is not flagged"
    );
    assert!(fill_notes(&mut fixture_body(true), 100, |_, _| None).is_err());

    // A listing that moved since the count: never more rows than notes, and
    // fewer rows than notes is truncated.
    let mut moved = fixture_body(true);
    moved.stores = vec![
        empty_store("01".repeat(8), 1),
        empty_store("02".repeat(8), 2),
    ];
    let mut calls = 0;
    fill_notes(&mut moved, BODY_BUDGET_BYTES, |_, take| {
        calls += 1;
        let offered = if calls == 1 { 2 } else { 1 };
        for name in ["a.md", "b.md"].iter().take(offered) {
            take(row(name.to_string(), 10));
        }
        Some(false)
    })
    .unwrap();
    assert_eq!(moved.stores[0].notes.len(), 1);
    assert!(!moved.stores[0].notes_truncated);
    assert_eq!(moved.stores[1].notes.len(), 1);
    assert!(moved.stores[1].notes_truncated);
    let mut withheld = fixture_body(false);
    fill_notes(&mut withheld, BODY_BUDGET_BYTES, |_, _| None).unwrap();
    assert!(withheld.stores.iter().all(|store| !store.notes_truncated));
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
    pass_with(
        tree,
        hint,
        specs,
        cwds,
        now,
        accept.then_some(ACCEPTED),
        &|| true,
    )
}

/// One `run`; `response` is the stub receiver's one answer (None: any
/// upload panics); `eligible` stands for the local switches.
fn pass_with(
    tree: &Tree,
    hint: &ActivityHintResponse,
    specs: &[RootSpec],
    cwds: BTreeMap<String, SystemTime>,
    now: SystemTime,
    response: Option<&'static str>,
    eligible: &dyn Fn() -> bool,
) -> (Outcome, Option<Value>) {
    let specs: Vec<RootSpec> = specs.iter().map(copy_spec).collect();
    let (client, server) = match response {
        Some(body) => {
            let (client, server) = config_upload_backend(body);
            (client, Some(server))
        }
        None => (
            SnapshotApiClient::new("http://127.0.0.1:9".to_string()),
            None,
        ),
    };
    let mint_ok = || -> Result<String> { Ok("synthetic-relay".to_string()) };
    let mint_never = || -> Result<String> { panic!("no upload expected") };
    let mint: &dyn Fn() -> Result<String> = if server.is_some() {
        &mint_ok
    } else {
        &mint_never
    };
    let pass = Pass {
        client: &client,
        mint_relay_token: mint,
        eligible,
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
    let request = server.map(|server| request_body(server.join().unwrap()));
    (outcome, request)
}

fn copy_spec(root: &RootSpec) -> RootSpec {
    RootSpec {
        root_id: root.root_id.clone(),
        kind: root.kind,
        dir: root.dir.clone(),
        account_identifier_hash: root.account_identifier_hash.clone(),
        organization_identifier_hash: root.organization_identifier_hash.clone(),
    }
}

fn request_body(request: String) -> Value {
    assert!(request.starts_with("POST /api/v1/agent-memory/inventory "));
    let body = &request[request.find("\r\n\r\n").unwrap() + 4..];
    serde_json::from_str(body).unwrap()
}

const HOUR: Duration = Duration::from_secs(60 * 60);
const MINUTE: Duration = Duration::from_secs(60);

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
    assert_eq!(
        once(t0 + 7 * HOUR + 30 * MINUTE, false).0.status,
        "ceiling",
        "an unchanged scan also holds the ceiling (30-minute retries, restarts)"
    );

    note(&memory, "project_new.md", "name: new");
    let t1 = t0 + 13 * HOUR + MINUTE;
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
    assert_eq!(
        once(t1 + 8 * 24 * HOUR - HOUR, false).0.status,
        "ceiling",
        "a clock set back does not allow an early pass"
    );
}

/// [behaviour] A refused (`older_scan`) or failed upload holds the ceiling
/// but settles nothing: the next pass offers the body again.
#[test]
fn refusals_hold_the_ceiling_without_settling_the_body() {
    let tree = Tree::new("refused");
    populated(&tree);
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let on = hint(true, true);
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let older = r#"{"accepted":false,"reason":"older_scan"}"#;
    let with =
        |now, response| pass_with(&tree, &on, &specs, BTreeMap::new(), now, response, &|| true).0;
    assert_eq!(with(t0, Some(older)).status, "older_scan");
    let record = Record::load(&record_path(&tree.support));
    assert!(record.body_sha256.is_empty() && record.posted_at.is_none());
    assert_eq!(with(t0 + MINUTE, None).status, "ceiling");
    let refused = r#"{"accepted":false,"reason":"invalid"}"#;
    assert_eq!(with(t0 + 7 * HOUR, Some(refused)).status, "not_accepted");
    assert_eq!(with(t0 + 7 * HOUR + MINUTE, None).status, "ceiling");
    assert_eq!(with(t0 + 14 * HOUR, Some(ACCEPTED)).status, "uploaded");
    assert_eq!(with(t0 + 21 * HOUR, None).status, "unchanged");
}

/// [behaviour] Turning a local switch off during the pass stops it: before
/// the scan nothing is read or written; before the upload nothing is sent.
#[test]
fn a_pause_during_the_pass_sends_nothing() {
    let tree = Tree::new("pause");
    populated(&tree);
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let on = hint(true, true);
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let (outcome, _) = pass_with(&tree, &on, &specs, BTreeMap::new(), now, None, &|| false);
    assert_eq!(outcome.status, "paused");
    assert!(!record_path(&tree.support).exists());

    let checks = std::cell::Cell::new(0);
    let first_only = || {
        checks.set(checks.get() + 1);
        checks.get() == 1
    };
    let (outcome, _) = pass_with(&tree, &on, &specs, BTreeMap::new(), now, None, &first_only);
    assert_eq!(outcome.status, "paused");
    assert_eq!(checks.get(), 2, "checked again before the upload");
}

/// [behaviour] A pause while the relay token is minted stops the upload.
#[test]
fn a_pause_while_the_token_is_minted_sends_nothing() {
    let tree = Tree::new("pause-mint");
    populated(&tree);
    let specs: Vec<RootSpec> = vec![spec("default", RootKind::Default, &tree.default_root())];
    let on = hint(true, true);
    let client = SnapshotApiClient::new("http://127.0.0.1:9".to_string());
    let checks = std::cell::Cell::new(0);
    let eligible = || {
        checks.set(checks.get() + 1);
        checks.get() < 3
    };
    let mint = || -> Result<String> { Ok("synthetic-relay".to_string()) };
    let pass = Pass {
        client: &client,
        mint_relay_token: &mint,
        eligible: &eligible,
        support_dir: &tree.support,
        identity: "synthetic-destination",
        home: &tree.home,
        machine_id: "machine-a",
        device_secret: SECRET,
        hint: &on,
        policy: SnapshotUploadPolicy::from_hint(&on),
    };
    let outcome = run(
        &pass,
        || Ok(specs),
        BTreeMap::new,
        SystemTime::now(),
        &tree.base.join("managed.json"),
    );
    assert_eq!(outcome.status, "paused");
    assert_eq!(checks.get(), 3);
}

/// [behaviour] Without a record that lands, no pass scans or uploads.
#[test]
fn an_unwritable_state_folder_skips_the_pass() {
    use std::os::unix::fs::PermissionsExt;
    let tree = Tree::new("unwritable");
    populated(&tree);
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    fs::set_permissions(&tree.support, fs::Permissions::from_mode(0o500)).unwrap();
    let (outcome, _) = pass_once(
        &tree,
        &hint(true, true),
        &specs,
        BTreeMap::new(),
        SystemTime::now(),
        false,
    );
    fs::set_permissions(&tree.support, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(outcome.status, "record_unwritable");
}

/// [behaviour] The hint gate: with the hint field absent, unset, empty or
/// naming another contract, nothing is scanned, written or sent.
#[test]
fn no_contract_in_the_hint_sends_nothing() {
    let tree = Tree::new("gate");
    populated(&tree);
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let absent = {
        let mut value = json!({
            "source": "claude_code", "server_time": "2026-12-07T00:00:00Z",
            "record_count_15m": 0, "record_count_24h": 0,
            "local_usage_reconciliation_enabled": true, "backfill_window_days": 183,
            "recommended_scan_after": "2026-12-07T00:05:00Z",
            "session_titles_enabled": true, "workspace_labels_enabled": true,
        });
        decode_activity_hint(value.take()).unwrap()
    };
    let with = |contract: Value| {
        decode_activity_hint(json!({
            "source": "claude_code", "server_time": "2026-12-07T00:00:00Z",
            "record_count_15m": 0, "record_count_24h": 0,
            "local_usage_reconciliation_enabled": true, "backfill_window_days": 183,
            "recommended_scan_after": "2026-12-07T00:05:00Z",
            "session_titles_enabled": true, "workspace_labels_enabled": true,
            "agent_memory_inventory_contract": contract,
        }))
        .unwrap()
    };
    for gate in [
        absent,
        hint(true, false),
        with(json!("")),
        with(json!("agent_memory_inventory.v2")),
    ] {
        let (outcome, _) = pass_once(
            &tree,
            &gate,
            &specs,
            BTreeMap::new(),
            SystemTime::now(),
            false,
        );
        assert_eq!(outcome.status, "contract_off");
        assert!(!record_path(&tree.support).exists());
    }
}

/// [contract] A note added between the count and the listing changes
/// nothing: the listing leaves out files created after the count began, and
/// rows never exceed the count.
#[test]
fn a_note_added_after_the_count_changes_nothing() {
    let tree = Tree::new("count-race");
    let memory = populated(&tree);
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let before = serde_json::to_string(&body_of(&tree, &specs, true)).unwrap();

    let managed = tree.base.join("managed.json");
    let scanned = scan::scan(&specs, &tree.home, &LIMITS, &managed, true);
    // Past the file system's timestamp granularity.
    std::thread::sleep(Duration::from_millis(50));
    note(&memory, "aaa_added.md", "name: added");
    let keys: Vec<String> = scanned
        .stores
        .iter()
        .map(|store| salted_store_id(&store_salt(SECRET), &store.canonical_dir))
        .collect();
    let bindings = vec![None; keys.len()];
    let after = build_body(
        &specs,
        scanned,
        &keys,
        &bindings,
        true,
        "machine-a",
        "2026-12-07T10:00:00Z",
    )
    .unwrap();
    let store = &after.stores[0];
    assert!(store.notes.len() as u64 <= store.note_count);
    if fs::metadata(memory.join("aaa_added.md"))
        .unwrap()
        .created()
        .is_ok()
    {
        assert_eq!(serde_json::to_string(&after).unwrap(), before);
    }

    // Counted per store: a note that exists when its store is counted is
    // listed, whenever the scan began.
    let fresh = body_of(&tree, &specs, true);
    assert!(fresh.stores[0]
        .notes
        .iter()
        .any(|row| row.file == "aaa_added.md"));
}

/// [contract] With names on, a root inside home whose path cannot be sent is
/// skipped (`unsupported_path`, no stores, no path) and the rest of the Mac's
/// inventory is still uploaded; with names off the same root is scanned.
#[test]
fn a_root_whose_path_cannot_be_sent_is_skipped_not_the_upload() {
    let tree = Tree::new("bad-root");
    populated(&tree);
    let named = tree.home.join("someone@example.com");
    let memory = tree.store(&named, "-x-named");
    note(&memory, "a.md", "name: a");
    let specs = [
        spec("default", RootKind::Default, &tree.default_root()),
        spec(SLOT_A, RootKind::CustomEnv, &named),
    ];
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let (outcome, request) = pass_once(&tree, &hint(true, true), &specs, BTreeMap::new(), t0, true);
    assert_eq!(outcome.status, "uploaded");
    let request = request.unwrap();
    assert_eq!(
        request["coverage"]["skipped"],
        json!([{"root_id": SLOT_A, "path": null, "reason": "unsupported_path"}])
    );
    assert_eq!(request["coverage"]["config_roots_scanned"], 1);
    assert_eq!(request["config_roots"][1]["path"], Value::Null);
    assert_eq!(request["config_roots"][1]["outside_home"], false);
    assert_eq!(request["stores"].as_array().unwrap().len(), 1);
    assert_eq!(request["stores"][0]["root_ids"], json!(["default"]));
    assert!(!request.to_string().contains("someone"));

    let off = body_of(&tree, &specs, false);
    assert_eq!(off.coverage.skipped, Vec::new());
    assert_eq!(off.stores.len(), 2);

    // Any spelling around the address, and a segment the receiver reads as
    // `..`, are skipped the same way.
    for folder in ["[someone@example.com]", "profiles\\..\\x"] {
        let root = tree.home.join(folder);
        let memory = tree.store(&root, "-x-other");
        note(&memory, "b.md", "name: b");
        let specs = [
            spec("default", RootKind::Default, &tree.default_root()),
            spec(SLOT_B, RootKind::CustomEnv, &root),
        ];
        let body = body_of(&tree, &specs, true);
        assert_eq!(
            body.coverage.skipped,
            vec![Skipped {
                root_id: SLOT_B.to_string(),
                path: None,
                reason: SkipReason::UnsupportedPath,
            }],
            "{folder}"
        );
        assert_eq!(body.config_roots[1].path, None);
        assert_eq!(body_of(&tree, &specs, false).coverage.skipped, Vec::new());
    }
}

/// [privacy] Containment is each root's own rule: a store outside home that
/// one root holds is not admitted through another root's link, whichever
/// root is read first.
#[test]
fn a_shared_store_outside_home_needs_each_roots_containment() {
    let tree = Tree::new("shared-outside");
    let external = tree.outside.join("claude-config");
    let memory = tree.store(&external, "-x-repo");
    note(&memory, "a.md", "name: a");
    let inside = tree.home.join("inside");
    let project = inside.join("projects").join("-x-repo");
    fs::create_dir_all(&project).unwrap();
    std::os::unix::fs::symlink(&memory, project.join("memory")).unwrap();
    for order in [[SLOT_A, SLOT_B], [SLOT_B, SLOT_A]] {
        let specs: Vec<RootSpec> = order
            .iter()
            .map(|id| {
                if *id == SLOT_A {
                    spec(id, RootKind::CustomEnv, &external)
                } else {
                    spec(id, RootKind::OtttoSlot, &inside)
                }
            })
            .collect();
        let body = body_of(&tree, &specs, true);
        assert_eq!(body.stores.len(), 1, "{order:?}");
        assert_eq!(body.stores[0].root_ids, vec![SLOT_A.to_string()]);
        assert_eq!(
            body.coverage.skipped,
            vec![Skipped {
                root_id: SLOT_B.to_string(),
                path: Some("~/inside".to_string()),
                reason: SkipReason::UnsupportedPath,
            }],
            "{order:?}"
        );
    }
}

/// [privacy] Removing the Claude source erases the record at once;
/// turning Codex off keeps it. A source removed during an upload is not
/// written back.
#[test]
fn removing_the_claude_source_erases_the_record_now() {
    let tree = Tree::new("erase");
    populated(&tree);
    fs::create_dir_all(tree.support.join("snapshots")).unwrap();
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let on = hint(true, true);
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let (outcome, _) = pass_once(&tree, &on, &specs, BTreeMap::new(), t0, true);
    assert_eq!(outcome.status, "uploaded");
    let record = record_path(&tree.support);
    assert!(record.exists());

    crate::snapshot_sync::disable_snapshot_source(&tree.support, SnapshotSource::Codex).unwrap();
    assert!(record.exists(), "another source keeps it");
    crate::snapshot_sync::disable_snapshot_source(&tree.support, SnapshotSource::ClaudeCode)
        .unwrap();
    assert!(!record.exists(), "erased at once");
    erase_record(&tree.support).unwrap();

    // Erased while the body is uploaded: the settled record is not saved.
    let checks = std::cell::Cell::new(0);
    let erased_during_upload = || {
        checks.set(checks.get() + 1);
        if checks.get() == 4 {
            erase_record(&tree.support).unwrap();
            return false;
        }
        true
    };
    let (outcome, _) = pass_with(
        &tree,
        &on,
        &specs,
        BTreeMap::new(),
        t0 + 7 * HOUR,
        Some(ACCEPTED),
        &erased_during_upload,
    );
    assert_eq!(outcome.status, "uploaded");
    assert_eq!(checks.get(), 4);
    assert!(!record.exists());

    // A record left while paused (a stop between marker and erasure) goes
    // at the periodic source turn; the source stays paused.
    fs::write(&record, "{}").unwrap();
    crate::snapshot_sync::resume_reconnected_sources(&tree.support);
    assert!(!record.exists());
    assert!(crate::snapshot_sync::source_paused(
        &tree.support,
        SnapshotSource::ClaudeCode
    ));

    // An erasure that fails never keeps the relay open: the marker lands,
    // the relay is revoked, then the failure is returned.
    fs::create_dir_all(record.join("blocked")).unwrap();
    let revokes = crate::otlp_relay::legacy::count_revokes(|| {
        assert!(crate::snapshot_sync::disable_snapshot_source(
            &tree.support,
            SnapshotSource::ClaudeCode
        )
        .is_err());
    });
    assert_eq!(revokes, 1);
    fs::remove_dir_all(&record).unwrap();
}

/// [privacy] Forgetting an account or slot has nothing to prune now: the
/// record holds no root id, account or organization hash, path or folder
/// name, only device-salted store ids and repository bindings. Uninstall
/// removes it with the support folder.
#[test]
fn the_record_holds_nothing_account_derived() {
    let tree = Tree::new("record-contents");
    let slot = tree
        .home
        .join("Library/Application Support/Ottto/claude-accounts")
        .join(SLOT_A);
    let memory = tree.store(&slot, "-x-repo");
    note(&memory, "a.md", "name: a");
    let account = billing_identity_hash("anthropic", "account", "fixture-account").unwrap();
    let organization =
        billing_identity_hash("anthropic", "organization", "fixture-organization").unwrap();
    let mut owned = spec(SLOT_A, RootKind::OtttoSlot, &slot);
    owned.account_identifier_hash = Some(account.clone());
    owned.organization_identifier_hash = Some(organization.clone());
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let (outcome, request) = pass_once(
        &tree,
        &hint(true, true),
        &[owned],
        BTreeMap::new(),
        t0,
        true,
    );
    assert_eq!(outcome.status, "uploaded");
    assert_eq!(
        request.unwrap()["config_roots"][0]["account_identifier_hash"],
        account
    );
    let record = record_path(&tree.support);
    let text = fs::read_to_string(&record).unwrap();
    for absent in [
        SLOT_A,
        "claude_slot_",
        account.as_str(),
        organization.as_str(),
        tree.base.to_str().unwrap(),
        "-x-repo",
    ] {
        assert!(!text.contains(absent), "{absent}");
    }
    assert!(
        record.starts_with(&tree.support),
        "uninstall removes the support folder"
    );
}

/// [contract] A root's owner pair comes from its own `.claude.json`
/// `oauthAccount`, hashed with `billing_identity_hash`: both UUIDs or no
/// pair, never the email.
#[test]
fn the_owner_pair_comes_from_the_roots_claude_json() {
    let tree = Tree::new("owner");
    let config = tree.base.join("owner.json");
    let write = |value: Value| fs::write(&config, value.to_string()).unwrap();
    write(json!({
        "numStartups": 3,
        "projects": {"/x": {"history": []}},
        "oauthAccount": {
            "accountUuid": "fixture-account",
            "organizationUuid": "fixture-organization",
            "emailAddress": "someone@example.com",
        },
    }));
    let pair = owner_pair(&config).unwrap();
    assert_eq!(
        pair,
        (
            "a4b6b3887fc76aded1849837a7b0e6b08457d0f6cada2b8c635676ca744f39b7".to_string(),
            "1937ceed5d6d12de2dfacb0d2ff3348363b58c14b4416fb0a123f8aad7a49890".to_string(),
        )
    );
    write(json!({"oauthAccount": {"accountUuid": "fixture-account"}}));
    assert_eq!(owner_pair(&config), None);
    write(json!({"oauthAccount": {"organizationUuid": "fixture-organization"}}));
    assert_eq!(owner_pair(&config), None);
    write(json!({"oauthAccount": {"emailAddress": "someone@example.com"}}));
    assert_eq!(owner_pair(&config), None);
    write(json!({"oauthAccount": {"accountUuid": " ", "organizationUuid": "o"}}));
    assert_eq!(owner_pair(&config), None);
    fs::write(&config, "{not json").unwrap();
    assert_eq!(owner_pair(&config), None);
    assert_eq!(owner_pair(&tree.base.join("absent.json")), None);
    fs::remove_file(&config).unwrap();
    fs::create_dir(&config).unwrap();
    assert_eq!(owner_pair(&config), None);
}

/// [behaviour] A corrupt or missing record only costs one scan and upload;
/// turning names off is sent at the next pass despite the ceiling, once.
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
    assert_eq!(
        pass_once(
            &tree,
            &hint(false, true),
            &specs,
            BTreeMap::new(),
            later + MINUTE,
            false
        )
        .0
        .status,
        "ceiling",
        "one immediate pass only"
    );

    let mut oversized = Record::default();
    for n in 0..=LIMITS.stores {
        oversized.bindings.insert(
            format!("{n:016x}"),
            LedgerBinding {
                repository_hash: "a".repeat(64),
                display_name: None,
            },
        );
    }
    assert!(!oversized.save(&path), "a record over the cap never lands");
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
/// re-sent; names off keeps the hash only; forgetting the folder drops its
/// stores and record entries.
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
    let identity = crate::snapshots::repository_identity_cached(&repo);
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

    // Names off: the store keeps its repository hash, and no folder name is
    // sent or kept.
    let (outcome, request) = pass_once(
        &tree,
        &hint(false, true),
        &specs,
        BTreeMap::new(),
        restarted + MINUTE,
        true,
    );
    assert_eq!(outcome.status, "uploaded");
    let repository = &request.unwrap()["stores"][0]["repository"];
    assert_eq!(repository["workspace_hash"], expected);
    assert!(repository.get("display_name").is_none());
    let kept = Record::load(&record_path(&tree.support));
    assert!(kept
        .bindings
        .values()
        .all(|binding| binding.display_name.is_none()));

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

/// [behaviour] Resident memory: a whole pass (record, scan, binding, body,
/// upload) over a tree that fills the body budget and crosses the store cap
/// peaks well under 4 MiB of heap on its thread and keeps nothing once it
/// returns; note heads are read only for rows that fit.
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
    let crowded = tree.home.join("crowded");
    for store in 0..LIMITS.stores {
        note(
            &tree.store(&crowded, &format!("-x-many-{store:03}")),
            "a.md",
            "name: a",
        );
    }
    let specs = [
        spec("default", RootKind::Default, &tree.default_root()),
        spec(SLOT_A, RootKind::CustomEnv, &crowded),
    ];
    let on = hint(true, true);
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    // Process-wide statics the text checks build once are not the pass's,
    // nor those the run path builds once (record writes, the upload client,
    // the source erasure turn): one small pass on another tree first.
    drop(body_of(&tree, &specs, true));
    let warm = Tree::new("memory-warm");
    populated(&warm);
    let warm_specs = [spec("default", RootKind::Default, &warm.default_root())];
    let (warmed, _) = pass_once(&warm, &on, &warm_specs, BTreeMap::new(), now, true);
    assert_eq!(warmed.status, "uploaded");
    let (client, server) = config_upload_backend(ACCEPTED);
    let mint = || -> Result<String> { Ok("synthetic-relay".to_string()) };
    let pass = Pass {
        client: &client,
        mint_relay_token: &mint,
        eligible: &|| true,
        support_dir: &tree.support,
        identity: "synthetic-destination",
        home: &tree.home,
        machine_id: "machine-a",
        device_secret: SECRET,
        hint: &on,
        policy: SnapshotUploadPolicy::from_hint(&on),
    };
    let managed = tree.base.join("managed.json");
    let (outcome, stats) = crate::retry_allocation_probe::measure(|| {
        let specs: Vec<RootSpec> = specs.iter().map(copy_spec).collect();
        run(&pass, || Ok(specs), BTreeMap::new, now, &managed)
    });
    assert_eq!(outcome.status, "uploaded");
    let body = request_body(server.join().unwrap());
    assert!(serde_json::to_vec(&body).unwrap().len() <= BODY_BUDGET_BYTES);
    assert_eq!(body["coverage"]["skipped"][0]["reason"], "too_many_stores");
    assert_eq!(body["stores"].as_array().unwrap().len(), 2);
    let listed: usize = body["stores"]
        .as_array()
        .unwrap()
        .iter()
        .map(|store| {
            assert_eq!(store["notes_truncated"], true);
            store["notes"].as_array().unwrap().len()
        })
        .sum();
    assert!(
        listed < 2 * MAX_NOTE_ROWS_PER_STORE,
        "the budget stops the rows"
    );
    assert!(
        stats.requested_peak < 4 * 1024 * 1024,
        "peak {}",
        stats.requested_peak
    );
    assert!(stats.requested_live <= 0, "live {}", stats.requested_live);
}

/// [contract] A body scanned from a synthetic tree has the fixture's shape:
/// one store shared by two roots through a linked folder, a linked note
/// neither counted nor listed, and a store linked outside home skipping its
/// root.
#[test]
fn a_scanned_tree_matches_the_contract_shape() {
    use std::os::unix::fs::symlink;
    let tree = Tree::new("shape");
    let memory = populated(&tree);
    symlink(tree.base.join("managed.json"), memory.join("linked.md")).unwrap();
    fs::write(tree.base.join("managed.json"), "{}").unwrap();
    let slot = tree.home.join("slot");
    fs::create_dir_all(slot.join("projects").join("-home-me-repo")).unwrap();
    symlink(
        &memory,
        slot.join("projects").join("-home-me-repo").join("memory"),
    )
    .unwrap();
    let escaped = tree.home.join("escaped");
    let outside = tree.outside.join("memory");
    fs::create_dir_all(&outside).unwrap();
    note(&outside, "a.md", "name: a");
    fs::create_dir_all(escaped.join("projects").join("-x")).unwrap();
    symlink(&outside, escaped.join("projects").join("-x").join("memory")).unwrap();
    let specs = [
        spec("default", RootKind::Default, &tree.default_root()),
        spec(SLOT_B, RootKind::CustomEnv, &slot),
        spec(SLOT_A, RootKind::OtttoSlot, &escaped),
    ];
    let body = body_of(&tree, &specs, true);
    assert_eq!(body.stores.len(), 1);
    let store = &body.stores[0];
    assert_eq!(
        store.root_ids,
        vec!["default".to_string(), SLOT_B.to_string()]
    );
    assert_eq!(store.note_count, 5, "the linked note is not counted");
    assert!(store.notes.iter().all(|row| row.file != "linked.md"));
    assert_eq!(
        body.coverage.skipped,
        vec![Skipped {
            root_id: SLOT_A.to_string(),
            path: Some("~/escaped".to_string()),
            reason: SkipReason::UnsupportedPath,
        }]
    );
    let keys = |value: &Value| -> Vec<String> {
        let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    };
    let scanned = serde_json::to_value(&body).unwrap();
    let fixture: Value = serde_json::from_str(NAMES_ON_FIXTURE).unwrap();
    assert_eq!(keys(&scanned), keys(&fixture));
    assert_eq!(keys(&scanned["coverage"]), keys(&fixture["coverage"]));
    assert_eq!(
        keys(&scanned["config_roots"][0]),
        keys(&fixture["config_roots"][0])
    );
    let mut store_keys = keys(&scanned["stores"][0]);
    store_keys.push("repository".to_string());
    store_keys.sort();
    assert_eq!(store_keys, keys(&fixture["stores"][0]));
    assert_eq!(
        keys(&scanned["stores"][0]["index"]),
        keys(&fixture["stores"][0]["index"])
    );
}

/// [behaviour] Store and listing bounds skip the root that crosses them
/// whole; which stores are kept does not depend on listing order.
#[test]
fn store_and_listing_bounds_skip_the_crossing_root() {
    let tree = Tree::new("bounds");
    let first = tree.home.join("first");
    let second = tree.home.join("second");
    for name in ["-c", "-a", "-b"] {
        note(&tree.store(&first, name), "a.md", "name: a");
    }
    note(&tree.store(&second, "-d"), "a.md", "name: a");
    let specs = [
        spec("default", RootKind::Default, &first),
        spec(SLOT_A, RootKind::CustomEnv, &second),
    ];
    let small = Limits {
        entries_per_folder: 10,
        stores: 3,
        head_bytes: 64,
    };
    let managed = tree.base.join("managed.json");
    let scanned = scan::scan(&specs, &tree.home, &small, &managed, true);
    assert_eq!(scanned.stores.len(), 3);
    assert_eq!(scanned.roots[1].skipped, Some(SkipReason::TooManyStores));
    let tiny = Limits {
        entries_per_folder: 2,
        ..small
    };
    let scanned = scan::scan(&specs, &tree.home, &tiny, &managed, true);
    assert_eq!(scanned.roots[0].skipped, Some(SkipReason::TooManyEntries));
    assert_eq!(scanned.roots[1].skipped, None);
    assert_eq!(scanned.stores.len(), 1);
}

/// [privacy] Free text with a path, URL, email address or credential is
/// dropped whole; ordinary text is kept.
#[test]
fn free_text_drops_paths_urls_emails_and_credentials() {
    for sensitive in [
        "creds in ~/work/acme-client/.env",
        "see /Volumes/Clients/acme",
        "under /private/var/db",
        r"C:\Users\me",
        "ask jane.doe@customer.example",
        "write to jane.doe@customer.example/notes",
        "owner [jane@customer.example]",
        "board at https://grafana.example.com/d/abc",
        "dir=/Volumes/Clients/acme",
        "HOME=~/work/acme-client",
        "at:/opt/acme/keys",
        "{/srv/acme/data}",
        r"at=C:\Users\me",
        "config=/private/var/example",
        "staging key sk-ant-api03-abcdefghijklmnop",
        "token ghp_abcdefghijklmnopqrstuvwxyz0123",
        "AKIAABCDEFGHIJKLMNOP",
        "xoxb-1234567890-abcdefghijkl",
        "id 3f1e2d4c5b6a79880716253443526170819a8b7c",
    ] {
        assert!(sensitive_text(sensitive), "{sensitive}");
        assert_eq!(checked(sensitive, 200), None, "{sensitive}");
    }
    for plain in [
        "Prefer short answers",
        "use and/or when unsure",
        "release notes for v0.1.276 (2026-12-07)",
        "call /context before asking",
        "feedback_2026-12-07_landing-review",
        "asia-pacific-region rollout",
        "pin lodash@1.2.3 for now",
        "mention @someone in review",
        "meeting at 10:30",
    ] {
        assert!(!sensitive_text(plain), "{plain}");
        assert_eq!(checked(plain, 200).as_deref(), Some(plain));
    }
}

/// [contract] The text rule keeps or drops exactly the receiver's shared
/// cases, so no text is refused on one side only. Free text then passes the
/// privacy checks (paths, addresses, credentials), which these cases do not
/// trip, and Unicode whitespace is folded to one space: a no-break space or a
/// line separator is sent as a space (the receiver would keep it).
#[test]
fn the_text_rule_matches_the_receivers_shared_cases() {
    assert_eq!(
        sha256_text(PLAIN_TEXT_CASES),
        PLAIN_TEXT_CASES_SHA256,
        "cases edited without the pin"
    );
    let cases: Value = serde_json::from_str(PLAIN_TEXT_CASES).unwrap();
    assert_eq!(cases["schema"], "ottto.plain_text_cases.v1");
    let cases = cases["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let text = case["text"].as_str().unwrap();
        let plain = case["plain"].as_bool().unwrap();
        let why = case["why"].as_str().unwrap();
        assert_eq!(scan::plain_text(text), plain, "{why}");
        let folded = text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(checked(text, 200), plain.then_some(folded), "{why}");
    }
}

/// [privacy] Only a closed, simple frontmatter mapping is read: prose
/// between two rules, a block cut by the head and a bad escape send nothing.
#[test]
fn frontmatter_must_be_a_closed_simple_mapping() {
    let parse = |text: &str, whole| parse_frontmatter(text.as_bytes(), whole);
    let good = parse(
        "---\nname: style # temp\ndescription: 'it''s short'\nmetadata:\n  type: feedback\n---\nbody\n",
        true,
    );
    assert_eq!(
        good,
        Frontmatter {
            name: Some("style".to_string()),
            description: Some("it's short".to_string()),
            note_type: Some(NoteType::Feedback),
        }
    );
    assert_eq!(
        parse("---\nSome prose here.\nname: leaked line\n---\n", true),
        Frontmatter::default(),
        "prose between rules is not frontmatter"
    );
    assert_eq!(
        parse("---\nname: cut\n---", false),
        Frontmatter::default(),
        "a closing line the head cut is not a close"
    );
    assert_eq!(
        parse("---\nname: whole\n---", true).name.as_deref(),
        Some("whole"),
        "the end of the file closes it"
    );
    assert_eq!(
        parse("---\nname: \"a\\nb\"\ndescription: \"open\n---\n", true),
        Frontmatter::default(),
        "a bad escape or an open quote sends nothing"
    );
    assert_eq!(
        parse(
            "---\nname: #draft\ndescription: \"short\" # note\ntype: 'user' # why\n---\n",
            true
        ),
        Frontmatter {
            name: None,
            description: Some("short".to_string()),
            note_type: Some(NoteType::User),
        },
        "a comment-only value is null; a comment after a quote is dropped"
    );
    assert_eq!(
        parse("---\nname:glued\n---\n", true),
        Frontmatter::default(),
        "no space after the colon is not a mapping entry"
    );
    assert_eq!(
        parse("---\nname: Note: keep this\n---\n", true).name,
        None,
        "a plain value holding a mapping separator is not sent"
    );
    assert_eq!(
        parse(
            "---\nname: wraps\n  onto two lines\ntype: user\n---\n",
            true
        ),
        Frontmatter {
            note_type: Some(NoteType::User),
            ..Frontmatter::default()
        },
        "a continued value is not single-line"
    );
}
