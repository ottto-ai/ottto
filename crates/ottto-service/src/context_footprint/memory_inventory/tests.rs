use super::load_rule::LOAD_RULE;
use super::scan::{
    checked, claude_project_folder, parse_frontmatter, sensitive_text, written_text, Frontmatter,
    Limits, RootSpec, LIMITS,
};
use super::wire::*;
use super::*;
use crate::snapshot_client::{config_upload_backend, decode_activity_hint};
use crate::test_scratch;
use serde_json::{json, Value};
use std::fs;

mod auto_compact;
mod scheduled_tasks;

const NAMES_ON_FIXTURE: &str = include_str!(
    "../../../../../fixtures/context-footprint/agent-memory-inventory-v1-names-on.json"
);
const NAMES_OFF_FIXTURE: &str = include_str!(
    "../../../../../fixtures/context-footprint/agent-memory-inventory-v1-names-off.json"
);
/// The receiver's fixtures, byte for byte; it pins the same digests.
const NAMES_ON_FIXTURE_SHA256: &str =
    "63c4393ad5a6622fdf885452d25a49bd234361a0d2b4c47623fb8176a80e53c1";
const NAMES_OFF_FIXTURE_SHA256: &str =
    "163e4ba5b5f13d2c3400362e9d21175034afdddbc7f82b7007247995b5334602";
/// The receiver's shared text-rule cases, byte for byte; it pins the same
/// digest.
const PLAIN_TEXT_CASES: &str =
    include_str!("../../../../../fixtures/context-footprint/plain-text-cases.v1.json");
const PLAIN_TEXT_CASES_SHA256: &str =
    "4288192199e1ca27c77aa5382a3a7f7ccaa46b3b43b483320aec720f4a9f8511";
const SLOT_A: &str = "claude_slot_0123456789abcdef0123456789abcdef";
const SLOT_B: &str = "claude_slot_fedcba9876543210fedcba9876543210";
/// Stands for the Mac's local salt in tests that build a body directly.
const LOCAL_SALT: [u8; 32] = [0x5a; 32];
const ACCEPTED: &str = r#"{"accepted":true,"stores":1,"notes":1}"#;

fn sha256_text(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

/// The settings hint is on. Both scanned roots have a project folder.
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
        t3_idle_compaction: None,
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
                facts: Default::default(),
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
                auto_compact: Some(AutoCompactRow::default()),
                runtime_defaults: Some(RuntimeDefaultsRow::default()),
                last_session_day: Some("2026-12-03".to_string()),
            },
            RootRow {
                facts: Default::default(),
                root_id: SLOT_A.to_string(),
                kind: RootKind::OtttoSlot,
                path: None,
                outside_home: true,
                account_identifier_hash: None,
                organization_identifier_hash: None,
                auto_memory: AutoMemory::default(),
                auto_compact: None,
                runtime_defaults: None,
                last_session_day: None,
            },
            RootRow {
                facts: Default::default(),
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
                auto_compact: Some(AutoCompactRow {
                    window_tokens: Some(400_000),
                    source: Some("claude_code.settings.autoCompactWindow".to_string()),
                    ..Default::default()
                }),
                runtime_defaults: Some(RuntimeDefaultsRow {
                    model: Some("claude-sonnet-4-6".to_string()),
                    reasoning_effort: Some("high".to_string()),
                    reasoning_effort_by_model: BTreeMap::from([(
                        "claude-sonnet-4-6".to_string(),
                        "high".to_string(),
                    )]),
                    fast_mode_enabled: Some(false),
                    idle_compaction_enabled: None,
                    precompute_compaction_enabled: Some(true),
                }),
                last_session_day: Some("2026-12-02".to_string()),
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
        config_in_home: kind == RootKind::Default,
        unavailable: None,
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
        false,
        false,
    );
    let salt = store_salt(&LOCAL_SALT);
    let keys: Vec<String> = scan
        .stores
        .iter()
        .map(|store| salted_store_id(&salt, &store.canonical_dir))
        .collect();
    let bindings = vec![None; keys.len()];
    let pairs = vec![None; specs.len()];
    build_body(
        specs,
        scan,
        &keys,
        &bindings,
        &pairs,
        names_on,
        "machine-a",
        "2026-12-07T10:00:00Z",
    )
    .unwrap()
}

/// [behaviour] Reading the registered roots produces exactly the inventory
/// of the explicit default, managed and external folders, in either labels mode.
#[test]
fn registered_inventory_bytes() {
    let tree = Tree::new("registered-roots");
    populated(&tree);
    let dir = tree.home.join("extra");
    tree.store(&dir, "-second");
    let store = FileClaudeConfigSlotSettingsStore::new(tree.base.join("slots.json"));
    store
        .register_path(1, dir.to_string_lossy().into_owned())
        .unwrap();
    let managed = tree.home.join("managed");
    tree.store(&managed, "-third");
    let status = store
        .register_managed_path(1, managed.to_string_lossy().into_owned())
        .unwrap();
    let expected = [
        spec("default", RootKind::Default, &tree.default_root()),
        spec(
            &status.managed_slots[0].slot_id,
            RootKind::OtttoSlot,
            &managed,
        ),
        spec(&status.external_slots[0].slot_id, RootKind::CustomEnv, &dir),
    ];
    let actual = roots_at(&tree.home, &store).unwrap();
    for names in [true, false] {
        let bytes = |roots: &[RootSpec]| serde_json::to_vec(&body_of(&tree, roots, names)).unwrap();
        assert_eq!(bytes(&actual), bytes(&expected));
    }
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
    assert_eq!(store.index.limit_rule, Some(LOAD_RULE));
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
    assert_eq!(
        paths.description, None,
        "another home folder drops the field"
    );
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

fn frontmatter_value_with_credential_at_cut(max_chars: usize) -> String {
    let word = "a1b2c3d4-e5f6g7h8-i9j0k1l2";
    let padding = "a".repeat(max_chars - word.len() - 1);
    format!("{padding} {word}-word")
}

#[test]
fn truncated_frontmatter_name_is_checked_for_credentials() {
    let tree = Tree::new("name-cut");
    let root = tree.default_root();
    let memory = tree.store(&root, "-home-me-repo");
    let name = frontmatter_value_with_credential_at_cut(128);
    note(
        &memory,
        "a.md",
        &format!("name: {name}\ndescription: Safe note"),
    );
    let body = body_of(&tree, &[spec("default", RootKind::Default, &root)], true);
    let row = &body.stores[0].notes[0];
    assert_eq!(row.name, None);
    assert_eq!(row.description.as_deref(), Some("Safe note"));
}

#[test]
fn truncated_frontmatter_description_is_checked_for_credentials() {
    let tree = Tree::new("description-cut");
    let root = tree.default_root();
    let memory = tree.store(&root, "-home-me-repo");
    let description = frontmatter_value_with_credential_at_cut(200);
    note(
        &memory,
        "a.md",
        &format!("name: Safe note\ndescription: {description}"),
    );
    let body = body_of(&tree, &[spec("default", RootKind::Default, &root)], true);
    let row = &body.stores[0].notes[0];
    assert_eq!(row.name.as_deref(), Some("Safe note"));
    assert_eq!(row.description, None);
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
    let salted = salted_store_id(&store_salt(&LOCAL_SALT), &memory.canonicalize().unwrap());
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
    hint_extra(names, contract, json!({}))
}

/// [`hint`] with the `extra` hint keys set.
fn hint_extra(names: bool, contract: bool, extra: Value) -> ActivityHintResponse {
    let mut hint = json!({
        "source": "claude_code", "server_time": "2026-12-07T00:00:00Z",
        "record_count_15m": 0, "record_count_24h": 0,
        "local_usage_reconciliation_enabled": true, "backfill_window_days": 183,
        "recommended_scan_after": "2026-12-07T00:05:00Z",
        "session_titles_enabled": names, "workspace_labels_enabled": names,
        "agent_memory_inventory_contract": contract.then_some(SCHEMA),
    });
    for (key, value) in extra.as_object().unwrap() {
        hint[key] = value.clone();
    }
    decode_activity_hint(hint).unwrap()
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
    pass_hooked(
        tree,
        hint,
        specs,
        Hooks {
            cwds: Box::new(|| cwds),
            ..Hooks::default()
        },
        now,
        response,
        eligible,
    )
}

/// What a test injects into one `run`: the recent cwds (called mid-pass,
/// after the first record write), the verified owners, a step run while the
/// relay token is minted, and one the receiver runs before it answers.
struct Hooks<'a> {
    identity: &'a str,
    whole_history: bool,
    cwds: Box<dyn FnOnce() -> BTreeMap<String, SystemTime> + 'a>,
    verified: &'a dyn Fn() -> BTreeMap<String, OwnerPair>,
    during_mint: &'a dyn Fn(),
    during_upload: Box<dyn FnOnce() + Send>,
}

impl Default for Hooks<'_> {
    fn default() -> Self {
        Self {
            identity: "synthetic-destination",
            whole_history: false,
            cwds: Box::new(no_cwds),
            verified: &no_owners,
            during_mint: &nothing,
            during_upload: Box::new(nothing),
        }
    }
}

fn nothing() {}

fn no_cwds() -> BTreeMap<String, SystemTime> {
    BTreeMap::new()
}

fn no_owners() -> BTreeMap<String, OwnerPair> {
    BTreeMap::new()
}

fn pass_hooked(
    tree: &Tree,
    hint: &ActivityHintResponse,
    specs: &[RootSpec],
    hooks: Hooks<'_>,
    now: SystemTime,
    response: Option<&'static str>,
    eligible: &dyn Fn() -> bool,
) -> (Outcome, Option<Value>) {
    let specs: Vec<RootSpec> = specs.iter().map(copy_spec).collect();
    let (client, server) = match response {
        Some(body) => {
            let (client, address, server) = stub_receiver(body, hooks.during_upload);
            (client, Some((address, server)))
        }
        None => (
            SnapshotApiClient::new("http://127.0.0.1:9".to_string()),
            None,
        ),
    };
    let during_mint = hooks.during_mint;
    let mint_ok = || -> Result<String> {
        during_mint();
        Ok("synthetic-relay".to_string())
    };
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
        identity: hooks.identity,
        home: &tree.home,
        machine_id: "machine-a",
        hint,
        policy: SnapshotUploadPolicy::from_hint(hint),
        whole_history: hooks.whole_history,
    };
    let outcome = run(
        &pass,
        || Ok(specs),
        hooks.cwds,
        hooks.verified,
        now,
        &tree.base.join("managed.json"),
    );
    // A stub the pass never called is released by an empty connection.
    let request = server.and_then(|(address, server)| {
        drop(std::net::TcpStream::connect(address));
        server.join().unwrap()
    });
    (outcome, request.map(request_body))
}

/// A receiver that answers one upload with `body`, after `before_answer`;
/// its thread returns the request, or None for a connection that sent
/// nothing.
fn stub_receiver(
    body: &'static str,
    before_answer: Box<dyn FnOnce() + Send>,
) -> (
    SnapshotApiClient,
    std::net::SocketAddr,
    std::thread::JoinHandle<Option<String>>,
) {
    stub_status("200 OK", body, before_answer)
}

/// [`stub_receiver`] answering with HTTP `status` (`"429 Too Many Requests"`).
fn stub_status(
    status: &'static str,
    body: &'static str,
    before_answer: Box<dyn FnOnce() + Send>,
) -> (
    SnapshotApiClient,
    std::net::SocketAddr,
    std::thread::JoinHandle<Option<String>>,
) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let client = SnapshotApiClient::new(format!("http://{address}"));
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().ok()?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let mut request = Vec::new();
        let mut buffer = [0u8; 8192];
        let complete = |request: &[u8]| {
            let end = request
                .windows(4)
                .position(|window| window == b"\r\n\r\n")?;
            let length = String::from_utf8_lossy(&request[..end])
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            (request.len() >= end + 4 + length).then_some(())
        };
        while complete(&request).is_none() {
            let read = stream.read(&mut buffer).ok()?;
            if read == 0 {
                return None;
            }
            request.extend_from_slice(&buffer[..read]);
        }
        before_answer();
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .ok()?;
        Some(crate::snapshot_sync::decoded_http_request(&request))
    });
    (client, address, server)
}

fn copy_spec(root: &RootSpec) -> RootSpec {
    RootSpec {
        root_id: root.root_id.clone(),
        kind: root.kind,
        dir: root.dir.clone(),
        config_in_home: root.config_in_home,
        unavailable: root.unavailable,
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
        hint: &on,
        policy: SnapshotUploadPolicy::from_hint(&on),
        whole_history: false,
    };
    let outcome = run(
        &pass,
        || Ok(specs),
        BTreeMap::new,
        &no_owners,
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
    let scanned = scan::scan(&specs, &tree.home, &LIMITS, &managed, true, false, false);
    // Past the file system's timestamp granularity.
    std::thread::sleep(Duration::from_millis(50));
    note(&memory, "aaa_added.md", "name: added");
    let keys: Vec<String> = scanned
        .stores
        .iter()
        .map(|store| salted_store_id(&store_salt(&LOCAL_SALT), &store.canonical_dir))
        .collect();
    let bindings = vec![None; keys.len()];
    let after = build_body(
        &specs,
        scanned,
        &keys,
        &bindings,
        &[None],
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

/// [privacy] The record holds no account or organization hash, path or
/// folder name: device-salted store ids, repository bindings and the config
/// folder ids that held them. Uninstall removes it with the support folder.
#[test]
fn the_record_holds_nothing_account_derived() {
    let tree = Tree::new("record-contents");
    let slot = tree
        .home
        .join("Library/Application Support/Ottto/claude-accounts")
        .join(SLOT_A);
    let memory = tree.store(&slot, "-x-repo");
    note(&memory, "a.md", "name: a");
    owner_config_file(&slot, "fixture-account");
    let (account, organization) = owner("fixture-account");
    let verified = || BTreeMap::from([(SLOT_A.to_string(), owner("fixture-account"))]);
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let (outcome, request) = pass_hooked(
        &tree,
        &hint(true, true),
        &[spec(SLOT_A, RootKind::OtttoSlot, &slot)],
        Hooks {
            verified: &verified,
            ..Hooks::default()
        },
        t0,
        Some(ACCEPTED),
        &|| true,
    );
    assert_eq!(outcome.status, "uploaded");
    assert_eq!(
        request.unwrap()["config_roots"][0]["account_identifier_hash"],
        account
    );
    let record = record_path(&tree.support);
    let text = fs::read_to_string(&record).unwrap();
    for absent in [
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

fn owner(account: &str) -> OwnerPair {
    (
        billing_identity_hash("anthropic", "account", account).unwrap(),
        billing_identity_hash("anthropic", "organization", "fixture-organization").unwrap(),
    )
}

fn owner_config_file(dir: &Path, account: &str) {
    fs::write(
        dir.join(".claude.json"),
        json!({"oauthAccount": {
            "accountUuid": account,
            "organizationUuid": "fixture-organization",
            "emailAddress": "someone@example.com",
        }})
        .to_string(),
    )
    .unwrap();
}

/// [privacy] A pair is sent only for an admitted folder whose own config
/// file names the owner the daemon verified for that folder: not on a
/// mismatch, without a verified owner, through a linked config file, or for
/// a skipped folder. The default folder's config file is `~/.claude.json`.
#[test]
fn the_owner_pair_needs_the_verified_owner_in_the_folders_own_config() {
    use std::os::unix::fs::symlink;
    let tree = Tree::new("owner-proof");
    let slot = tree.home.join("slot");
    note(&tree.store(&slot, "-x-repo"), "a.md", "name: a");
    note(
        &tree.store(&tree.default_root(), "-x-home"),
        "a.md",
        "name: a",
    );
    let specs = [
        spec("default", RootKind::Default, &tree.default_root()),
        spec(SLOT_A, RootKind::OtttoSlot, &slot),
        spec(SLOT_B, RootKind::CustomEnv, &tree.home.join("gone")),
    ];
    let managed = tree.base.join("managed.json");
    let scanned = scan::scan(&specs, &tree.home, &LIMITS, &managed, true, false, false);
    let home = tree.home.canonicalize().unwrap();
    let configs: Vec<Option<PathBuf>> = specs
        .iter()
        .zip(&scanned.roots)
        .map(|(spec, root)| owner_config(spec, root, &home))
        .collect();
    assert_eq!(configs[0], Some(home.join(".claude.json")));
    assert_eq!(configs[2], None, "a skipped folder has no config file");
    let all = |account: &str| {
        [SLOT_A, SLOT_B, "default"]
            .into_iter()
            .map(|id| (id.to_string(), owner(account)))
            .collect::<BTreeMap<_, _>>()
    };
    owner_config_file(&tree.home, "fixture-account");
    owner_config_file(&slot, "fixture-account");
    let proven = Some(owner("fixture-account"));
    assert_eq!(
        proven_pairs(&specs, &configs, &all("fixture-account")),
        vec![proven.clone(), proven, None]
    );
    assert_eq!(
        proven_pairs(&specs, &configs, &all("other-account")),
        vec![None, None, None],
        "the config names another owner than the verified one"
    );
    assert_eq!(
        proven_pairs(&specs, &configs, &BTreeMap::new()),
        vec![None, None, None],
        "no verified owner"
    );
    owner_config_file(&tree.outside, "fixture-account");
    fs::remove_file(slot.join(".claude.json")).unwrap();
    symlink(tree.outside.join(".claude.json"), slot.join(".claude.json")).unwrap();
    assert_eq!(
        proven_pairs(&specs, &configs, &all("fixture-account"))[1],
        None,
        "a linked config file is not read"
    );
}

/// [privacy] A proof that changes during the pass leaves the pair out of
/// the body (never another pair); one that changes while the token is
/// minted stops the upload.
#[test]
fn an_owner_change_during_the_pass_sends_no_pair() {
    let tree = Tree::new("owner-change");
    let slot = tree.home.join("slot");
    note(&tree.store(&slot, "-x-repo"), "a.md", "name: a");
    owner_config_file(&slot, "fixture-account");
    let specs = [spec(SLOT_A, RootKind::OtttoSlot, &slot)];
    let on = hint(true, true);
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    // The verified owner from the `from`th read on is another account.
    let calls = std::cell::Cell::new(0);
    let calls = &calls;
    let changing = |from: usize| {
        calls.set(0);
        move || {
            calls.set(calls.get() + 1);
            let account = if calls.get() >= from {
                "other-account"
            } else {
                "fixture-account"
            };
            BTreeMap::from([(SLOT_A.to_string(), owner(account))])
        }
    };
    let pass = |now, verified: &dyn Fn() -> BTreeMap<String, OwnerPair>| {
        pass_hooked(
            &tree,
            &on,
            &specs,
            Hooks {
                verified,
                ..Hooks::default()
            },
            now,
            Some(ACCEPTED),
            &|| true,
        )
    };
    let (outcome, request) = pass(t0, &changing(usize::MAX));
    assert_eq!(outcome.status, "uploaded");
    assert_eq!(
        request.unwrap()["config_roots"][0]["account_identifier_hash"],
        owner("fixture-account").0
    );
    let (outcome, request) = pass(t0 + 7 * HOUR, &changing(2));
    assert_eq!(outcome.status, "uploaded");
    let request = request.unwrap();
    let root = &request["config_roots"][0];
    assert_eq!(root["account_identifier_hash"], Value::Null);
    assert_eq!(root["organization_identifier_hash"], Value::Null);
    let (outcome, request) = pass(t0 + 14 * HOUR, &changing(3));
    assert_eq!(outcome.status, "owner_changed");
    assert!(request.is_none(), "nothing sent");
}

/// [privacy] Forgetting an account while a pass runs: that pass sends and
/// writes nothing, the record drops the folder's store binding (and the
/// last body's digest) at once, and it stays dropped when the next upload
/// is refused.
#[test]
fn forgetting_an_account_prunes_the_record_now_and_stops_the_pass() {
    let tree = Tree::new("forget");
    let repo = tree.home.join("work").join("example-repo");
    fs::create_dir_all(&repo).unwrap();
    run_git(&repo, &["init", "-q"]);
    let main = repository_main_checkout(&repo).unwrap();
    let folder = claude_project_folder(&main).unwrap();
    let slot = tree.home.join("slot");
    let memory = tree.store(&slot, &folder);
    note(&memory, "a.md", "name: a");
    populated(&tree);
    let specs = [
        spec("default", RootKind::Default, &tree.default_root()),
        spec(SLOT_A, RootKind::OtttoSlot, &slot),
    ];
    let on = hint(true, true);
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let cwds = BTreeMap::from([(repo.to_string_lossy().to_string(), t0)]);
    let (outcome, _) = pass_once(&tree, &on, &specs, cwds, t0, true);
    assert_eq!(outcome.status, "uploaded");
    let record = Record::load(&record_path(&tree.support));
    assert_eq!(record.bindings.len(), 1);
    assert!(record
        .bindings
        .values()
        .all(|binding| binding.roots == vec![SLOT_A.to_string()]));

    // Forgotten mid-pass (after the pass read the registry and scanned),
    // with a change to send: no mint, no upload, no write; the binding is
    // gone at once.
    note(&memory, "b.md", "name: b");
    let forget = || -> BTreeMap<String, SystemTime> {
        forget_root(&tree.support, SLOT_A);
        let pruned = Record::load(&record_path(&tree.support));
        assert!(pruned.bindings.is_empty(), "pruned at once");
        assert!(pruned.body_sha256.is_empty());
        BTreeMap::new()
    };
    let (outcome, request) = pass_hooked(
        &tree,
        &on,
        &specs,
        Hooks {
            cwds: Box::new(forget),
            ..Hooks::default()
        },
        t0 + 7 * HOUR,
        None,
        &|| true,
    );
    assert_eq!(outcome.status, "stopped");
    assert!(request.is_none());
    assert!(Record::load(&record_path(&tree.support))
        .bindings
        .is_empty());

    // The registry no longer lists it; the next upload is refused and the
    // record still holds nothing of it.
    let refused = r#"{"accepted":false,"reason":"invalid"}"#;
    let (outcome, request) = pass_with(
        &tree,
        &on,
        &specs[..1],
        BTreeMap::new(),
        t0 + 14 * HOUR,
        Some(refused),
        &|| true,
    );
    assert_eq!(outcome.status, "not_accepted");
    assert!(!request.unwrap().to_string().contains(SLOT_A));
    let record = Record::load(&record_path(&tree.support));
    assert!(record.bindings.is_empty());
    assert!(record.body_sha256.is_empty());
}

/// [privacy] Uninstall during a pass: from the fence on, the pass mints,
/// sends and writes nothing, so it never recreates the support folder,
/// whether the fence lands mid-scan, while the token is minted or during
/// the upload (the accepted record is not written).
#[test]
fn a_pass_stopped_by_uninstall_never_recreates_the_support_folder() {
    let uninstall = |support: &Path| {
        fence_for_uninstall(support);
        fs::remove_dir_all(support).unwrap();
    };
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let on = hint(true, true);

    let tree = Tree::new("uninstall-scan");
    populated(&tree);
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let (outcome, request) = pass_hooked(
        &tree,
        &on,
        &specs,
        Hooks {
            cwds: Box::new(|| -> BTreeMap<String, SystemTime> {
                uninstall(&tree.support);
                BTreeMap::new()
            }),
            ..Hooks::default()
        },
        t0,
        None,
        &|| true,
    );
    assert_eq!(outcome.status, "stopped");
    assert!(request.is_none());
    assert!(!tree.support.exists());
    let (outcome, _) = pass_once(&tree, &on, &specs, BTreeMap::new(), t0 + 7 * HOUR, false);
    assert_eq!(outcome.status, "stopped", "for the rest of the process");
    assert!(!tree.support.exists());

    let tree = Tree::new("uninstall-mint");
    populated(&tree);
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let (outcome, request) = pass_hooked(
        &tree,
        &on,
        &specs,
        Hooks {
            during_mint: &|| uninstall(&tree.support),
            ..Hooks::default()
        },
        t0,
        Some(ACCEPTED),
        &|| true,
    );
    assert_eq!(outcome.status, "stopped");
    assert!(request.is_none(), "nothing sent");
    assert!(!tree.support.exists());

    let tree = Tree::new("uninstall-upload");
    populated(&tree);
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let support = tree.support.clone();
    let (outcome, request) = pass_hooked(
        &tree,
        &on,
        &specs,
        Hooks {
            during_upload: Box::new(move || uninstall(&support)),
            ..Hooks::default()
        },
        t0,
        Some(ACCEPTED),
        &|| true,
    );
    assert_eq!(outcome.status, "uploaded");
    assert!(request.is_some());
    assert!(!tree.support.exists(), "the record is not written back");
}

/// [privacy] A logout during a pass ends it: nothing is minted or sent
/// after it and the record is not settled; the next pass runs as usual.
#[test]
fn a_logout_during_the_pass_sends_nothing() {
    let tree = Tree::new("logout");
    populated(&tree);
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let on = hint(true, true);
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let (outcome, request) = pass_hooked(
        &tree,
        &on,
        &specs,
        Hooks {
            cwds: Box::new(|| -> BTreeMap<String, SystemTime> {
                end_passes(&tree.support);
                BTreeMap::new()
            }),
            ..Hooks::default()
        },
        t0,
        None,
        &|| true,
    );
    assert_eq!(outcome.status, "stopped");
    assert!(request.is_none(), "no mint, no upload");
    let (outcome, request) = pass_hooked(
        &tree,
        &on,
        &specs,
        Hooks {
            during_mint: &|| end_passes(&tree.support),
            ..Hooks::default()
        },
        t0 + 7 * HOUR,
        Some(ACCEPTED),
        &|| true,
    );
    assert_eq!(outcome.status, "stopped");
    assert!(request.is_none(), "nothing sent");
    let record = Record::load(&record_path(&tree.support));
    assert!(record.body_sha256.is_empty() && record.posted_at.is_none());
    let (outcome, _) = pass_once(&tree, &on, &specs, BTreeMap::new(), t0 + 14 * HOUR, true);
    assert_eq!(outcome.status, "uploaded");
}

/// [contract] A config file's owner pair is its `oauthAccount`, hashed with
/// `billing_identity_hash`: both UUIDs or no pair, never the email, and
/// never through a link.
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
    let linked = tree.base.join("linked.json");
    let target = tree.base.join("target.json");
    fs::write(
        &target,
        json!({"oauthAccount": {
            "accountUuid": "fixture-account",
            "organizationUuid": "fixture-organization",
        }})
        .to_string(),
    )
    .unwrap();
    std::os::unix::fs::symlink(&target, &linked).unwrap();
    assert_eq!(owner_pair(&linked), None, "never through a link");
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
                roots: vec!["default".to_string()],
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

/// [behaviour] The saved repository record is used for the account it was saved
/// under and for one that takes this Mac's whole history; for any other a store
/// gets its repository once the folder is used again.
#[test]
fn the_saved_repository_is_used_only_for_the_account_it_was_saved_under() {
    let tree = Tree::new("binding-account");
    let repo = tree.home.join("work").join("example-repo");
    fs::create_dir_all(&repo).unwrap();
    run_git(&repo, &["init", "-q"]);
    let main = repository_main_checkout(&repo).unwrap();
    let folder = claude_project_folder(&main).unwrap();
    let memory = tree.store(&tree.default_root(), &folder);
    note(&memory, "a.md", "name: a");
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let on = hint(true, true);
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let cwds = || BTreeMap::from([(repo.to_string_lossy().to_string(), t0)]);
    let (first, _) = pass_once(&tree, &on, &specs, cwds(), t0, true);
    assert_eq!(first.status, "uploaded");
    let saved = fs::read(record_path(&tree.support)).unwrap();

    for (whole_history, used_again) in [(false, false), (false, true), (true, false)] {
        fs::write(record_path(&tree.support), &saved).unwrap();
        let hooks = Hooks {
            identity: "next-destination",
            whole_history,
            cwds: Box::new(move || if used_again { cwds() } else { no_cwds() }),
            ..Hooks::default()
        };
        let later = t0 + 7 * HOUR;
        let (outcome, request) =
            pass_hooked(&tree, &on, &specs, hooks, later, Some(ACCEPTED), &|| true);
        assert_eq!(outcome.status, "uploaded");
        let request = request.unwrap();
        let repository = &request["stores"][0]["repository"];
        assert_eq!(
            repository["workspace_hash"].is_string(),
            whole_history || used_again,
            "{repository}"
        );
    }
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
        hint: &on,
        policy: SnapshotUploadPolicy::from_hint(&on),
        whole_history: false,
    };
    let managed = tree.base.join("managed.json");
    // The key pattern's scratch memory is shared by all threads and kept: while
    // another test uses it, this thread gets a new one, which no warm-up prevents.
    let (outcome, stats) = crate::retry_allocation_probe::measure(|| {
        let specs: Vec<RootSpec> = specs.iter().map(copy_spec).collect();
        crate::key_shapes::without_the_rule(|| {
            run(
                &pass,
                || Ok(specs),
                BTreeMap::new,
                &no_owners,
                now,
                &managed,
            )
        })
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
        spec(SLOT_A, RootKind::OtttoSlot, &escaped),
        spec(SLOT_B, RootKind::CustomEnv, &slot),
    ];
    let settings = json!({
        "model": "claude-sonnet-4-6",
        "modelSettings": {"claude-sonnet-4-6": {"effortLevel": "high"}},
        "autoCompactWindow": 400000, "fastMode": false, "precomputeCompactionEnabled": true,
    });
    fs::write(slot.join("settings.json"), settings.to_string()).unwrap();
    let body = auto_compact::inventory(&tree, &specs, true);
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
    for index in 0..specs.len() {
        for field in ["auto_compact", "runtime_defaults"] {
            assert_eq!(
                scanned["config_roots"][index].get(field),
                fixture["config_roots"][index].get(field),
            );
        }
    }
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
    let scanned = scan::scan(&specs, &tree.home, &small, &managed, true, false, false);
    assert_eq!(scanned.stores.len(), 3);
    assert_eq!(scanned.roots[1].skipped, Some(SkipReason::TooManyStores));
    let tiny = Limits {
        entries_per_folder: 2,
        ..small
    };
    let scanned = scan::scan(&specs, &tree.home, &tiny, &managed, true, false, false);
    assert_eq!(scanned.roots[0].skipped, Some(SkipReason::TooManyEntries));
    assert_eq!(scanned.roots[1].skipped, None);
    assert_eq!(scanned.stores.len(), 1);
}

/// [privacy] A file, folder or task name with a path, URL, email address or
/// credential is dropped whole; an ordinary one is kept.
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
        // Known by the start and twenty signs in all, without a digit.
        "github_pat_abcdefghi",
        "sk-abcdefghijklmnopq",
        "hf_abcdefghijklmnopq",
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

/// [privacy] A name or description a person wrote keeps its links, paths and
/// addresses, shows the home folder as `~`, and is dropped whole when it holds
/// a key, a password or another home folder.
#[test]
fn written_text_keeps_links_paths_and_addresses_but_no_secret() {
    let home = Path::new("/Users/example");
    let sent = |text: &str| written_text(text, 200, home);
    for text in [
        "Ask support@example.com when an import fails",
        "Dana (dana@example.com) owns the invoices report",
        "API reference: https://docs.example.com/orders",
        "Every morning: read https://status.example.com/?page=2#today and write a summary",
        "Deploy steps for the shop are in /srv/shop/deploy.md",
        "Run the check with ~/bin/check-prices before every release",
        "Notes are in ~/projects/shop/release-2026-12-07-final.md",
        "Read https://docs.example.com/order%20list and https://example.com/%D7%90",
        "Clone git@git.example.com:shop/orders.git first",
        "pin lodash@1.2.3 for now",
        "Prefer small commits and run the tests first",
    ] {
        assert_eq!(sent(text).as_deref(), Some(text));
    }
    for (text, short) in [
        (
            "Output goes to /Users/example/work/shop/dist",
            "Output goes to ~/work/shop/dist",
        ),
        (
            "DIR=/Users/example/a, then (/Users/example/b)",
            "DIR=~/a, then (~/b)",
        ),
    ] {
        assert_eq!(sent(text).as_deref(), Some(short));
    }
    let sentence = format!("Everything is under {}.", home.display());
    assert_eq!(sent(&sentence).as_deref(), Some("Everything is under ~."));
    for text in [
        // Keys and passwords, alone and in links.
        "Use api_key=7f3k9d2m5q8w1x4z for the test shop",
        "Staging token is ghp_0123456789abcdefghijABCDEFGHIJ0123",
        "Order 5b2c9e14-7d3a-4f60-9c1e-2a8b6d0f4e35 is the test order",
        "Database: postgres://dana:secret@db.example.com/shop",
        "Database: postgres://dana:se=cr,et@db.example.com/shop",
        "Database: dana:secret@db.example.com/shop",
        "Post to https://hooks.example.com/services/x7Kp2mQ9vL4nR8sT1wY6zB3d",
        "Post to https://hooks.example.com/x7Kp2mQ9vL4nR8sT1wY6zB3d/send",
        "Open https://share.example.com/doc#x7Kp2mQ9vL4nR8sT1wY6zB3d",
        "Open https://share.example.com/doc#key=ab12",
        "Open https://share.example.com/ya29.abcdefghijklmno",
        "Report: https://example.com/report?token=ab12cd34",
        "Report: https://example.com/report?page=2&SIG=ab12cd34",
        "Call https://meet.example.com/j/123?pwd=ab12",
        "Call //meet.example.com/j/123?PWD=ab12",
        "Sign in with password=fictional",
        // The same behind other signs or an encoding.
        "Open https://share.example.com/\u{201c}a1b2c3d4e5f6g7h8i9j0k1l2\u{201d}",
        "Open https://dana:secret\u{FF20}db.example.com",
        "Open https://example.com/report?to%6Ben=ab12",
        "Open https://dana:secret%40db.example.com",
        "Output goes to %2FUsers%2Fexample%2Fshop",
        // Another home folder, or this one inside a longer path or name.
        "Old copy is in /Users/someone/shop",
        "Old copy is in /Volumes/disk/Users/example/shop",
        "Old copy is in /home/sam/shop",
        r"Old copy is in C:\Users\me",
        "Open file:///Users/example/shop/index.html",
        "/Users/example/a and /Users/someone/b",
        // Claude Code's folder names spell the home folder.
        "see ~/.claude/projects/-Users-example-shop/memory",
        "see \u{201c}-Users-example-shop\u{201d}",
    ] {
        assert_eq!(sent(text), None, "{text}");
    }
    // A folder beside the home folder whose name starts the same.
    for longer in ["2", ".old", "-old"] {
        let text = format!("Old copy is in {}{longer}/shop", home.display());
        assert_eq!(sent(&text), None, "{text}");
    }
}

/// [privacy] The limit counts the text that is sent, after the home folder is
/// shortened, and a key the cut would leave bare still drops the text.
#[test]
fn written_text_is_cut_after_the_home_folder_is_shortened() {
    let home = Path::new("/Users/example");
    let end = "/Users/example/shop";
    let text = format!("{} {end}", "d".repeat(200 - "~/shop".len() - 1));
    assert!(text.chars().count() > 200);
    let sent = written_text(&text, 200, home).unwrap();
    assert_eq!(sent.chars().count(), 200);
    assert!(sent.ends_with(" ~/shop"));

    let key = "a1b2c3d4-e5f6g7h8-i9j0k1l2";
    let text = format!("{} {key}", "d".repeat(220));
    assert_eq!(written_text(&text, 200, home), None, "a key after the cut");
    let text = format!("~ {} {key}-word", "d".repeat(200 - key.len() - 3));
    assert_eq!(written_text(&text, 200, home), None);
    let text = text.replacen('~', "/Users/example", 1);
    assert_eq!(written_text(&text, 200, home), None);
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
    let parse =
        |text: &str, whole| parse_frontmatter(text.as_bytes(), whole, Path::new("/Users/example"));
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

/// [privacy] A memory folder swapped after it was admitted is not read: the
/// note listing finds another folder at the path and lists nothing (the
/// store is cut), and the swapped-in notes never reach the body.
#[test]
fn a_folder_swapped_after_admission_is_not_listed() {
    let tree = Tree::new("swap");
    let memory = populated(&tree);
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let managed = tree.base.join("managed.json");
    let scanned = scan::scan(&specs, &tree.home, &LIMITS, &managed, true, false, false);
    let admitted = scanned.stores[0].dir_id;
    let real = memory.canonicalize().unwrap();
    assert!(scan::same_dir(&real, admitted));
    fs::rename(&memory, tree.base.join("moved")).unwrap();
    fs::create_dir(&memory).unwrap();
    note(&memory, "project_swapped.md", "name: swapped in");
    assert!(!scan::same_dir(&real, admitted));
    let keys: Vec<String> = scanned
        .stores
        .iter()
        .map(|store| salted_store_id(&store_salt(&LOCAL_SALT), &store.canonical_dir))
        .collect();
    let bindings = vec![None; keys.len()];
    let body = build_body(
        &specs,
        scanned,
        &keys,
        &bindings,
        &[None],
        true,
        "machine-a",
        "2026-12-07T10:00:00Z",
    )
    .unwrap();
    assert_eq!(body.stores[0].notes, Vec::new());
    assert!(body.stores[0].notes_truncated);
    assert!(!serde_json::to_string(&body).unwrap().contains("swapped"));
}

/// [privacy] Names on: a note name or description that holds a Claude project
/// folder name, which spells a home folder, is not sent; the serialized body
/// holds none of it, and ordinary values still pass, addresses included.
#[test]
fn names_on_drops_project_folder_names_and_keeps_addresses() {
    let tree = Tree::new("names-text");
    let memory = tree.store(&tree.default_root(), "-home-me-repo");
    let dropped = [
        ("a.md", "name: see projects/-Users-me-private-repo/memory"),
        (
            "b.md",
            "description: notes in .claude\\projects\\-home-me-repo",
        ),
        ("c.md", "description: see ref:projects/-Users-example-repo"),
        ("d.md", "name: from -Users-alice-work-acme"),
    ];
    for (file, frontmatter) in dropped {
        note(&memory, file, frontmatter);
    }
    note(
        &memory,
        "z.md",
        "name: ask ü@exämple.de\ndescription: See projects/shop",
    );
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let body = body_of(&tree, &specs, true);
    let notes = &body.stores[0].notes;
    assert_eq!(notes.len(), dropped.len() + 1, "every file is listed");
    for row in &notes[..dropped.len()] {
        assert_eq!(
            (&row.name, &row.description),
            (&None, &None),
            "{}",
            row.file
        );
    }
    let kept = &notes[dropped.len()];
    assert_eq!(kept.name.as_deref(), Some("ask ü@exämple.de"));
    assert_eq!(kept.description.as_deref(), Some("See projects/shop"));
    let text = serde_json::to_string(&body).unwrap();
    for forbidden in ["-Users-", "-home-me", "ref:", "alice"] {
        assert!(!text.contains(forbidden), "{forbidden}");
    }
}

/// [privacy] The check for file, folder and task names finds an address with
/// non-ASCII parts, a full-width `＠` or an encoded top-level part.
#[test]
fn a_name_check_finds_project_references_and_international_addresses() {
    for sensitive in [
        "see projects/shop/memory",
        "ask ü@exämple.de",
        "用户@例子.中国 owns this",
        "mail jane＠example．com",
        "write to ivan@пример.рф",
        "send to a@b.xn--p1ai",
        "write to jose\u{301}@example.com",
        "ask jane!@example.com",
        "mail ana@exa\u{301}mple.org",
        "ask jane=@example.com",
        "ask jane*@example.com",
        "mail \u{201c}ana@b.xn--p1ai\u{201d} today",
        "mail \u{201c}ana@example.com\u{201d}",
        "mail ana@intranet.q\u{301}",
        "mail \u{201c}ana@b.xn--p1ai\u{201d}\u{2014}today",
        "write to \u{ab}ana@example.org\u{bb}, then",
        "write to ana@col\u{b7}legi.cat",
        "mail ana@b.xn--p1ai\u{276f} now",
    ] {
        assert!(sensitive_text(sensitive), "{sensitive}");
    }
    for plain in [
        "keep projects tidy",
        "pin lodash@1.2.3 for now",
        "mention @someone in review",
        "pass --home-dir here",
    ] {
        assert_eq!(checked(plain, 200).as_deref(), Some(plain), "{plain}");
    }
}

/// [contract] At most the receiver's 64 config folders are sent, each id
/// once (the first kept); the rest are left out of the body.
#[test]
fn config_folders_are_unique_and_within_the_receivers_bound() {
    let dir = |n: usize| PathBuf::from(format!("/nonexistent/{n}"));
    let id = |n: usize| format!("claude_slot_{n:032x}");
    let mut specs: Vec<RootSpec> = (0..70)
        .map(|n| spec(&id(n), RootKind::CustomEnv, &dir(n)))
        .collect();
    specs.insert(1, spec(&id(0), RootKind::CustomEnv, &dir(999)));
    let kept = within_receiver_bounds(specs);
    assert_eq!(kept.len(), MAX_CONFIG_ROOTS);
    let ids: BTreeSet<&str> = kept.iter().map(|spec| spec.root_id.as_str()).collect();
    assert_eq!(ids.len(), MAX_CONFIG_ROOTS);
    assert_eq!(kept[0].dir, dir(0));
    assert_eq!(kept[1].root_id, id(1));
}

/// [behaviour] A grant that drops Claude and Pi pauses both even when the
/// memory inventory record cannot be erased; the periodic source turn
/// erases it once it can.
#[test]
fn a_failed_record_erasure_does_not_stop_a_grant_drop() {
    use ottto_core::LocalDeviceBinding;
    let tree = Tree::new("grant-drop");
    fs::create_dir_all(tree.support.join("snapshots")).unwrap();
    let record = record_path(&tree.support);
    fs::create_dir_all(record.join("blocked")).unwrap();
    let device = |sources: &[&str]| LocalDeviceBinding {
        device_id: "device-a".to_string(),
        machine_id: None,
        sources: sources.iter().map(|source| source.to_string()).collect(),
    };
    crate::snapshot_sync::disable_sources_dropped_from_grant(
        &tree.support,
        &device(&["claude_code", "pi"]),
        &device(&[]),
    )
    .unwrap();
    for source in [SnapshotSource::ClaudeCode, SnapshotSource::Pi] {
        assert!(
            crate::snapshot_sync::source_paused(&tree.support, source),
            "{source:?}"
        );
    }
    fs::remove_dir_all(&record).unwrap();
    fs::write(&record, "{}").unwrap();
    crate::snapshot_sync::resume_reconnected_sources(&tree.support);
    assert!(!record.exists());
}

/// [privacy] The lifecycle is the last check before the request starts: a
/// logout while the owners are read again after the mint sends nothing.
#[test]
fn a_logout_during_the_owner_recheck_sends_nothing() {
    let tree = Tree::new("logout-recheck");
    populated(&tree);
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let calls = std::cell::Cell::new(0);
    let verified = || -> BTreeMap<String, OwnerPair> {
        calls.set(calls.get() + 1);
        if calls.get() == 3 {
            end_passes(&tree.support);
        }
        BTreeMap::new()
    };
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let (outcome, request) = pass_hooked(
        &tree,
        &hint(true, true),
        &specs,
        Hooks {
            verified: &verified,
            ..Hooks::default()
        },
        t0,
        Some(ACCEPTED),
        &|| true,
    );
    assert_eq!(calls.get(), 3, "read again after the mint");
    assert_eq!(outcome.status, "stopped");
    assert!(request.is_none(), "nothing sent");
}

/// [privacy] Turning Claude off and on again while a pass uploads: the
/// erased record is not written back by that pass.
#[test]
fn an_off_and_on_during_the_upload_keeps_the_record_erased() {
    let tree = Tree::new("off-on");
    populated(&tree);
    fs::create_dir_all(tree.support.join("snapshots")).unwrap();
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let support = tree.support.clone();
    let off_and_on = move || {
        crate::snapshot_sync::disable_snapshot_source(&support, SnapshotSource::ClaudeCode)
            .unwrap();
        crate::snapshot_sync::reconnect_snapshot_source(&support, SnapshotSource::ClaudeCode)
            .unwrap();
        crate::snapshot_sync::resume_reconnected_sources(&support);
    };
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let (outcome, request) = pass_hooked(
        &tree,
        &hint(true, true),
        &specs,
        Hooks {
            during_upload: Box::new(off_and_on),
            ..Hooks::default()
        },
        t0,
        Some(ACCEPTED),
        &|| true,
    );
    assert_eq!(outcome.status, "uploaded");
    assert!(request.is_some());
    assert!(
        crate::snapshot_sync::source_marker(&tree.support, SnapshotSource::ClaudeCode).is_none()
    );
    assert!(!record_path(&tree.support).exists(), "not written back");
}

/// [privacy] Forgetting an account while its body is uploaded: that upload
/// does not settle the record, and the next harvest sends the body without
/// the folder despite the 6 h ceiling.
#[test]
fn forgetting_an_account_during_the_upload_resends_without_it() {
    let tree = Tree::new("forget-upload");
    populated(&tree);
    let slot = tree.home.join("slot");
    note(&tree.store(&slot, "-x-repo"), "a.md", "name: a");
    let specs = [
        spec("default", RootKind::Default, &tree.default_root()),
        spec(SLOT_A, RootKind::OtttoSlot, &slot),
    ];
    let on = hint(true, true);
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let support = tree.support.clone();
    let (outcome, request) = pass_hooked(
        &tree,
        &on,
        &specs,
        Hooks {
            during_upload: Box::new(move || forget_root(&support, SLOT_A)),
            ..Hooks::default()
        },
        t0,
        Some(ACCEPTED),
        &|| true,
    );
    assert_eq!(outcome.status, "uploaded");
    assert!(request.unwrap().to_string().contains(SLOT_A));
    let record = Record::load(&record_path(&tree.support));
    assert!(record.body_sha256.is_empty() && record.checked_at.is_none());
    let (outcome, request) = pass_once(&tree, &on, &specs[..1], BTreeMap::new(), t0 + MINUTE, true);
    assert_eq!(outcome.status, "uploaded", "despite the ceiling");
    assert!(!request.unwrap().to_string().contains(SLOT_A));
}

/// [privacy] Once uninstall began, forgetting an account writes nothing, so
/// it never recreates the support folder the uninstall removes.
#[test]
fn forgetting_an_account_after_uninstall_began_writes_nothing() {
    let tree = Tree::new("forget-uninstall");
    populated(&tree);
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let (outcome, _) = pass_once(&tree, &hint(true, true), &specs, BTreeMap::new(), t0, true);
    assert_eq!(outcome.status, "uploaded");
    let path = record_path(&tree.support);
    let before = fs::read(&path).unwrap();
    assert!(!Record::load(&path).body_sha256.is_empty());
    fence_for_uninstall(&tree.support);
    forget_root(&tree.support, SLOT_A);
    assert_eq!(fs::read(&path).unwrap(), before, "not rewritten");
    fs::remove_dir_all(&tree.support).unwrap();
    forget_root(&tree.support, SLOT_A);
    assert!(!tree.support.exists());
}

/// [privacy] A forget whose record can be neither rewritten nor deleted is
/// completed by the next pass, which drops every folder the registry no
/// longer lists before it uploads, even when the upload is refused.
#[test]
fn a_prune_that_could_not_be_written_completes_at_the_next_pass() {
    use std::os::unix::fs::PermissionsExt;
    let tree = Tree::new("forget-blocked");
    populated(&tree);
    let path = record_path(&tree.support);
    let folder = path.parent().unwrap().to_path_buf();
    fs::create_dir_all(&folder).unwrap();
    let mut record = Record::default();
    record.bindings.insert(
        "0123456789abcdef".to_string(),
        LedgerBinding {
            repository_hash: "a".repeat(64),
            display_name: Some("example-repo".to_string()),
            roots: vec![SLOT_A.to_string()],
        },
    );
    assert!(record.save(&path));
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o500)).unwrap();
    forget_root(&tree.support, SLOT_A);
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        Record::load(&path).bindings.len(),
        1,
        "neither rewritten nor deleted"
    );
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let refused = r#"{"accepted":false,"reason":"invalid"}"#;
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let (outcome, _) = pass_with(
        &tree,
        &hint(true, true),
        &specs,
        BTreeMap::new(),
        t0,
        Some(refused),
        &|| true,
    );
    assert_eq!(outcome.status, "not_accepted");
    assert!(Record::load(&path).bindings.is_empty());
    assert!(!fs::read_to_string(&path).unwrap().contains("example-repo"));
}

/// [privacy] The lifecycle is read after the last check's own file reads: a
/// forget that lands during them (a folder with no owner pair, so the owner
/// recheck passes) still stops the send.
#[test]
fn a_forget_during_the_last_check_sends_nothing() {
    let tree = Tree::new("forget-check");
    populated(&tree);
    let slot = tree.home.join("slot");
    note(&tree.store(&slot, "-x-repo"), "a.md", "name: a");
    let specs = [
        spec("default", RootKind::Default, &tree.default_root()),
        spec(SLOT_A, RootKind::OtttoSlot, &slot),
    ];
    let checks = std::cell::Cell::new(0);
    let forget_during_the_check = || {
        checks.set(checks.get() + 1);
        if checks.get() == 3 {
            forget_root(&tree.support, SLOT_A);
        }
        true
    };
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let (outcome, request) = pass_with(
        &tree,
        &hint(true, true),
        &specs,
        BTreeMap::new(),
        t0,
        Some(ACCEPTED),
        &forget_during_the_check,
    );
    assert_eq!(checks.get(), 3, "the check after the mint");
    assert_eq!(outcome.status, "stopped");
    assert!(request.is_none(), "nothing sent");
}

/// [privacy] Claude turned off while its record cannot be deleted, then on
/// again: it stays paused until the record is gone, then resumes.
#[test]
fn turning_claude_on_again_first_erases_a_record_a_failed_off_left() {
    use std::os::unix::fs::PermissionsExt;
    let tree = Tree::new("reconnect-erase");
    populated(&tree);
    fs::create_dir_all(tree.support.join("snapshots")).unwrap();
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let (outcome, _) = pass_once(&tree, &hint(true, true), &specs, BTreeMap::new(), t0, true);
    assert_eq!(outcome.status, "uploaded");
    let record = record_path(&tree.support);
    let folder = record.parent().unwrap().to_path_buf();
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o500)).unwrap();
    let off =
        crate::snapshot_sync::disable_snapshot_source(&tree.support, SnapshotSource::ClaudeCode);
    assert!(off.is_err(), "the erasure failed");
    crate::snapshot_sync::reconnect_snapshot_source(&tree.support, SnapshotSource::ClaudeCode)
        .unwrap();
    crate::snapshot_sync::resume_reconnected_sources(&tree.support);
    let marker = || crate::snapshot_sync::source_marker(&tree.support, SnapshotSource::ClaudeCode);
    assert_eq!(marker().as_deref(), Some("reconnect"), "still not resumed");
    assert!(record.exists());
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
    crate::snapshot_sync::resume_reconnected_sources(&tree.support);
    assert!(!record.exists(), "erased first");
    assert!(marker().is_none(), "then resumed");
}

/// [privacy] A forget whose record cannot be read deletes it: a rewrite
/// counts only when the record reads back.
#[test]
fn a_forget_deletes_a_record_it_cannot_read() {
    use std::os::unix::fs::PermissionsExt;
    let tree = Tree::new("forget-unreadable");
    let path = record_path(&tree.support);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut record = Record::default();
    record.bindings.insert(
        "0123456789abcdef".to_string(),
        LedgerBinding {
            repository_hash: "a".repeat(64),
            display_name: Some("example-repo".to_string()),
            roots: vec![SLOT_A.to_string()],
        },
    );
    assert!(record.save(&path));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    assert!(Record::read(&path).is_none(), "unreadable");
    forget_root(&tree.support, SLOT_A);
    assert!(!path.exists(), "deleted, not left behind");
}

/// [off=main] The live opt-in adds just three fields, independently of the
/// compact settings. Missing listings and skipped roots contribute nothing.
#[test]
fn folder_facts_are_additive() {
    let tree = Tree::new("folder-facts");
    let root = tree.default_root();
    fs::create_dir_all(root.join("skills/one")).unwrap();
    fs::write(root.join("skills/one/SKILL.md"), "").unwrap();
    fs::create_dir_all(root.join("agents/nested")).unwrap();
    fs::write(root.join("agents/nested/two.md"), "").unwrap();
    fs::write(root.join("agents/one.md"), "").unwrap();
    fs::write(root.join("agents/other.txt"), "").unwrap();
    std::os::unix::fs::symlink("one.md", root.join("agents/link.md")).unwrap();
    fs::write(root.join("settings.json"), r#"{"pluginConfigs":{"agents-md@builtin":{"options":{"instructionFiles":"claude-md-and-agents-md"}}}}"#).unwrap();
    let other = tree.home.join("other");
    fs::create_dir(&other).unwrap();
    fs::write(other.join("settings.json"), "{").unwrap();
    let specs = [
        spec("default", RootKind::Default, &root),
        spec(SLOT_A, RootKind::CustomEnv, &other),
        spec(SLOT_B, RootKind::CustomEnv, &tree.home.join("missing")),
    ];
    let managed = tree.base.join("managed.json");
    for compact in [true, false] {
        let body = |extra| {
            let hint = hint_extra(false, true, extra);
            assert!(serde_json::to_value(&hint)
                .unwrap()
                .get("agent_memory_inventory_folders")
                .is_none());
            let scan = scan::scan(
                &specs,
                &tree.home,
                &LIMITS,
                &managed,
                false,
                compact,
                hint.agent_memory_inventory_folders,
            );
            build_body(
                &specs,
                scan,
                &[],
                &[],
                &[None, None, None],
                false,
                "machine-a",
                "2026-12-07T10:00:00Z",
            )
            .unwrap()
        };
        let base = body(json!({}));
        for flag in [Value::Null, json!("true"), json!(false)] {
            assert_eq!(
                encode(&body(json!({"agent_memory_inventory_folders":flag}))).unwrap(),
                encode(&base).unwrap()
            );
        }
        let mut expected = serde_json::to_value(base).unwrap();
        let rows = &mut expected["config_roots"];
        rows[0]["claude_mode"] = json!("claude-md-and-agents-md");
        rows[0]["personal_skills"] = json!(1);
        rows[0]["personal_agents"] = json!(2);
        rows[1]["claude_mode"] = json!("unknown");
        assert_eq!(
            serde_json::to_value(body(json!({"agent_memory_inventory_folders":true}))).unwrap(),
            expected
        );
    }
    let tiny = Limits {
        entries_per_folder: 1,
        ..LIMITS
    };
    let scan = scan::scan(&specs, &tree.home, &tiny, &managed, false, false, true);
    assert_eq!(scan.roots[0].facts.personal_agents, None);
    assert_eq!(scan.roots[0].facts.personal_skills, Some(1));
    assert!(scan.roots[0].skipped.is_none());
}

/// [regress] Only regular targets count, including links. A failed stat
/// withholds that listing alone, even after a successful entry.
#[test]
fn personal_entries_follow_links_without_counting_unrelated_files() {
    use std::os::unix::fs::symlink;

    let tree = Tree::new("personal-entries");
    let root = tree.default_root();
    let specs = [spec("default", RootKind::Default, &root)];
    let managed = tree.base.join("managed.json");
    for directory in ["skills/one", "skills/empty", "agents"] {
        fs::create_dir_all(root.join(directory)).unwrap();
    }
    for file in [
        "skills/one/SKILL.md",
        "skills/stray",
        "skills/.hidden",
        "agents/one.md",
        "agents/other.txt",
    ] {
        fs::write(root.join(file), "").unwrap();
    }
    for (link, target, skills, agents) in [
        ("skills/alias", "one", Some(2), Some(1)),
        ("agents/alias.md", "one.md", Some(2), Some(2)),
        ("skills/gone", "missing", Some(2), Some(2)),
        ("skills/loop", "loop", None, Some(2)),
        ("agents/loop.md", "loop.md", None, None),
    ] {
        symlink(target, root.join(link)).unwrap();
        let scan = scan::scan(&specs, &tree.home, &LIMITS, &managed, false, false, true);
        let facts = scan.roots[0].facts;
        assert_eq!(
            (facts.personal_skills, facts.personal_agents),
            (skills, agents),
            "{link}"
        );
        assert!(scan.roots[0].skipped.is_none());
    }
}

#[test]
fn a_roster_change_during_mint_defers_the_whole_inventory() {
    let tree = Tree::new("change-mint");
    populated(&tree);
    let specs: Vec<RootSpec> = vec![spec("default", RootKind::Default, &tree.default_root())];
    let on = hint(true, true);
    let client = SnapshotApiClient::new("http://127.0.0.1:9".to_string());
    let eligible = || true;
    let mint = || -> Result<String> {
        crate::snapshot_roots::confirmed::tests::change_roster(
            &tree.support,
            crate::snapshots::SnapshotSource::ClaudeCode,
        );
        Ok("synthetic-relay".to_owned())
    };
    let pass = Pass {
        client: &client,
        mint_relay_token: &mint,
        eligible: &eligible,
        support_dir: &tree.support,
        identity: "synthetic-destination",
        home: &tree.home,
        machine_id: "machine-a",
        hint: &on,
        policy: SnapshotUploadPolicy::from_hint(&on),
        whole_history: false,
    };
    let outcome = run(
        &pass,
        || Ok(specs),
        BTreeMap::new,
        &no_owners,
        SystemTime::now(),
        &tree.base.join("managed.json"),
    );
    assert_eq!(outcome.status, "stopped");
}

#[test]
fn an_unavailable_registration_is_skipped_beside_the_default_inventory() {
    use crate::snapshot_roots::confirmed::Registry;
    for (linked, reason) in [(false, "missing"), (true, "unreadable")] {
        let tree = Tree::new("unavailable-registration");
        populated(&tree);
        let extra = tree.home.join("extra");
        fs::create_dir_all(extra.join("projects")).unwrap();
        let mut registry = Registry::load(&tree.support).unwrap();
        let row = registry
            .add(&tree.home, SnapshotSource::ClaudeCode, &extra)
            .unwrap();
        registry.save(&tree.support).unwrap();
        fs::remove_dir_all(&extra).unwrap();
        if linked {
            fs::create_dir(&extra).unwrap();
            std::os::unix::fs::symlink(
                tree.default_root().join("projects"),
                extra.join("projects"),
            )
            .unwrap();
        }
        let specs = [spec("default", RootKind::Default, &tree.default_root())];
        let mut on = hint(true, true);
        on.agent_memory_inventory_folders = true;
        let (outcome, request) =
            pass_once(&tree, &on, &specs, BTreeMap::new(), SystemTime::now(), true);
        assert_eq!(outcome.status, "uploaded");
        let request = request.unwrap();
        assert_eq!(request["stores"][0]["root_ids"], json!(["default"]));
        assert_eq!(request["config_roots"][1]["root_id"], row.id);
        assert_eq!(
            request["coverage"],
            json!({
                "config_roots_found": 2, "config_roots_scanned": 1,
                "skipped": [{"root_id": row.id, "path": null, "reason": reason}]
            })
        );
    }
}

mod key_shapes;
mod owner_names;
