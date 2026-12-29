//! The Claude desktop scheduled task list: reader, posting, the source
//! upload deadline, the workspace hash and the wire fixtures.

use super::super::scheduled_tasks::{
    digest, read, Body, Coverage, Schedule, Task, SCHEMA as TASKS_SCHEMA,
};
use super::*;
use crate::session_attribution::opaque_hmac_id;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serial_test::serial;

const NAMES_ON: &str = include_str!(
    "../../../../../../fixtures/context-footprint/scheduled-task-inventory.v1.names-on.json"
);
const NAMES_OFF: &str = include_str!(
    "../../../../../../fixtures/context-footprint/scheduled-task-inventory.v1.names-off.json"
);
/// The receiver's fixtures, byte for byte; it pins the same digests.
const NAMES_ON_SHA256: &str = "939e1fb515003be5944eff7792d6d750dc0aae9c5d02cb4ade15a285b72a8b62";
const NAMES_OFF_SHA256: &str = "83c59c9b4d29cdf513e0a263f95708d26bab103c329d2718b6d0f5464f473fa5";
const ACCEPTED: &str = include_str!(
    "../../../../../../fixtures/context-footprint/scheduled-task-inventory.v1.answer-accepted.json"
);
const OLDER_SCAN: &str = include_str!(
    "../../../../../../fixtures/context-footprint/scheduled-task-inventory.v1.answer-older-scan.json"
);
const SOURCE_DISABLED: &str = include_str!(
    "../../../../../../fixtures/context-footprint/scheduled-task-inventory.v1.answer-source-disabled.json"
);
const LOCAL_UPLOADS_DISABLED: &str = include_str!(
    "../../../../../../fixtures/context-footprint/scheduled-task-inventory.v1.answer-local-uploads-disabled.json"
);
const KEY: [u8; 32] = [7; 32];
const ACCOUNT: &str = "11111111-2222-4333-8444-555555555555";
const ORGANIZATION: &str = "66666666-7777-4888-9999-aaaaaaaaaaaa";
const CWD: &str = "/Users/example/example-repo";
const T0_SECS: u64 = 1_800_000_000;

fn tasks_hint(contract: Option<&str>, names: bool) -> ActivityHintResponse {
    hint_with(contract, names, json!({}))
}

/// [`tasks_hint`] with the `extra` hint keys set.
fn hint_with(contract: Option<&str>, names: bool, extra: Value) -> ActivityHintResponse {
    let mut hint = json!({
        "source": "claude_code", "server_time": "2026-12-07T00:00:00Z",
        "record_count_15m": 0, "record_count_24h": 0,
        "local_usage_reconciliation_enabled": true, "backfill_window_days": 183,
        "recommended_scan_after": "2026-12-07T00:05:00Z",
        "session_titles_enabled": names, "workspace_labels_enabled": names,
        "session_attribution_enabled": true,
        "session_attribution_hmac_key": URL_SAFE_NO_PAD.encode(KEY),
        "session_attribution_hmac_key_version": "hmac-sha256:v1",
        "scheduled_task_inventory_contract": contract,
    });
    for (key, value) in extra.as_object().unwrap() {
        hint[key] = value.clone();
    }
    decode_activity_hint(hint).unwrap()
}

/// `<home>/Library/Application Support/<folder>/<tree>/<account>/<org>/`.
fn list_dir(tree: &Tree, folder: &str, sessions: &str) -> PathBuf {
    let support = tree.home.join("Library/Application Support").join(folder);
    fs::create_dir_all(&support).unwrap();
    fs::write(support.join("config.json"), "{}").unwrap();
    let dir = support.join(sessions).join(ACCOUNT).join(ORGANIZATION);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_list(dir: &Path, tasks: Value) {
    fs::write(
        dir.join("scheduled-tasks.json"),
        json!({"scheduledTasks": tasks, "recordedSkips": {}}).to_string(),
    )
    .unwrap();
}

fn skill(tree: &Tree, id: &str) -> String {
    let dir = tree.home.join(".claude/scheduled-tasks").join(id);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("SKILL.md"),
        "---\nname: ping\ndescription: Say pong every fifteen minutes\n---\nThe prompt stays here.\n",
    )
    .unwrap();
    dir.join("SKILL.md").to_str().unwrap().to_string()
}

/// A cron task, a paused one-off task whose `filePath` is not its own, and
/// a task with an id the daemon does not key and a named-day cron.
fn three_tasks(tree: &Tree) -> Value {
    let ping = skill(tree, "example-ping");
    skill(tree, "example-once");
    json!([
        {"id": "example-ping", "displayName": "Example: ping", "cronExpression": "*/15 * * * *",
         "enabled": true, "model": "claude-haiku-5-5", "permissionMode": "bypassPermissions",
         "madeByClaude": true, "cwd": CWD, "filePath": ping, "createdAt": 1_765_353_600_000_i64,
         "lastRunAt": "2026-12-11T10:30:02.418Z", "lastScheduledFor": "2026-12-11T10:30:00.000Z",
         "notifySessionId": "local_example", "promptFileHash": "never-sent"},
        {"id": "example-once", "displayName": "Example: one-off report", "fireAt": 1_765_448_760_000_i64,
         "enabled": false, "permissionMode": "default", "madeByClaude": false, "cwd": "~",
         "filePath": "/elsewhere/example-once/SKILL.md", "createdAt": 1_765_443_600_000_i64},
        {"id": "example id!", "displayName": "Example: id not valid", "cronExpression": "0 9 * * MON-FRI",
         "enabled": "yes", "model": "a model", "permissionMode": "plan-x"},
    ])
}

fn read_body(tree: &Tree, names_on: bool, key: Option<&[u8]>) -> Result<Body, &'static str> {
    read(
        &tree.home,
        names_on,
        key,
        "machine-a",
        "2026-12-11T10:35:00Z",
    )
}

fn wire(body: &Body) -> Value {
    serde_json::to_value(body).unwrap()
}

/// [regress] Task and note descriptions can contain plain colons. Readable
/// labels and sensitive-text checks still gate both descriptions.
#[test]
fn descriptions_accept_plain_colons() {
    let tree = Tree::new("task-description-colons");
    let path = skill(&tree, "example-ping");
    write_list(
        &list_dir(&tree, "Claude", "claude-code-sessions"),
        json!([{"id": "example-ping", "filePath": path}]),
    );
    let root = tree.default_root();
    let memory = tree.store(&root, "example-project");
    let specs = [spec("default", RootKind::Default, &root)];

    for (description, sent) in [
        ("Daily report: summarize progress", true),
        ("Daily report:", true),
        ("Daily report: /tmp/example/file", true),
        ("Daily report: a1b2c3d4-e5f6g7h8-i9j0k1l2", false),
    ] {
        let frontmatter = format!("description: {description}");
        fs::write(&path, format!("---\n{frontmatter}\n---\n")).unwrap();
        let on = wire(&read_body(&tree, true, None).unwrap());
        assert_eq!(
            on["tasks"][0]["description"],
            json!(sent.then_some(description)),
        );
        let off = wire(&read_body(&tree, false, None).unwrap());
        assert_eq!(off["tasks"][0]["description"], Value::Null);

        note(
            &memory,
            "example.md",
            &format!("name: Example: note\n{frontmatter}"),
        );
        let body = body_of(&tree, &specs, true);
        let row = &body.stores[0].notes[0];
        assert_eq!(row.description.as_deref(), sent.then_some(description));
        assert_eq!(row.name, None);
        let body = body_of(&tree, &specs, false);
        assert!(body.stores[0].notes.is_empty());
    }
}

/// [behaviour] The reader: cron, one-off and paused tasks; mirror and Cowork
/// lists ignored; an invalid id sent with nulls; a named-day cron and a
/// path-shaped folder label null; a `filePath` other than the derived one
/// gives no description; names off withholds; a list seen in two desktop
/// folders is sent once; an incomplete read sends nothing.
#[test]
fn reads_every_desktop_list_and_skips_an_incomplete_read() {
    let tree = Tree::new("tasks-reader");
    let tasks = three_tasks(&tree);
    write_list(
        &list_dir(&tree, "Claude", "claude-code-sessions"),
        tasks.clone(),
    );
    write_list(
        &list_dir(&tree, "Claude-Second", "claude-code-sessions"),
        tasks.clone(),
    );
    for ignored in ["scheduled-task-grants", "local-agent-mode-sessions"] {
        write_list(
            &list_dir(&tree, "Claude", ignored),
            json!([{"id": "ignored", "cronExpression": "@daily"}]),
        );
    }

    let on = wire(&read_body(&tree, true, Some(&KEY)).unwrap());
    assert_eq!(on["names_withheld"], false);
    assert_eq!(
        on["coverage"],
        json!({"desktop_folders": 2, "lists": 2, "tasks_without_id": 1})
    );
    let rows = on["tasks"].as_array().unwrap();
    assert_eq!(rows.len(), 3, "byte-equal rows are sent once");
    let by_id = |id: Value| rows.iter().find(|row| row["task_id"] == id).unwrap();
    let ping = by_id(json!("example-ping"));
    assert_eq!(
        ping["schedule_definition_id"],
        opaque_hmac_id(&KEY, "claude_desktop_task", "example-ping").unwrap()
    );
    assert_eq!(ping["display_name"], "Example: ping");
    assert_eq!(ping["description"], "Say pong every fifteen minutes");
    assert_eq!(
        ping["schedule"],
        json!({"kind": "cron", "expression": "*/15 * * * *"})
    );
    assert_eq!(ping["enabled"], true);
    assert_eq!(ping["model"], "claude-haiku-5-5");
    assert_eq!(ping["permission_mode"], "bypassPermissions");
    assert_eq!(ping["created_by_agent"], true);
    assert_eq!(ping["workspace_label"], "example-repo");
    assert_eq!(ping["created_at"], "2025-12-10T08:00:00Z");
    assert_eq!(ping["last_run_at"], "2026-12-11T10:30:02Z");
    assert_eq!(ping["last_scheduled_for"], "2026-12-11T10:30:00Z");
    let owner = |role: &str, value: &str| billing_identity_hash("anthropic", role, value).unwrap();
    assert_eq!(ping["account_identifier_hash"], owner("account", ACCOUNT));
    assert_eq!(
        ping["organization_identifier_hash"],
        owner("organization", ORGANIZATION)
    );
    let once = by_id(json!("example-once"));
    assert_eq!(
        once["schedule"],
        json!({"kind": "once", "fire_at": "2025-12-11T10:26:00Z"})
    );
    assert_eq!(once["enabled"], false);
    assert_eq!(
        once["description"],
        Value::Null,
        "filePath is not the derived path"
    );
    assert_eq!(
        once["workspace_label"],
        Value::Null,
        "a home-relative label"
    );
    assert_eq!(once["last_run_at"], Value::Null);
    let invalid = by_id(Value::Null);
    assert_eq!(invalid["schedule_definition_id"], Value::Null);
    assert_eq!(invalid["display_name"], "Example: id not valid");
    for key in [
        "schedule",
        "enabled",
        "model",
        "permission_mode",
        "workspace_hash",
    ] {
        assert_eq!(invalid[key], Value::Null, "{key}");
    }
    let text = on.to_string();
    for local in [
        "never-sent",
        "local_example",
        "prompt stays",
        "/Users/example",
        "SKILL.md",
    ] {
        assert!(!text.contains(local), "{local}");
    }

    let off = wire(&read_body(&tree, false, Some(&KEY)).unwrap());
    assert_eq!(off["names_withheld"], true);
    let rows = off["tasks"].as_array().unwrap();
    for row in rows {
        for key in ["task_id", "display_name", "description", "workspace_label"] {
            assert_eq!(row[key], Value::Null, "{key}");
        }
        assert_eq!(row["account_identifier_hash"], owner("account", ACCOUNT));
    }
    let keyed = |body: &Value| {
        body["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| !row["schedule_definition_id"].is_null())
            .count()
    };
    assert_eq!(
        (rows.len(), keyed(&off)),
        (3, 2),
        "the keyed id also goes with names off"
    );
    assert_eq!(
        keyed(&wire(&read_body(&tree, true, None).unwrap())),
        0,
        "no key, no id"
    );

    let list =
        list_dir(&tree, "Claude-Second", "claude-code-sessions").join("scheduled-tasks.json");
    let mail = json!([{"id": "example-mail", "cwd": "/Users/example/person@example.com"}]);
    write_list(list.parent().unwrap(), mail);
    let body = wire(&read_body(&tree, true, None).unwrap());
    let row = body["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["task_id"] == "example-mail");
    assert_eq!(
        row.unwrap()["workspace_label"],
        Value::Null,
        "an email-shaped folder name"
    );
    fs::write(&list, "{\"scheduledTasks\": [").unwrap();
    assert_eq!(read_body(&tree, true, None).err(), Some("list_unreadable"));
    fs::write(&list, vec![b' '; BODY_BUDGET_BYTES + 1]).unwrap();
    assert_eq!(read_body(&tree, true, None).err(), Some("budget_exceeded"));
    let many: Vec<Value> = (0..4_000).map(|n| json!({"id": format!("t{n}")})).collect();
    write_list(list.parent().unwrap(), Value::Array(many));
    assert_eq!(
        read_body(&tree, true, None).err(),
        Some("budget_exceeded"),
        "a small list whose rows outgrow the body"
    );
    fs::remove_file(&list).unwrap();
    assert!(read_body(&tree, true, None).is_ok());
    for sibling in 0..crate::claude_desktop::MAX_ROOTS {
        list_dir(&tree, &format!("Claude-{sibling}"), "claude-code-sessions");
    }
    assert_eq!(
        read_body(&tree, true, None).err(),
        Some("discovery_incomplete")
    );
}

/// [behaviour] A task folder's workspace hash is the one a session run in
/// that folder stores.
#[test]
fn a_task_folder_hashes_like_a_run_in_it() {
    let tree = Tree::new("tasks-workspace");
    write_list(
        &list_dir(&tree, "Claude", "claude-code-sessions"),
        json!([{"id": "example-ping", "cwd": CWD}]),
    );
    let body = wire(&read_body(&tree, false, None).unwrap());
    assert_eq!(
        body["tasks"][0]["workspace_hash"],
        crate::snapshots::session_workspace_hash_for_test(CWD).unwrap()
    );
}

/// Where a task pass posts: a stub receiver answering with a status line
/// and body, one that closes the connection unanswered, or nowhere (any
/// upload panics).
enum Receiver {
    Answer(&'static str, &'static str),
    Closed,
    Nowhere,
}

/// The hooks and inputs a task pass test varies.
struct TaskHooks<'a> {
    identity: &'a str,
    during_mint: &'a dyn Fn(),
    during_upload: Box<dyn FnOnce() + Send>,
    /// The memory registry; unset, the memory part must not run.
    roots: Option<fn() -> Result<Vec<RootSpec>>>,
}

impl Default for TaskHooks<'_> {
    fn default() -> Self {
        Self {
            identity: "synthetic-destination",
            during_mint: &nothing,
            during_upload: Box::new(nothing),
            roots: None,
        }
    }
}

/// One arm pass with only the task contract on; `answer` is the stub
/// receiver's status line and body (None: any upload panics).
fn task_pass(
    tree: &Tree,
    hint: &ActivityHintResponse,
    now: SystemTime,
    answer: Option<(&'static str, &'static str)>,
) -> (Outcome, Option<Value>) {
    let receiver = match answer {
        Some((status, body)) => Receiver::Answer(status, body),
        None => Receiver::Nowhere,
    };
    task_pass_hooked(tree, hint, now, receiver, TaskHooks::default())
}

fn task_pass_hooked(
    tree: &Tree,
    hint: &ActivityHintResponse,
    now: SystemTime,
    receiver: Receiver,
    hooks: TaskHooks<'_>,
) -> (Outcome, Option<Value>) {
    let (client, server, minted) = match receiver {
        Receiver::Answer(status, body) => {
            let (client, address, server) = stub_status(status, body, hooks.during_upload);
            (client, Some((address, server)), true)
        }
        Receiver::Closed => {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                drop(listener.accept());
                None
            });
            (
                SnapshotApiClient::new(format!("http://{address}")),
                Some((address, server)),
                true,
            )
        }
        Receiver::Nowhere => (
            SnapshotApiClient::new("http://127.0.0.1:9".to_string()),
            None,
            false,
        ),
    };
    let during_mint = hooks.during_mint;
    let mint_ok = || -> Result<String> {
        during_mint();
        Ok("synthetic-relay".to_string())
    };
    let mint_never = || -> Result<String> { panic!("no upload expected") };
    let mint: &dyn Fn() -> Result<String> = if minted { &mint_ok } else { &mint_never };
    let pass = Pass {
        client: &client,
        mint_relay_token: mint,
        eligible: &|| true,
        support_dir: &tree.support,
        identity: hooks.identity,
        home: &tree.home,
        machine_id: "machine-a",
        hint,
        policy: SnapshotUploadPolicy::from_hint(hint),
        whole_history: false,
    };
    let roots = hooks.roots;
    let outcome = run(
        &pass,
        || roots.expect("the memory contract is off")(),
        no_cwds,
        &no_owners,
        now,
        &tree.base.join("managed.json"),
    );
    let request = server.and_then(|(address, server)| {
        drop(std::net::TcpStream::connect(address));
        server.join().unwrap()
    });
    let body = request.map(|request| {
        assert!(request.starts_with("POST /api/v1/scheduled-tasks/inventory "));
        serde_json::from_str(&request[request.find("\r\n\r\n").unwrap() + 4..]).unwrap()
    });
    (outcome, body)
}

/// [behaviour] Posts only on a changed body (at the next ceiling), a week on
/// or for a new destination; only `{"accepted": true}` saves; a refusal, an
/// unknown answer, a failed request or a connection closed unanswered saves
/// nothing,
/// so the next pass posts a fresh scan; with no contract, or with the org's
/// harvest opt-out off, nothing is read or written.
#[test]
fn posts_on_change_and_saves_only_an_accepted_list() {
    let tree = Tree::new("tasks-posting");
    let dir = list_dir(&tree, "Claude", "claude-code-sessions");
    write_list(
        &dir,
        json!([{"id": "example-ping", "cronExpression": "@hourly"}]),
    );
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(T0_SECS);
    let tasks_status = |hint: &ActivityHintResponse, now, answer| {
        task_pass(&tree, hint, now, answer).0.tasks.status
    };
    for hint in [
        tasks_hint(None, true),
        tasks_hint(Some("scheduled_task_inventory.v2"), true),
        hint_with(
            Some(TASKS_SCHEMA),
            true,
            json!({"local_usage_reconciliation_enabled": false}),
        ),
        hint_with(
            Some(TASKS_SCHEMA),
            true,
            json!({"mcp_inventory_harvest_enabled": false}),
        ),
    ] {
        assert_eq!(tasks_status(&hint, t0, None), "contract_off");
        assert!(!record_path(&tree.support).exists());
    }
    let on = tasks_hint(Some(TASKS_SCHEMA), true);
    let saved = || {
        let record = Record::load(&record_path(&tree.support));
        (record.tasks_body_sha256, record.tasks_posted_at)
    };

    for (step, answer, status) in [
        (0, ("200 OK", OLDER_SCAN), "older_scan"),
        (1, ("200 OK", SOURCE_DISABLED), "source_disabled"),
        (2, ("200 OK", LOCAL_UPLOADS_DISABLED), "source_disabled"),
        (
            3,
            ("200 OK", r#"{"accepted":false,"reason":"another_reason"}"#),
            "not_accepted",
        ),
        (
            4,
            ("200 OK", r#"{"accepted":true,"reason":null}"#),
            "not_accepted",
        ),
        (5, ("500 Internal Server Error", "{}"), "failed"),
    ] {
        let now = t0 + step * 7 * HOUR;
        let (outcome, request) = task_pass(&tree, &on, now, Some(answer));
        assert_eq!(outcome.tasks.status, status);
        assert_eq!(outcome.status, "contract_off", "the memory part stays off");
        assert_eq!(request.unwrap()["scanned_at"], rfc3339(now), "a fresh scan");
        assert_eq!(saved(), (String::new(), None));
    }
    let (outcome, request) = task_pass_hooked(
        &tree,
        &on,
        t0 + 42 * HOUR,
        Receiver::Closed,
        TaskHooks::default(),
    );
    assert_eq!((outcome.tasks.status, request), ("failed", None));
    assert_eq!(saved(), (String::new(), None));

    let t1 = t0 + 49 * HOUR;
    let (outcome, request) = task_pass(&tree, &on, t1, Some(("200 OK", ACCEPTED)));
    assert_eq!((outcome.tasks.status, outcome.tasks.tasks), ("uploaded", 1));
    assert_eq!(
        request.unwrap()["tasks"][0]["schedule"]["expression"],
        "@hourly"
    );
    assert_eq!(saved().1, Some(rfc3339(t1)));
    assert_eq!(tasks_status(&on, t1 + MINUTE, None), "ceiling");
    assert_eq!(tasks_status(&on, t1 + 7 * HOUR, None), "unchanged");
    write_list(
        &dir,
        json!([{"id": "example-ping", "cronExpression": "@hourly", "lastRunAt": "2026-12-11T10:00:00Z"}]),
    );
    assert_eq!(tasks_status(&on, t1 + 8 * HOUR, None), "ceiling");
    let t2 = t1 + 14 * HOUR;
    assert_eq!(
        tasks_status(&on, t2, Some(("200 OK", ACCEPTED))),
        "uploaded"
    );
    assert_eq!(tasks_status(&on, t2 + 6 * 24 * HOUR, None), "unchanged");
    assert_eq!(
        tasks_status(&on, t2 + 7 * 24 * HOUR, Some(("200 OK", ACCEPTED))),
        "uploaded",
        "weekly re-post"
    );
    let t3 = t2 + 7 * 24 * HOUR + MINUTE;
    let other = TaskHooks {
        identity: "other-destination",
        ..TaskHooks::default()
    };
    let (outcome, request) =
        task_pass_hooked(&tree, &on, t3, Receiver::Answer("200 OK", ACCEPTED), other);
    assert_eq!(
        (outcome.tasks.status, request.is_some()),
        ("uploaded", true),
        "a new destination within the ceiling"
    );
    let record = Record::load(&record_path(&tree.support));
    assert_eq!(record.tasks_destination, sha256_hex(&["other-destination"]));
}

/// [regress] A lost response after a change must not suppress the old list.
#[test]
fn quiet_tasks_lost_reply() {
    let tree = Tree::new("tasks-lost");
    let dir = list_dir(&tree, "Claude", "claude-code-sessions");
    let at = SystemTime::UNIX_EPOCH + Duration::from_secs(T0_SECS);
    let path = record_path(&tree.support);
    let dest = sha256_hex(&["synthetic-destination"]);
    let original = json!([{"id":"example-task", "cronExpression":"@daily"}]);
    let post = |step: u32, epoch: i64, lost: bool| {
        let now = at + step * 7 * HOUR;
        let body = read(&tree.home, true, Some(&KEY), "machine-a", &rfc3339(now));
        let send = |bytes: &[u8]| {
            assert!(Record::read(&path).unwrap().tasks_posted_at.is_none());
            assert_eq!(
                serde_json::from_slice::<Value>(bytes).unwrap()["task_epoch"],
                epoch
            );
            anyhow::ensure!(!lost, "lost reply");
            Ok("uploaded")
        };
        let outcome = super::super::scheduled_tasks::send_list(
            (body, Some(epoch)),
            &mut Record::load(&path),
            &path,
            &dest,
            &send,
            &|| None,
            now,
        );
        assert_eq!(outcome.status, if lost { "failed" } else { "uploaded" });
    };
    write_list(&dir, original.clone());
    post(0, 8, false);
    write_list(
        &dir,
        json!([{"id":"example-task", "cronExpression":"@hourly"}]),
    );
    post(1, 8, true);
    assert!(Record::load(&path).tasks_posted_at.is_none());
    write_list(&dir, original);
    post(2, 8, false);
    post(3, 9, false);
    let blocked = tree.support.join("not-a-directory");
    fs::write(&blocked, b"").unwrap();
    let body = read(&tree.home, true, Some(&KEY), "machine-a", &rfc3339(at));
    let outcome = super::super::scheduled_tasks::send_list(
        (body, Some(10)),
        &mut Record::load(&path),
        &blocked.join("record"),
        &dest,
        &|_| panic!("cannot post without retiring the previous success"),
        &|| None,
        at,
    );
    assert_eq!(outcome.status, "unsettled");
}

/// [behaviour] A throttled or unavailable task route never defers the
/// Claude source's snapshot uploads.
#[test]
#[serial(source_cadences, source_upload_deadlines)]
fn a_throttled_task_post_leaves_the_source_upload_deadline_unset() {
    let tree = Tree::new("tasks-shed");
    write_list(
        &list_dir(&tree, "Claude", "claude-code-sessions"),
        json!([{"id": "example-ping", "cronExpression": "@daily"}]),
    );
    let on = tasks_hint(Some(TASKS_SCHEMA), false);
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(T0_SECS);
    for (step, status) in [(0, "429 Too Many Requests"), (1, "503 Service Unavailable")] {
        crate::snapshot_sync::clear_source_upload_deadlines_for_test();
        let (outcome, request) = task_pass(&tree, &on, t0 + step * 7 * HOUR, Some((status, "{}")));
        assert!(request.is_some());
        assert_eq!(outcome.tasks.status, "failed");
        assert!(!crate::snapshot_sync::source_upload_deferred_for_test(
            SnapshotSource::ClaudeCode
        ));
        for source in SnapshotSource::ALL {
            let (client, _, server) = stub_status(status, "{}", Box::new(nothing));
            let refused = super::super::scheduled_tasks::post(
                &client,
                &|| Ok("synthetic-relay".to_owned()),
                b"{}",
                &|| None,
                Some(source),
            );
            assert!(refused.is_err());
            assert!(server
                .join()
                .unwrap()
                .unwrap()
                .starts_with("POST /api/v1/scheduled-tasks/launchd-observations "));
            assert!(!crate::snapshot_sync::source_upload_deferred_for_test(
                source
            ));
        }
    }
}

fn fixture_task(names_on: bool, owner: bool, id: Option<(&str, &str)>, display_name: &str) -> Task {
    let named = |value: Option<&str>| value.filter(|_| names_on).map(str::to_string);
    let hash = |value: &str| owner.then(|| value.to_string());
    Task {
        scheduler_kind: "claude_scheduled",
        account_identifier_hash: hash(
            "5d41402abc4b2a76b9719d911017c592ae1b4b8e3f1d2c7a6b5e4f3a2b1c0d9e",
        ),
        organization_identifier_hash: hash(
            "7c222fb2927d828af22f592134e8932480637c0d8f1e2d3c4b5a69788796a5b4",
        ),
        schedule_definition_id: id.map(|(_, schedule)| schedule.to_string()),
        task_id: named(id.map(|(task, _)| task)),
        display_name: named(Some(display_name)),
        description: None,
        schedule: None,
        enabled: Some(true),
        model: None,
        permission_mode: None,
        created_by_agent: None,
        workspace_hash: None,
        workspace_label: None,
        created_at: None,
        last_run_at: None,
        last_scheduled_for: None,
    }
}

/// The receiver's fixture bodies: hash and id values are the fixture's own
/// (the reader tests prove the real hashing), in canonical row order.
fn fixture_body(names_on: bool) -> Body {
    let named = |value: &str| names_on.then(|| value.to_string());
    let ping = Task {
        description: named("Say pong every fifteen minutes"),
        schedule: Some(Schedule::Cron {
            expression: "*/15 * * * *".to_string(),
        }),
        model: Some("claude-haiku-5-5".to_string()),
        permission_mode: Some("bypassPermissions".to_string()),
        created_by_agent: Some(true),
        workspace_hash: Some(
            "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae".to_string(),
        ),
        workspace_label: named("example-repo"),
        created_at: Some("2026-12-10T08:00:00Z".to_string()),
        last_run_at: Some("2026-12-11T10:30:02Z".to_string()),
        last_scheduled_for: Some("2026-12-11T10:30:00Z".to_string()),
        ..fixture_task(
            names_on,
            true,
            Some((
                "example-ping",
                "hmac-sha256:v1:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdE",
            )),
            "Example: ping",
        )
    };
    let once = Task {
        schedule: Some(Schedule::Once {
            fire_at: "2026-12-11T10:26:00Z".to_string(),
        }),
        enabled: Some(false),
        permission_mode: Some("default".to_string()),
        created_by_agent: Some(false),
        workspace_hash: Some(
            "fcde2b2edba56bf408601fb721fe9b5c338d10ee429ea04fae5511b68fbf8fb9".to_string(),
        ),
        workspace_label: named("other-repo"),
        created_at: Some("2026-12-11T09:00:00Z".to_string()),
        ..fixture_task(
            names_on,
            true,
            Some((
                "example-once",
                "hmac-sha256:v1:ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210-_ZyXwV",
            )),
            "Example: one-off report",
        )
    };
    let invalid = Task {
        schedule: Some(Schedule::Cron {
            expression: "0 9 * * 1-5".to_string(),
        }),
        created_at: Some("2026-12-09T07:00:00Z".to_string()),
        ..fixture_task(names_on, false, None, "Example: id not valid")
    };
    Body {
        task_epoch: None,
        schema: TASKS_SCHEMA,
        scanned_at: "2026-12-11T10:35:00Z".to_string(),
        collector_version: "0.1.290".to_string(),
        machine_id: "machine-fixture".to_string(),
        names_withheld: !names_on,
        coverage: Coverage {
            desktop_folders: 6,
            lists: 2,
            tasks_without_id: 1,
        },
        tasks: vec![ping, once, invalid],
    }
}

/// [format] Both bodies match the receiver's pinned fixtures byte for byte,
/// in canonical row order; the digest ignores the scan time and version;
/// the record decodes with and without the task fields.
#[test]
fn bodies_and_the_record_match_their_formats() {
    for (names_on, fixture, sha256) in [
        (true, NAMES_ON, NAMES_ON_SHA256),
        (false, NAMES_OFF, NAMES_OFF_SHA256),
    ] {
        assert_eq!(
            sha256_text(fixture),
            sha256,
            "fixture edited without the pin"
        );
        let mut body = fixture_body(names_on);
        assert_eq!(serde_json::to_string_pretty(&body).unwrap() + "\n", fixture);
        let rows: Vec<Vec<u8>> = body
            .tasks
            .iter()
            .map(|row| serde_json::to_vec(row).unwrap())
            .collect();
        assert!(
            rows.windows(2).all(|pair| pair[0] < pair[1]),
            "canonical order"
        );
        let before = digest(&mut body);
        body.scanned_at = "2026-12-12T10:35:00Z".to_string();
        body.collector_version = "0.1.291".to_string();
        assert_eq!(digest(&mut body), before);
    }

    let tree = Tree::new("tasks-record");
    let path = record_path(&tree.support);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let hex = "a".repeat(64);
    fs::write(
        &path,
        json!({"destination": hex, "body_sha256": hex}).to_string(),
    )
    .unwrap();
    let old = Record::read(&path).unwrap();
    assert!(old.tasks_body_sha256.is_empty() && old.tasks_posted_at.is_none());
    let with = json!({"tasks_destination": hex, "tasks_body_sha256": hex,
                      "tasks_posted_at": "2026-12-11T10:35:00Z"});
    fs::write(&path, with.to_string()).unwrap();
    let new = Record::read(&path).unwrap();
    assert_eq!(new.tasks_body_sha256, hex);
    assert!(new.save(&path));
    fs::write(
        &path,
        json!({"tasks_body_sha256": "not-a-digest"}).to_string(),
    )
    .unwrap();
    assert!(Record::read(&path).is_none());
}

/// [regress] The missing-id count is taken from the rows sent: two rows that
/// serialize alike (a valid id withheld, an invalid one dropped) give the
/// same body, count and digest in either read order.
#[test]
fn the_missing_id_count_and_digest_ignore_read_order() {
    let tree = Tree::new("tasks-order");
    let dir = list_dir(&tree, "Claude", "claude-code-sessions");
    let valid = json!({"id": "example-ping", "cronExpression": "@daily"});
    let invalid = json!({"id": "example id!", "cronExpression": "@daily"});
    let mut seen = Vec::new();
    for pair in [
        json!([valid.clone(), invalid.clone()]),
        json!([invalid, valid]),
    ] {
        write_list(&dir, pair);
        let mut body = read_body(&tree, false, None).unwrap();
        assert_eq!((body.tasks.len(), body.coverage.tasks_without_id), (1, 1));
        let sha256 = digest(&mut body);
        seen.push((serde_json::to_vec(&body).unwrap(), sha256));
    }
    assert_eq!(seen[0], seen[1]);
}

/// [regress] A time the receiver's calendar cannot hold (past year 9999 in
/// UTC, or year 0) is null, never a panic.
#[test]
fn a_time_outside_the_receivers_years_is_null() {
    let tree = Tree::new("tasks-times");
    write_list(
        &list_dir(&tree, "Claude", "claude-code-sessions"),
        json!([{"id": "example-ping", "lastRunAt": "9999-12-31T23:30:00-01:00",
                "lastScheduledFor": "0000-06-01T00:00:00Z",
                "createdAt": -62_135_596_801_000_i64}]),
    );
    let body = wire(&read_body(&tree, true, None).unwrap());
    for key in ["last_run_at", "last_scheduled_for", "created_at"] {
        assert_eq!(body["tasks"][0][key], Value::Null, "{key}");
    }
}

/// [behaviour] A credential-shaped task id (a known prefix, or a device
/// secret's shape with an all-letter suffix) is never sent readable, while
/// its keyed id still goes; an absent default desktop folder is not counted.
#[test]
fn a_credential_shaped_task_id_goes_only_keyed() {
    let tree = Tree::new("tasks-sensitive-id");
    let ids = ["ghp_example0123456789", "otdev_examplesecret"];
    write_list(
        &list_dir(&tree, "Claude-Second", "claude-code-sessions"),
        json!([{"id": ids[0]}, {"id": ids[1]}]),
    );
    let body = wire(&read_body(&tree, true, Some(&KEY)).unwrap());
    assert_eq!(
        body["coverage"],
        json!({"desktop_folders": 1, "lists": 1, "tasks_without_id": 0})
    );
    let mut keyed: Vec<Value> = body["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            assert_eq!(row["task_id"], Value::Null);
            row["schedule_definition_id"].clone()
        })
        .collect();
    keyed.sort_by_key(Value::to_string);
    let mut expected: Vec<Value> = ids
        .iter()
        .map(|id| json!(opaque_hmac_id(&KEY, "claude_desktop_task", id).unwrap()))
        .collect();
    expected.sort_by_key(Value::to_string);
    assert_eq!(keyed, expected);
}

/// [regress] A name, description or folder name whose credential-shaped
/// word straddles the length limit is not sent: the cut would leave that word
/// bare.
#[test]
fn a_cut_never_leaves_a_credential_shaped_word() {
    let tree = Tree::new("tasks-cut");
    // Not credential-shaped whole (an all-letter part), but credential-shaped
    // once the part after the limit is cut.
    let word = "a1b2c3d4-e5f6g7h8-i9j0k1l2";
    let full = format!("{word}-word");
    assert!(!super::super::scan::sensitive_text(&full) && super::super::scan::sensitive_text(word));
    let name = format!(
        "{} {full}",
        "n".repeat(super::super::scan::NAME_CHARS - word.len() - 1)
    );
    let folder = format!("{} {full}", "f".repeat(200 - word.len() - 1));
    let cwd = format!("/Users/example/{folder}");
    let skill = tree
        .home
        .join(".claude/scheduled-tasks/example-ping/SKILL.md");
    fs::create_dir_all(skill.parent().unwrap()).unwrap();
    let description = format!("{} {full}", "d".repeat(200 - word.len() - 1));
    fs::write(&skill, format!("---\ndescription: {description}\n---\n")).unwrap();
    write_list(
        &list_dir(&tree, "Claude", "claude-code-sessions"),
        json!([{"id": "example-ping", "displayName": name, "cwd": cwd,
                "filePath": skill.to_str().unwrap()}]),
    );
    let body = wire(&read_body(&tree, true, None).unwrap());
    let row = &body["tasks"][0];
    assert_eq!(row["task_id"], "example-ping");
    assert_eq!(row["display_name"], Value::Null);
    assert_eq!(row["description"], Value::Null);
    assert_eq!(row["workspace_label"], Value::Null);
}

fn no_registry() -> Result<Vec<RootSpec>> {
    Err(anyhow!("no registry"))
}

/// [behaviour] With both contracts on, the task part runs before the memory
/// salt is read or created. A stop between the mint and the send posts and
/// saves nothing, and the memory part then stops before its salt.
#[test]
fn both_contracts_run_the_task_part_before_the_memory_salt() {
    let tree = Tree::new("tasks-both");
    write_list(
        &list_dir(&tree, "Claude", "claude-code-sessions"),
        json!([{"id": "example-ping", "cronExpression": "@daily"}]),
    );
    let both = hint_with(
        Some(TASKS_SCHEMA),
        true,
        json!({"agent_memory_inventory_contract": SCHEMA}),
    );
    let salt = tree.support.join("context-footprint/content-hash-salt-v1");
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(T0_SECS);

    let support = tree.support.clone();
    let stop = move || end_passes(&support);
    let stopped = TaskHooks {
        during_mint: &stop,
        roots: Some(no_registry),
        ..TaskHooks::default()
    };
    let (outcome, request) = task_pass_hooked(
        &tree,
        &both,
        t0,
        Receiver::Answer("200 OK", ACCEPTED),
        stopped,
    );
    assert_eq!(
        (outcome.tasks.status, outcome.status, request),
        ("stopped", "stopped", None)
    );
    assert!(!salt.exists());
    assert!(Record::load(&record_path(&tree.support))
        .tasks_body_sha256
        .is_empty());

    let unsalted = salt.clone();
    let posted = TaskHooks {
        during_upload: Box::new(move || assert!(!unsalted.exists(), "salt before the post")),
        roots: Some(no_registry),
        ..TaskHooks::default()
    };
    let (outcome, request) = task_pass_hooked(
        &tree,
        &both,
        t0 + 7 * HOUR,
        Receiver::Answer("200 OK", ACCEPTED),
        posted,
    );
    assert!(request.is_some());
    assert_eq!(
        (outcome.tasks.status, outcome.status),
        ("uploaded", "registry_unavailable")
    );
    assert!(salt.exists());
}

/// [behaviour] A task name keeps its link while names are on.
#[test]
fn a_task_name_keeps_its_link() {
    let tree = Tree::new("tasks-name-link");
    let name = "Read https://status.example.com";
    write_list(
        &list_dir(&tree, "Claude", "claude-code-sessions"),
        json!([{"id": "example-ping", "displayName": name}]),
    );
    let on = wire(&read_body(&tree, true, None).unwrap());
    assert_eq!(on["tasks"][0]["display_name"], name);
    let off = wire(&read_body(&tree, false, None).unwrap());
    assert_eq!(off["tasks"][0]["display_name"], Value::Null);
}

/// [privacy] A task name with the shape of a key is left out. The task stays.
#[test]
fn a_task_name_with_a_key_shape_is_left_out() {
    let tree = Tree::new("tasks-name-shape");
    // Made here, so that the repository holds no such text.
    let shaped = format!("h{}_abcdefghijklmn0p", "f");
    write_list(
        &list_dir(&tree, "Claude", "claude-code-sessions"),
        json!([{"id": "example-ping", "displayName": shaped, "cwd": format!("/Users/example/{shaped}")}]),
    );
    let read = || wire(&read_body(&tree, true, Some(&KEY)).unwrap());
    let mut expected = crate::key_shapes::without_the_rule(read);
    assert_eq!(expected["tasks"][0]["display_name"], shaped.as_str());
    expected["tasks"][0]["display_name"] = Value::Null;
    expected["tasks"][0]["workspace_label"] = Value::Null;
    assert_eq!(read(), expected);
}

/// [privacy] A list with a task name of the shape of a key goes up once without
/// it and is then unchanged. Each pass reads its record from disk, as after a
/// restart.
#[test]
fn a_list_with_a_key_shape_is_sent_once_without_it() {
    let tree = Tree::new("tasks-name-shape-sent");
    // Made here, so that the repository holds no such text.
    let shaped = format!("h{}_abcdefghijklmn0p", "f");
    write_list(
        &list_dir(&tree, "Claude", "claude-code-sessions"),
        json!([{"id": "example-ping", "displayName": shaped}]),
    );
    let on = tasks_hint(Some(TASKS_SCHEMA), true);
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(T0_SECS);
    let sent = |now| {
        let (outcome, request) = task_pass(&tree, &on, now, Some(("200 OK", ACCEPTED)));
        assert_eq!(outcome.tasks.status, "uploaded");
        request.unwrap()["tasks"][0]["display_name"].clone()
    };
    assert_eq!(
        crate::key_shapes::without_the_rule(|| sent(t0)),
        shaped.as_str()
    );
    assert_eq!(sent(t0 + 7 * HOUR), Value::Null);
    let (outcome, _) = task_pass(&tree, &on, t0 + 14 * HOUR, None);
    assert_eq!(outcome.tasks.status, "unchanged");
}
