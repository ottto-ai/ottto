//! The Claude desktop scheduled task list: reader, posting, the source
//! upload deadline, the workspace hash and the wire fixtures.

use super::super::scheduled_tasks::{
    digest, read, Body, Coverage, Inputs, Schedule, Task, SCHEMA as TASKS_SCHEMA,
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
    decode_activity_hint(json!({
        "source": "claude_code", "server_time": "2026-12-07T00:00:00Z",
        "record_count_15m": 0, "record_count_24h": 0,
        "local_usage_reconciliation_enabled": true, "backfill_window_days": 183,
        "recommended_scan_after": "2026-12-07T00:05:00Z",
        "session_titles_enabled": names, "workspace_labels_enabled": names,
        "session_attribution_enabled": true,
        "session_attribution_hmac_key": URL_SAFE_NO_PAD.encode(KEY),
        "session_attribution_hmac_key_version": "hmac-sha256:v1",
        "scheduled_task_inventory_contract": contract,
    }))
    .unwrap()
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
    read(&Inputs {
        home: &tree.home,
        names_on,
        key,
        machine_id: "machine-a",
        scanned_at: "2026-12-11T10:35:00Z",
    })
}

fn wire(body: &Body) -> Value {
    serde_json::to_value(body).unwrap()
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

/// One arm pass with only the task contract on; `answer` is the stub
/// receiver's status line and body (None: any upload panics).
fn task_pass(
    tree: &Tree,
    hint: &ActivityHintResponse,
    now: SystemTime,
    answer: Option<(&'static str, &'static str)>,
) -> (Outcome, Option<Value>) {
    let (client, server) = match answer {
        Some((status, body)) => {
            let (client, address, server) = stub_status(status, body, Box::new(nothing));
            (client, Some((address, server)))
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
        eligible: &|| true,
        support_dir: &tree.support,
        identity: "synthetic-destination",
        home: &tree.home,
        machine_id: "machine-a",
        hint,
        policy: SnapshotUploadPolicy::from_hint(hint),
    };
    let outcome = run(
        &pass,
        || panic!("the memory contract is off"),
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

/// [behaviour] Posts only on a changed body (at the next ceiling) or a week
/// on; only `{"accepted": true}` saves; a refusal, an unknown answer or a
/// failed request saves nothing, so the next pass posts a fresh scan; with
/// no contract nothing is read or written.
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
    for (contract, names) in [(None, true), (Some("scheduled_task_inventory.v2"), true)] {
        assert_eq!(
            tasks_status(&tasks_hint(contract, names), t0, None),
            "contract_off"
        );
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

    let t1 = t0 + 42 * HOUR;
    let (outcome, request) = task_pass(&tree, &on, t1, Some(("200 OK", ACCEPTED)));
    assert_eq!((outcome.tasks.status, outcome.tasks.tasks), ("uploaded", 1));
    assert_eq!(
        request.unwrap()["tasks"][0]["schedule"]["expression"],
        "@hourly"
    );
    assert_eq!(saved().1, Some(rfc3339(t1)));
    assert!(outcome
        .to_string()
        .contains("tasks_status=uploaded tasks=1 tasks_body_bytes="));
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
