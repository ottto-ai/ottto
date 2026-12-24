//! Synthetic T3 records. The schema intentionally has no prompt or title columns.
use super::*;
use crate::snapshots::{
    codex_file_join, codex_sqlite_read::tests::copy_database, semantic_attribution,
    snapshot_content_hash, snapshot_fingerprint, snapshot_semantic_component_hashes,
    snapshot_upload_body_witness, OwnedSourceScanStep, ScanIndex, SnapshotItem,
    SnapshotUploadPolicy,
};
use crate::test_scratch::ScratchDir;
use serde_json::{json, Value};
use std::fs;

fn schema(c: &Connection) {
    c.execute_batch("
        CREATE TABLE orchestration_v2_projection_threads(thread_id TEXT PRIMARY KEY,deleted_at TEXT,payload_json TEXT);
        CREATE TABLE orchestration_v2_projection_provider_threads(provider_thread_id TEXT PRIMARY KEY,driver TEXT,payload_json TEXT);
        CREATE TABLE orchestration_v2_projection_runs(run_id TEXT PRIMARY KEY,thread_id TEXT,ordinal INTEGER,payload_json TEXT);
        CREATE INDEX run_thread ON orchestration_v2_projection_runs(thread_id, ordinal);
        CREATE TABLE orchestration_v2_projection_messages(message_id TEXT PRIMARY KEY,payload_json TEXT);
        CREATE TABLE orchestration_v2_projection_run_attempts(attempt_id TEXT PRIMARY KEY,run_id TEXT,provider_thread_id TEXT,payload_json TEXT);
        CREATE INDEX attempt_run ON orchestration_v2_projection_run_attempts(run_id);
        CREATE TABLE orchestration_v2_projection_provider_turns(run_attempt_id TEXT PRIMARY KEY);
    ").unwrap();
}

fn run(c: &Connection, id: &str, driver: &str, ordinal: i64, first: i64, message: Value) {
    let run = format!("{id}-{ordinal}");
    let provider = format!("{id}-{first}");
    c.execute(
        "INSERT OR IGNORE INTO orchestration_v2_projection_threads VALUES (?1,NULL,'{}')",
        [id],
    )
    .unwrap();
    c.execute(
        "INSERT OR IGNORE INTO orchestration_v2_projection_provider_threads VALUES (?1,?2,?3)",
        rusqlite::params![
            provider,
            driver,
            json!({"firstRunOrdinal":first}).to_string()
        ],
    )
    .unwrap();
    c.execute(
        "INSERT INTO orchestration_v2_projection_runs VALUES (?1,?2,?3,?4)",
        rusqlite::params![run, id, ordinal, json!({"userMessageId":run}).to_string()],
    )
    .unwrap();
    c.execute(
        "INSERT INTO orchestration_v2_projection_messages VALUES (?1,?2)",
        [&run, &message.to_string()],
    )
    .unwrap();
    c.execute(
        "INSERT INTO orchestration_v2_projection_run_attempts VALUES (?1,?1,?2,?3)",
        rusqlite::params![
            run,
            provider,
            json!({"nativeThreadId":id,"startedAt":1,"reason":"initial"}).to_string()
        ],
    )
    .unwrap();
    c.execute(
        "INSERT INTO orchestration_v2_projection_provider_turns VALUES (?1)",
        [run],
    )
    .unwrap();
}

fn agent() -> Value {
    json!({"createdBy":"agent", "creationSource":"mcp"})
}

pub(in crate::snapshots) fn codex_store(home: &Path, id: &str) -> PathBuf {
    let dir = t3_userdata_dir(home);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("statev2.sqlite");
    let db = Connection::open(&path).unwrap();
    schema(&db);
    for ordinal in 1..=2 {
        run(&db, id, "codex", ordinal, 1, agent());
    }
    path
}

/// [behaviour] Precedence matters for scheduled agent messages, app wakes and steers.
#[test]
fn sender_precedence() {
    use Sender::*;
    for (flags, expected) in [
        (
            Flags {
                restarted: true,
                scheduled: true,
                ..Default::default()
            },
            None,
        ),
        (
            Flags {
                scheduled: true,
                agent: true,
                ..Default::default()
            },
            Some(Schedule),
        ),
        (
            Flags {
                agent: true,
                linked: true,
                server: true,
                ..Default::default()
            },
            Some(Agent),
        ),
        (
            Flags {
                agent: true,
                server: true,
                ..Default::default()
            },
            Some(App),
        ),
        (
            Flags {
                person: true,
                automatic: true,
                ..Default::default()
            },
            Some(App),
        ),
        (
            Flags {
                agent: true,
                ..Default::default()
            },
            Some(Agent),
        ),
        (
            Flags {
                person: true,
                ..Default::default()
            },
            Some(Person),
        ),
        (Flags::default(), None),
    ] {
        assert_eq!(classify(flags), expected);
    }
}

fn root(source: SnapshotSource, id: &str) -> SnapshotAccumulator {
    let mut acc = SnapshotAccumulator::new(source);
    acc.source_session_id = Some(id.into());
    acc.claude_owned_session_id_observed = true;
    acc.origin.entrypoint = Some("t3-code".into());
    acc.origin.originator = Some("T3 Code".into());
    acc
}

/// [behaviour] Exact attempt binding, executed prompts and fresh provider epochs.
/// Includes a scheduled slash command with no transcript annotation.
#[test]
fn opening_and_followups_require_independent_proof() {
    let db = Connection::open_in_memory().unwrap();
    schema(&db);
    let person = json!({"createdBy":"user","creationSource":"web"});
    let schedule = json!({"createdBy":"user","scheduledTaskId":"task"});
    let claude = "claudeAgent";
    for ordinal in 1..=8 {
        let msg = match ordinal {
            1 => agent(),
            4 | 7 => schedule.clone(),
            _ => person.clone(),
        };
        run(&db, "mixed", claude, ordinal, 1, msg);
        if ordinal < 8 {
            run(&db, "manual", claude, ordinal, 1, person.clone());
        }
    }
    for ordinal in 1..=2 {
        run(&db, "tool", "codex", ordinal, 1, agent());
    }
    run(
        &db,
        "manual",
        claude,
        8,
        1,
        json!({"createdBy":"user","creationSource":"web","notification":{"source":{"kind":"system"}}}),
    );
    run(&db, "attempt", claude, 2, 1, schedule.clone());
    db.execute_batch(r#"INSERT INTO orchestration_v2_projection_provider_threads VALUES ('pending','claudeAgent','{"firstRunOrdinal":2}');
        INSERT INTO orchestration_v2_projection_run_attempts VALUES ('pending','attempt-2','pending','{"nativeThreadId":"attempt"}')"#).unwrap();
    run(&db, "fresh", claude, 5, 5, schedule.clone());
    run(&db, "adopted", claude, 2, 1, schedule.clone());
    run(&db, "refused", claude, 1, 1, schedule.clone());
    run(&db, "refused", claude, 2, 1, person.clone());
    for (id, msg) in [("steer", agent()), ("reverse", person.clone())] {
        run(&db, id, "codex", 1, 1, msg);
        db.execute("INSERT INTO orchestration_v2_projection_run_attempts VALUES (?1,?1||'-1',?1||'-1',json_object('reason','steering_restart'))",[id]).unwrap();
    }
    for id in ["deleted", "purged", "missing"] {
        run(&db, id, claude, 1, 1, person.clone());
        run(&db, id, claude, 2, 1, agent());
    }
    db.execute_batch(
        "
        UPDATE orchestration_v2_projection_runs SET thread_id='manual' WHERE run_id='fresh-5';
        DELETE FROM orchestration_v2_projection_provider_turns WHERE run_attempt_id='refused-1';
        UPDATE orchestration_v2_projection_threads SET deleted_at='gone' WHERE thread_id='deleted';
        DELETE FROM orchestration_v2_projection_runs WHERE run_id='purged-2';
        DELETE FROM orchestration_v2_projection_messages WHERE message_id='missing-2';
    ",
    )
    .unwrap();
    let map = query(&db).unwrap();
    let get = |source, id: &str| json!(root(source, id).t3_dispatch(Path::new(id), Some(&map)));
    use SnapshotSource::{ClaudeCode, Codex};
    assert_eq!(
        get(ClaudeCode, "attempt"),
        json!({"app":"t3_code","version":1,"followup_senders":[]})
    );
    let mixed = get(ClaudeCode, "mixed");
    assert_eq!(
        mixed,
        json!({"app":"t3_code","version":1,"opening_sender":"agent","followup_senders":["schedule"]})
    );
    assert_eq!(
        get(Codex, "tool"),
        json!({"app":"t3_code","version":1,"opening_sender":"agent","followup_senders":["agent"]})
    );
    assert_eq!(
        get(ClaudeCode, "manual"),
        json!({"app":"t3_code","version":1,"opening_sender":"person","followup_senders":[]})
    );
    assert_eq!(get(ClaudeCode, "fresh")["opening_sender"], "schedule");
    assert_eq!(
        get(ClaudeCode, "adopted"),
        json!({"app":"t3_code","version":1,"followup_senders":["schedule"]})
    );
    for (source, id) in [
        (Codex, "steer"),
        (Codex, "reverse"),
        (ClaudeCode, "refused"),
    ] {
        assert_eq!(
            get(source, id),
            json!({"app":"t3_code","version":1,"followup_senders":[]})
        );
    }
    for id in ["deleted", "purged", "missing", "tool"] {
        assert_eq!(get(ClaudeCode, id), Value::Null);
    }
    let mut acc = root(ClaudeCode, "mixed");
    let path = Path::new("mixed.jsonl");
    acc.claude_fork_parent = Some(String::new());
    assert_eq!(
        json!(acc.t3_dispatch(path, Some(&map))),
        get(ClaudeCode, "adopted")
    );
    acc.claude_owned_session_id_conflicted = true;
    assert!(acc.t3_dispatch(path, Some(&map)).is_none());
    let mut acc = root(Codex, "tool");
    acc.codex_is_fork = true;
    assert_eq!(
        json!(acc.t3_dispatch(path, Some(&map))),
        json!({"app":"t3_code","version":1,"followup_senders":["agent"]})
    );
    acc.origin.source_subagent = Some(true);
    assert!(acc.t3_dispatch(path, Some(&map)).is_none());
    assert!(!format!("{map:?}").contains("mixed"));
}

/// [behaviour] A stable idle read is reusable. A WAL appearing before verification
/// invalidates it. Neither route changes any byte of the provider store.
#[test]
fn stamps_guard_idle_and_wal_and_schema_changes() {
    let home = ScratchDir::canonical("t3-store");
    let path = codex_store(home.as_ref(), "tool");
    let dir = path.parent().unwrap();
    let mut facts = Facts::default();
    let bytes = || {
        fs::read_dir(dir)
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (e.file_name(), fs::read(e.path()).unwrap())
            })
            .collect::<BTreeMap<_, _>>()
    };
    let idle = bytes();
    let cached = load(home.as_ref(), &mut facts).unwrap();
    assert!(Arc::ptr_eq(
        &cached,
        &load(home.as_ref(), &mut facts).unwrap()
    ));
    assert_eq!(idle, bytes());
    let stamp = SourceStamp::capture_sqlite(&path).unwrap();
    assert_eq!(read(&path, &stamp, Instant::now()).unwrap_err(), "deadline");
    let reader = CodexSqliteRead::open_stamped(
        &path,
        OpenFlags::SQLITE_OPEN_READ_ONLY,
        Duration::ZERO,
        Some(&stamp),
    )
    .unwrap();
    let writer = home.join("writer.sqlite");
    fs::copy(&path, &writer).unwrap();
    let db = Connection::open(&writer).unwrap();
    db.execute_batch(
        "PRAGMA journal_mode=WAL; UPDATE orchestration_v2_projection_threads SET deleted_at='gone'",
    )
    .unwrap();
    copy_database(&writer, &path, true);
    assert!(reader.read(query).is_err());
    assert!(reader.after_stamp().is_none());
    drop(reader);
    let wal = bytes();
    let updated = load(home.as_ref(), &mut facts).unwrap();
    assert!(
        updated
            .get(SnapshotSource::Codex, "tool")
            .unwrap()
            .incomplete
    );
    assert_eq!(wal, bytes());
    db.execute_batch("DROP TABLE orchestration_v2_projection_runs")
        .unwrap();
    copy_database(&writer, &path, true);
    assert_eq!(
        read(
            &path,
            &SourceStamp::capture_sqlite(&path).unwrap(),
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap_err(),
        "unsupported"
    );
    assert!(load(home.as_ref(), &mut facts).is_none());
    assert!(facts.kept.is_empty());
}

/// [behaviour] Missing or invalid support never opens the store or survives policy.
#[test]
fn dispatch_requires_live_support_and_consent() {
    let home = ScratchDir::canonical("t3-capability");
    codex_store(home.as_ref(), "tool");
    let cache = SharedCache::default();
    let source = SnapshotSource::Codex;
    for (enabled, support, allowed) in [
        (true, Value::Null, false),
        (true, json!("true"), false),
        (false, json!(true), false),
        (true, json!(false), false),
        (true, json!(true), true),
    ] {
        let mut value = json!({"source":"codex","server_time":"2026-10-01T00:00:00Z","record_count_15m":0,"record_count_24h":0,
            "local_usage_reconciliation_enabled":true,"backfill_window_days":183,"recommended_scan_after":"2026-10-01T00:00:00Z","session_attribution_enabled":enabled});
        if !support.is_null() {
            value["host_dispatch_supported"] = support;
        }
        let hint = crate::snapshot_client::decode_activity_hint(value).unwrap();
        assert!(json!(hint).get("host_dispatch_supported").is_none());
        let scan = OwnedSourceScan::new(
            source,
            &[],
            ScanIndex::default(),
            "2026-10-01T00:00:00Z",
            183,
            10,
            None,
            &[],
            false,
        )
        .with_host_dispatch(home.as_ref(), &cache, &hint);
        assert_eq!(scan.codex_title_metadata.t3_dispatch.is_some(), allowed);
        let mut item = SnapshotItem {
            host_dispatch: Some(Default::default()),
            ..Default::default()
        };
        let policy = SnapshotUploadPolicy::from_hint(&hint);
        crate::upload_policy::apply_upload_policy_with_scheduler_labels(
            source,
            std::slice::from_mut(&mut item),
            policy,
            false,
            hint.host_dispatch_supported,
        );
        assert_eq!(item.host_dispatch.is_some(), allowed);
        crate::upload_policy::apply_upload_policy(source, std::slice::from_mut(&mut item), policy);
        assert!(item.host_dispatch.is_none());
    }
}

/// [format] Only the attribution slot takes the sorted JSON and trailing NUL.
#[test]
fn sender_classes_are_authenticated_only_in_attribution() {
    use sha2::{Digest, Sha256};
    let mut item = SnapshotItem::default();
    let source = SnapshotSource::Codex;
    let before = snapshot_semantic_component_hashes(source, &item);
    let witness = snapshot_upload_body_witness(&item);
    assert!(json!(item).get("host_dispatch").is_none());
    assert_eq!(
        semantic_attribution(&item).to_string(),
        r#"{"facts":[],"origin":null}"#
    );
    item.host_dispatch = Some(HostDispatch {
        app: App::T3Code,
        opening: Some(Sender::Schedule),
        followups: [true, true, false],
    });
    let expected = r#"{"facts":[],"host_dispatch":{"app":"t3_code","followup_senders":["agent","app"],"opening_sender":"schedule","version":1},"origin":null}"#;
    assert_eq!(semantic_attribution(&item).to_string(), expected);
    let mut after = snapshot_semantic_component_hashes(source, &item);
    assert_eq!(
        after["attribution"],
        format!("{:x}", Sha256::digest(format!("{expected}\0").as_bytes()))
    );
    assert_eq!(
        snapshot_content_hash(source, "session", &before),
        snapshot_content_hash(source, "session", &after)
    );
    assert_eq!(snapshot_upload_body_witness(&item), witness);
    after.insert("attribution", before["attribution"].clone());
    assert_eq!(before, after);
    let policy = SnapshotUploadPolicy {
        session_attribution_enabled: true,
        ..Default::default()
    };
    crate::upload_policy::apply_upload_policy_v1(source, std::slice::from_mut(&mut item), policy);
    assert!(item.host_dispatch.is_none());
    assert_eq!(
        item.snapshot_fingerprint,
        snapshot_fingerprint(source, &item)
    );
}

/// [regress] Unbound threads cannot evict an old binding or grow retained storage.
#[test]
fn old_bindings_survive_unrelated_threads() {
    let db = Connection::open_in_memory().unwrap();
    schema(&db);
    run(&db, "old", "codex", 1, 1, agent());
    run(&db, "orphan", "codex", 1, 1, agent());
    db.execute_batch("DELETE FROM orchestration_v2_projection_runs WHERE thread_id='orphan'")
        .unwrap();
    let before = query(&db).unwrap();
    db.execute_batch(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<5000)
        INSERT INTO orchestration_v2_projection_threads SELECT i,NULL,'{}' FROM n",
    )
    .unwrap();
    let map = query(&db).unwrap();
    assert_eq!(map.threads, 5002);
    assert_eq!(map.len(), 1);
    let dispatch = root(SnapshotSource::Codex, "old")
        .t3_dispatch(Path::new("old"), Some(&map))
        .unwrap();
    assert_eq!(dispatch.opening, Some(Sender::Agent));
    if crate::heap_layout_bound::layout_supported() {
        let charge = |map: &T3Dispatch| crate::heap_layout_bound::bound(map, 4096).unwrap();
        assert_eq!(charge(&before), charge(&map));
    }
}

/// [behaviour] One attempt scan and indexed joins cover every native session.
#[test]
fn large_store_keeps_all_bindings_and_probes_turns_by_index() {
    let db = Connection::open_in_memory().unwrap();
    schema(&db);
    db.execute_batch(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<20000)
        INSERT INTO orchestration_v2_projection_threads SELECT printf('%036d',i),NULL,'{}' FROM n;
        INSERT INTO orchestration_v2_projection_provider_threads
            SELECT thread_id,'codex',json_object('firstRunOrdinal',1) FROM orchestration_v2_projection_threads;
        INSERT INTO orchestration_v2_projection_runs
            SELECT thread_id,thread_id,1,json_object('userMessageId',thread_id) FROM orchestration_v2_projection_threads;
        INSERT INTO orchestration_v2_projection_messages
            SELECT thread_id,json_object('createdBy','agent') FROM orchestration_v2_projection_threads;
        INSERT INTO orchestration_v2_projection_run_attempts
            SELECT thread_id,thread_id,thread_id,json_object('nativeThreadId',thread_id,'startedAt',1)
            FROM orchestration_v2_projection_threads;
        INSERT INTO orchestration_v2_projection_provider_turns SELECT thread_id FROM orchestration_v2_projection_threads;",
    )
    .unwrap();
    let map = query(&db).unwrap();
    assert_eq!(map.threads, 20_000);
    assert_eq!(map.len(), 20_000);
    for i in 1..=20_000 {
        let session = map.get(SnapshotSource::Codex, &format!("{i:036}")).unwrap();
        assert!(session.executed && !session.incomplete);
        assert_eq!(session.dispatch.opening, Some(Sender::Agent));
    }
    if crate::heap_layout_bound::layout_supported() {
        let bytes = crate::heap_layout_bound::bound(&map, usize::MAX).unwrap();
        assert_eq!(bytes - std::mem::size_of_val(&map), 20_000 * (24 + 36));
    }
    let mut plan = db.prepare(&format!("EXPLAIN QUERY PLAN {SQL}")).unwrap();
    let details = plan
        .query_map([], |r| r.get::<_, String>(3))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(
        details
            .iter()
            .filter(|line| line.starts_with("SCAN a"))
            .count(),
        1,
        "{details:?}"
    );
    for probe in ["p", "r", "h", "m", "t", "x"] {
        let search = format!("SEARCH {probe} USING");
        assert!(
            details.iter().any(|line| line.contains(&search)),
            "{details:?}"
        );
    }
}

/// [behaviour] Both physical members of a joined owner receive the same classification.
#[test]
fn joined_owner_uses_the_page_map() {
    let home = ScratchDir::canonical("t3-joined");
    let sessions = home.join("sessions");
    fs::create_dir_all(&sessions).unwrap();
    let id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    codex_store(home.as_ref(), id);
    for (name, usage, total) in [("a", 100, 100), ("b", 200, 300)] {
        let mut rows = codex_file_join::tests::member(id, name, usage, total);
        rows[0]["payload"]["originator"] = json!("T3 Code");
        fs::write(
            sessions.join(format!("{name}.jsonl")),
            rows.iter()
                .map(|row| row.to_string() + "\n")
                .collect::<String>(),
        )
        .unwrap();
    }
    let mut scan = OwnedSourceScan::new(
        SnapshotSource::Codex,
        &[sessions],
        ScanIndex::default(),
        "2026-10-06T23:00:00Z",
        7,
        2,
        None,
        &[],
        false,
    );
    scan.codex_title_metadata.t3_dispatch = SharedCache::default().t3_dispatch(home.as_ref());
    loop {
        match scan.step(None) {
            OwnedSourceScanStep::Pending(next) => scan = next,
            OwnedSourceScanStep::Complete { scan, .. } => {
                assert_eq!(scan.snapshots.len(), 2);
                for item in scan.snapshots {
                    assert_eq!(item.input_tokens, 300);
                    assert_eq!(json!(item.host_dispatch)["opening_sender"], "agent");
                }
                break;
            }
        }
    }
}

/// [behaviour] Unrelated bindings cannot exhaust continuation admission.
#[test]
fn the_paused_share_only_keeps_codex_candidates() {
    let mut all = T3Dispatch::default();
    let owner = String::from("owner");
    for source in [SnapshotSource::ClaudeCode, SnapshotSource::Codex] {
        let mut rows = Bindings::new();
        rows.insert(owner.clone(), (true, Session::default()));
        rows.extend((0..2500).map(|i| (i.to_string(), (true, Session::default()))));
        all.sessions[source.slot()] = T3Dispatch::freeze(rows);
    }
    let share = all.for_codex(std::iter::once(&owner));
    assert_eq!(share.len(), 1);
    assert!(share.get(SnapshotSource::Codex, &owner).is_some());
    if crate::heap_layout_bound::layout_supported() {
        assert!(crate::heap_layout_bound::bound(&share, 4096).is_some());
    }
}

/// [format] A local start survives quiet scans and older pages without
/// adding anything to the upload or to the active session list.
#[test]
fn observed_host_starts_stay_local_across_incremental_scans() {
    use crate::active_sessions::{host_starts, reconcile_active_sessions};
    use time::{format_description::well_known::Rfc3339, OffsetDateTime};
    let home = ScratchDir::canonical("host-starts");
    let source = SnapshotSource::Codex;
    let reconcile = |items: &[SnapshotItem]| {
        reconcile_active_sessions(
            &home,
            source,
            items,
            None,
            None,
            "2026-01-20T00:00:00Z",
            Duration::from_secs(60),
        )
        .unwrap()
    };
    let session = |app, start: &str| SnapshotItem {
        host_dispatch: Some(HostDispatch {
            app,
            ..Default::default()
        }),
        source_started_at: Some(start.into()),
        ..Default::default()
    };
    let conductor = App::Conductor { fresh: true };
    let observed = [
        session(App::T3Code, "2026-01-01T01:00:00+01:00"),
        session(conductor, "2026-01-02T00:00:00Z"),
    ];
    let before = serde_json::to_vec(&observed).unwrap();
    assert!(reconcile(&observed).sessions.is_empty());
    assert_eq!(serde_json::to_vec(&observed).unwrap(), before);
    assert_eq!(
        json!(observed[1])["host_dispatch"],
        json!({"version":1,"app":"conductor"})
    );
    reconcile(&[
        session(conductor, "2025-12-31T00:00:00Z"),
        session(App::T3Code, "9999-01-01T00:00:00Z"),
        session(conductor, "invalid"),
        SnapshotItem {
            source_started_at: Some("2026-01-03T00:00:00Z".into()),
            ..Default::default()
        },
    ]);
    let local = json!(reconcile(&[]));
    assert!(local.get("host_starts").is_none());
    let starts = host_starts(&home, source);
    let nanos = |at: &str| {
        OffsetDateTime::parse(at, &Rfc3339)
            .unwrap()
            .unix_timestamp_nanos()
    };
    assert_eq!(starts.t3_code, Some(nanos("2026-01-01T00:00:00Z")));
    assert_eq!(starts.conductor, Some(nanos("2026-01-02T00:00:00Z")));
}
