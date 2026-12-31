//! Stopped folders on the real runner. A session that only stopped folders
//! contribute to is read and kept, never sent; Start sends it once, as a cold
//! Full reads it. Passes save and reload; `restart` drops the in-memory
//! service state. Every input is synthetic.
use super::super::*;
use crate::snapshot_roots::confirmed::{tests::SAVES, Registry, Scope};

const SESSION: &str = IDENTITY_PIPELINE_ROOT;
const OTHER: &str = "3448a80a-f36e-4cbc-a5bb-50fc66430ba5";

/// Registers `folder` in the folder list and returns its transcript tree.
fn register(support: &Path, home: &Path, source: SnapshotSource, folder: &Path) -> PathBuf {
    let tree = folder.join(match source {
        SnapshotSource::Codex => "sessions",
        _ => "projects",
    });
    std::fs::create_dir_all(&tree).unwrap();
    let mut registry = Registry::load(support).unwrap();
    registry.add(home, source, folder).unwrap();
    registry.save(support).unwrap();
    tree
}

impl OracleHome {
    /// The scan roots the trace labels: the home's own and every listed
    /// folder's.
    pub(crate) fn scan_roots(&self) -> Vec<PathBuf> {
        let mut roots = self.source.default_roots(&self.fixture.home);
        let support = &self.support;
        if let Ok(scope) = Scope::capture(support, &self.fixture.home, self.source) {
            scope.append(&mut roots);
        }
        roots
    }
}

fn add_folder(home: &OracleHome, name: &str) -> PathBuf {
    let folder = home.fixture.base.join(name);
    register(&home.support, &home.fixture.home, home.source, &folder)
}

fn set_stopped(home: &OracleHome, name: &str, stopped: bool) {
    let folder = home.fixture.base.join(name);
    let mut registry = Registry::load(&home.support).unwrap();
    for row in registry.rows.iter_mut().filter(|row| row.path == folder) {
        row.stopped = stopped;
    }
    registry.save(&home.support).unwrap();
}

fn command(home: &OracleHome, mut value: Value) -> Option<Value> {
    // Keep control dispatch out of the scan runner's ordered effect trace.
    let _dispatch = Recording::start();
    let _home = EnvVarGuard::set_path("HOME", &home.fixture.home);
    value["request_id"] = json!("folders");
    value["protocol_version"] = json!(16);
    value["schema_version"] = json!(1);
    value["client_kind"] = json!("companion_app");
    let response = crate::control::handle_request_with_peer(
        &home.daemon,
        serde_json::from_value(value).unwrap(),
        Some(crate::control::LocalClientPeer::trusted_for_tests()),
    );
    response.payload
}

fn change_sending(home: &OracleHome, id: &str, stopped: bool) {
    let source = home.source;
    let change = json!({"command":"transcript_folder_set_stopped","source":source,"id":id,"stopped":stopped});
    let mut wrong = change.clone();
    wrong["source"] = json!(if source == SnapshotSource::Codex {
        "claude_code"
    } else {
        "codex"
    });
    assert!(command(home, wrong).is_none());
    let mut stale = change.clone();
    stale["id"] = json!("unknown");
    assert!(command(home, stale).is_none());
    let before = SAVES.get();
    for _ in 0..2 {
        assert_eq!(
            command(home, change.clone()).unwrap(),
            json!({"schema_version":1,"source":source,"id":id,"stopped":stopped})
        );
    }
    assert_eq!(SAVES.get() - before, 1);
    let list = command(
        home,
        json!({"command":"transcript_folders_list","source":source}),
    )
    .unwrap();
    assert_eq!(list["supports_stop"], true);
    assert_eq!(list["folders"][0]["stopped"], stopped);
}

/// [money] Same physical files and registration id, two fresh destinations.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn automatic_and_command_admission_send_identical_bodies() {
    for (source, name, marker, tree) in [
        (
            SnapshotSource::ClaudeCode,
            ".claude-work",
            ".claude.json",
            "projects",
        ),
        (
            SnapshotSource::Codex,
            ".codex-work",
            "config.toml",
            "sessions",
        ),
    ] {
        let recording = Recording::start();
        let server = OracleServer::new(source, recording.handle());
        let mut auto = OracleHome::new(source, &server);
        auto.row = "automatic_folder";
        if source == SnapshotSource::ClaudeCode {
            std::fs::remove_file(auto.transcript()).unwrap();
        }
        let path = auto.fixture.home.join(name);
        std::fs::create_dir_all(path.join(tree)).unwrap();
        std::fs::write(path.join(marker), []).unwrap();
        write_session(source, &path.join(tree), 2);
        let first = auto.cycle(&server, &recording);
        assert_durable(&first);
        assert_eq!(on_wire(&first, SESSION), 1);
        let registered = Registry::load(&auto.support).unwrap();
        let server = OracleServer::new(source, recording.handle());
        let mut manual = OracleHome::new(source, &server);
        manual.row = "command_folder";
        manual.fixture.home.clone_from(&auto.fixture.home);
        let _secrets = EnvVarGuard::set_path(
            OTTTO_SECRET_FALLBACK_DIR_ENV,
            &auto.fixture.base.join("oracle-secrets"),
        );
        let reply = command(
            &manual,
            json!({"command":"transcript_folder_add","source":source,"path":path}),
        )
        .unwrap();
        let mut db = Registry::load(&manual.support).unwrap();
        assert_eq!(reply["folder"]["id"], db.rows[0].id);
        db.rows[0].id.clone_from(&registered.rows[0].id);
        db.save(&manual.support).unwrap();
        let second = manual.cycle(&server, &recording);
        assert_durable(&second);
        let saved = |home: &OracleHome| {
            std::fs::read(home.support.join("transcript-folders.json")).unwrap()
        };
        assert_eq!(
            (saved(&auto), first.batches),
            (saved(&manual), second.batches)
        );
        std::fs::rename(&path, auto.fixture.base.join("away")).unwrap();
        change_sending(&manual, &db.rows[0].id, true);
        std::fs::create_dir(path).unwrap();
        change_sending(&manual, &db.rows[0].id, false);
    }
}

fn transcript_in(source: SnapshotSource, tree: &Path, session: &str) -> PathBuf {
    match source {
        SnapshotSource::Codex => tree.join(format!("{session}.jsonl")),
        _ => tree
            .join("-synthetic-repo")
            .join(format!("{session}.jsonl")),
    }
}

/// One session with `requests` requests: Claude after its org marker, Codex
/// as bound token records over one cumulative total.
fn session_rows(source: SnapshotSource, session: &str, requests: u64) -> Vec<Value> {
    if source == SnapshotSource::Codex {
        let created = "2026-11-01T07:00:00Z";
        let mut rows = codex_member(session, "r1", 100, 100, created);
        for n in 1..requests {
            let mut pair = codex_member(session, &format!("r{}", n + 1), 10, 100 + 10 * n, created);
            pair.remove(0);
            rows.extend(pair);
        }
        return rows;
    }
    let mut rows = vec![
        json!({"timestamp":"2026-11-01T07:00:00Z","type":"attachment",
        "sessionId":session,"attachment":{"type":"credential_org",
        "organizationUuid":IDENTITY_PIPELINE_ORG}}),
    ];
    for n in 1..=requests {
        rows.push(
            json!({"timestamp":format!("2026-11-01T07:0{n}:00Z"),"type":"assistant",
            "sessionId":session,"requestId":format!("req_{session}_{n}"),
            "cwd":"/synthetic/workspace","message":{"id":format!("msg_{session}_{n}"),
                "model":"claude-haiku-4-5","usage":{"input_tokens":10 * n,"output_tokens":n}}}),
        );
    }
    rows
}

/// The session's files in `tree`. Codex is a joined group: a first member
/// and a second one that grows.
fn write_session(source: SnapshotSource, tree: &Path, requests: u64) {
    if source == SnapshotSource::ClaudeCode {
        return write_rows_at(
            &transcript_in(source, tree, SESSION),
            &session_rows(source, SESSION, requests),
        );
    }
    let first = codex_member(SESSION, "a", 100, 100, "2026-11-01T07:00:00Z");
    write_rows_at(&tree.join("a.jsonl"), &first);
    let mut second = Vec::new();
    for n in 1..=requests {
        let mut pair = codex_member(
            SESSION,
            &format!("b{n}"),
            10,
            100 + 10 * n,
            "2026-11-01T07:30:00Z",
        );
        if n > 1 {
            pair.remove(0);
        }
        second.extend(pair);
    }
    write_rows_at(&tree.join("b.jsonl"), &second);
}

/// The cycle's route. A joined Codex group finalizes a member copy for file
/// settlement besides the original, as main does, and the wire carries one;
/// the route keeps each item that reached the wire once.
fn route(
    cycle: &mut Cycle,
    source: SnapshotSource,
    server: &OracleServer,
) -> transition::RouteResult {
    if source == SnapshotSource::Codex {
        let wire = cycle
            .batches
            .iter()
            .map(|bytes| serde_json::from_slice::<Value>(bytes).unwrap())
            .collect::<Vec<_>>();
        let sent = |item: &SnapshotItem| {
            wire.iter()
                .flat_map(|batch| batch["snapshots"].as_array().unwrap())
                .any(|body| body["snapshot_fingerprint"] == item.snapshot_fingerprint)
        };
        let mut kept = BTreeSet::new();
        let mut once = |item: &SnapshotItem| kept.insert(item.snapshot_fingerprint.clone());
        cycle.finalized.retain(|item| sent(item) && once(item));
    }
    let mut route = emitted_route(cycle, source, server);
    if source == SnapshotSource::Codex {
        route.codex_evidence = transition::codex_evidence_of_items(&cycle.index, &cycle.finalized);
    }
    route
}

fn stopped_holds(cycle: &Cycle) -> usize {
    cycle
        .index
        .quarantined_snapshot_fingerprints
        .values()
        .filter(|record| {
            record.disposition == crate::snapshots::SnapshotQuarantineDisposition::FolderStopped
        })
        .count()
}

/// Turns on the reader harvest, so each pass attaches its line observer.
fn observe_lines(server: &OracleServer) {
    let mut hint = server.hint_extra.lock().unwrap();
    hint.insert("context_footprint_harvest_enabled".into(), true.into());
}

/// Lines the pass delivered to its line observer, over all its pages.
fn observed_lines(cycle: &Cycle) -> u64 {
    let pages = cycle.pages.iter();
    let observers = pages.filter_map(|page| page["counts"]["line_delivery"].as_object());
    let counts = observers.flat_map(|observers| observers.values());
    counts
        .map(|counts| counts["lines"].as_u64().unwrap_or(0))
        .sum()
}

/// Bodies of `session` the pass put on the wire.
fn on_wire(cycle: &Cycle, session: &str) -> usize {
    let batches = cycle.batches.iter();
    let batches = batches.map(|bytes| serde_json::from_slice::<Value>(bytes).unwrap());
    let bodies = |batch: Value| {
        let bodies = batch["snapshots"].as_array().cloned().unwrap_or_default();
        bodies
            .iter()
            .filter(|body| body["source_session_id"] == session)
            .count()
    };
    batches.map(bodies).sum()
}

/// The pass finished, sent nothing and counted nothing as unproven; the
/// accepted value is unchanged.
fn assert_holds(cycle: &Cycle, server: &OracleServer, placement: &BTreeMap<String, Value>) {
    assert!(cycle.finish.is_ok(), "{:?}", cycle.finish);
    assert!(cycle.finalized.is_empty(), "{:?}", cycle.finalized);
    assert!(cycle.batches.is_empty());
    assert_eq!(cycle.index.snapshot_unproven_terminal_count(), 0);
    assert_eq!(*server.placement.lock().unwrap(), *placement);
}

/// After a restart, a pass reads no transcript byte and sends nothing.
fn assert_quiet(home: &mut OracleHome, server: &OracleServer, recording: &Recording) -> Cycle {
    let placement = server.placement.lock().unwrap().clone();
    home.restart();
    let quiet = home.cycle(server, recording);
    assert_holds(&quiet, server, &placement);
    let mut route = emitted_route(&quiet, home.source, server);
    route.mode = transition::Mode::Restart;
    if home.source == SnapshotSource::Codex && route.io.cheap_checks.is_none() {
        // The joined group's quiet pass carries no cheap-check measure; it
        // still reads no file in full and parses or re-derives no byte.
        let io = &route.io;
        let read = (
            route.modes.0,
            io.consumed,
            io.rederive_head,
            io.rederive_named,
        );
        assert_eq!(read, (0, 0, 0, 0));
        return quiet;
    }
    transition::money_oracle::assert_quiet_restart_with_anchor_window(
        &route,
        quiet.quiet_anchor_window,
    );
    quiet
}

/// One cold Full of the same files on a fresh destination, every listed
/// folder sending.
fn cold_route(home: &OracleHome, folders: &[&str]) -> transition::RouteResult {
    let source = home.source;
    let recording = Recording::start();
    let server = OracleServer::new(source, recording.handle());
    let mut control = OracleHome::new(source, &server);
    control.row = "stop_cold";
    control.fixture.home.clone_from(&home.fixture.home);
    control.births.clone_from(&home.births);
    let _secrets = EnvVarGuard::set_path(
        OTTTO_SECRET_FALLBACK_DIR_ENV,
        &home.fixture.base.join("oracle-secrets"),
    );
    for name in folders {
        let folder = home.fixture.base.join(name);
        register(&control.support, &control.fixture.home, source, &folder);
    }
    let mut cold = control.cycle(&server, &recording);
    assert!(cold.finish.is_ok(), "{:?}", cold.finish);
    assert_durable(&cold);
    route(&mut cold, source, &server)
}

/// Row 1. A session sent and accepted grows while its only folder is
/// stopped: nothing is sent, nothing counts as unproven, and a quiet pass
/// after a restart reads nothing. Start sends the whole session once, equal
/// to a cold Full, and nothing after that.
fn stop_grow_restart_start(source: SnapshotSource) {
    let recording = Recording::start();
    let server = OracleServer::new(source, recording.handle());
    let mut home = OracleHome::new(source, &server);
    home.row = "stop_lifecycle";
    observe_lines(&server);
    if source == SnapshotSource::ClaudeCode {
        std::fs::remove_file(home.transcript()).unwrap();
    }
    let tree = add_folder(&home, "stoppable");
    write_session(source, &tree, 2);
    let mut sent = home.cycle(&server, &recording);
    assert!(sent.finish.is_ok(), "{:?}", sent.finish);
    let members = if source == SnapshotSource::Codex {
        2
    } else {
        1
    };
    assert_eq!(sent.finalized.len(), members);
    assert_durable(&sent);
    if source == SnapshotSource::ClaudeCode {
        assert!(
            observed_lines(&sent) > 0,
            "a sending file reaches the observer"
        );
    }
    let prior = route(&mut sent, source, &server);
    let id = Registry::load(&home.support).unwrap().rows.remove(0).id;
    change_sending(&home, &id, true);
    let placement = server.placement.lock().unwrap().clone();
    write_session(source, &tree, 3);
    let grown = home.cycle(&server, &recording);
    assert_holds(&grown, &server, &placement);
    assert_eq!(stopped_holds(&grown), 1);
    assert_eq!(
        observed_lines(&grown),
        0,
        "a stopped file reaches no observer"
    );
    let quiet = assert_quiet(&mut home, &server, &recording);
    assert_eq!(stopped_holds(&quiet), 1);

    change_sending(&home, &id, false);
    let mut started = home.cycle(&server, &recording);
    assert!(started.finish.is_ok(), "{:?}", started.finish);
    assert_eq!(started.batches.len(), 1);
    assert_eq!(on_wire(&started, SESSION), 1);
    assert!(!started.finalized.is_empty());
    assert_durable(&started);
    assert_eq!(stopped_holds(&started), 0);
    let started_route = route(&mut started, source, &server);
    assert_quiet(&mut home, &server, &recording);
    let cold = cold_route(&home, &["stoppable"]);
    transition::money_oracle::assert_equivalent(&cold, &started_route);
    transition::money_oracle::assert_no_smaller_reemit(
        SESSION,
        &prior,
        &started_route,
        &cold,
        false,
    );
}

#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn stopped_claude_session_grows_restarts_and_starts_once() {
    stop_grow_restart_start(SnapshotSource::ClaudeCode);
}

#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn stopped_codex_group_grows_restarts_and_starts_once() {
    stop_grow_restart_start(SnapshotSource::Codex);
}

/// Row 2's flow: one session in a stopped and a sending folder, each
/// growing in turn. Returns, for each pass, its bodies of the session on the
/// wire and the server's count after it. With
/// `stop`, a session only the stopped folder has is also kept until the same
/// file appears in the sending folder.
fn shared_session(stop: bool) -> Vec<(usize, Value)> {
    let source = SnapshotSource::ClaudeCode;
    let recording = Recording::start();
    let server = OracleServer::new(source, recording.handle());
    let mut home = OracleHome::new(source, &server);
    home.row = "stop_shared";
    std::fs::remove_file(home.transcript()).unwrap();
    let stopped = add_folder(&home, "stopped");
    let sending = add_folder(&home, "sending");
    let (held, sent) = (
        transcript_in(source, &stopped, SESSION),
        transcript_in(source, &sending, SESSION),
    );
    write_rows_at(&held, &session_rows(source, SESSION, 2));
    write_rows_at(&sent, &session_rows(source, SESSION, 2));
    set_stopped(&home, "stopped", stop);
    let count = |session: &str| {
        let placement = server.placement.lock().unwrap();
        placement
            .get(session)
            .map_or(Value::Null, |body| body["request_count"].clone())
    };
    let mut counts = Vec::new();
    let pass = |home: &mut OracleHome, counts: &mut Vec<(usize, Value)>| {
        let cycle = home.cycle(&server, &recording);
        assert!(cycle.finish.is_ok(), "{:?}", cycle.finish);
        counts.push((on_wire(&cycle, SESSION), count(SESSION)));
        assert_eq!(stopped_holds(&cycle), 0, "{counts:?}");
        cycle
    };
    pass(&mut home, &mut counts);
    write_rows_at(&held, &session_rows(source, SESSION, 3));
    pass(&mut home, &mut counts);
    let mut rows = session_rows(source, SESSION, 4);
    rows.remove(3);
    write_rows_at(&sent, &rows);
    pass(&mut home, &mut counts);
    if stop {
        let other = session_rows(source, OTHER, 2);
        write_rows_at(&transcript_in(source, &stopped, OTHER), &other);
        let placement = server.placement.lock().unwrap().clone();
        assert_holds(&home.cycle(&server, &recording), &server, &placement);
        write_rows_at(&transcript_in(source, &sending, OTHER), &other);
        // The new copy waits one pass for its unread twin, as any path twin.
        let waited = pass(&mut home, &mut counts);
        let shared = pass(&mut home, &mut counts);
        let sent = on_wire(&waited, OTHER) + on_wire(&shared, OTHER);
        assert_eq!((sent, count(OTHER)), (1, json!(2)), "sent once");
        counts.truncate(3);
        // Two path twins: the restart reads both anchors, so no exact window.
        let placement = server.placement.lock().unwrap().clone();
        home.restart();
        assert_holds(&home.cycle(&server, &recording), &server, &placement);
    }
    counts
}

/// Row 2. One session in a stopped and a sending folder is sent as it is
/// with both folders sending: one body with both parts, counted once.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn session_in_a_stopped_and_a_sending_folder_is_sent_once() {
    let stopped = shared_session(true);
    assert_eq!(stopped, shared_session(false));
    let last = stopped.last().map(|(_, count)| count);
    assert_eq!(last, Some(&json!(4)), "both parts, each request once");
}

/// Row 3. A Codex home the service reads through a link into a stopped
/// folder whose row is no longer valid, with no archived sessions folder:
/// one primary session with a working folder is read and held, nothing is
/// sent and its lines reach no observer, so no session start is captured.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn linked_home_of_an_invalid_stopped_folder_sends_nothing() {
    let source = SnapshotSource::Codex;
    let recording = Recording::start();
    let server = OracleServer::new(source, recording.handle());
    let mut home = OracleHome::new(source, &server);
    home.row = "stop_linked";
    observe_lines(&server);
    let tree = add_folder(&home, "stopped");
    set_stopped(&home, "stopped", true);
    let linked = home.fixture.home.join(".codex");
    let _ = std::fs::remove_dir_all(&linked);
    std::os::unix::fs::symlink(home.fixture.base.join("stopped"), &linked).unwrap();
    let scope = Scope::capture(&home.support, &home.fixture.home, source).unwrap();
    assert!(scope.incomplete(), "the row is no longer valid");
    assert!(!linked.join("archived_sessions").exists());
    let mut rows = session_rows(source, SESSION, 2);
    for meta in rows.iter_mut().filter(|row| row["type"] == "session_meta") {
        meta["payload"]["cwd"] = json!("/synthetic/workspace");
    }
    write_rows_at(&transcript_in(source, &tree, SESSION), &rows);
    let placement = server.placement.lock().unwrap().clone();
    let cycle = home.cycle(&server, &recording);
    assert_holds(&cycle, &server, &placement);
    assert_eq!(stopped_holds(&cycle), 1, "read and held");
    assert_eq!(observed_lines(&cycle), 0, "no line reaches the observer");
    let feed = home.daemon.codex_preludes.metrics();
    assert!(
        feed.split_whitespace().any(|m| m == "feed_files=0"),
        "{feed}"
    );
}

/// Row 4. A sending sibling keeps meeting a load answer: each partial save
/// keeps the held file's stamp, so it is read once and not again. The held
/// file is larger than the sibling, so its bytes show in what a pass parses.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn held_file_is_read_once_while_a_sending_sibling_is_shed() {
    let source = SnapshotSource::ClaudeCode;
    let recording = Recording::start();
    let server = OracleServer::new(source, recording.handle());
    let mut home = OracleHome::new(source, &server);
    home.row = "stop_shed";
    std::fs::remove_file(home.transcript()).unwrap();
    let stopped = add_folder(&home, "stopped");
    let sending = add_folder(&home, "sending");
    write_rows_at(
        &transcript_in(source, &sending, OTHER),
        &session_rows(source, OTHER, 2),
    );
    let first = home.cycle(&server, &recording);
    assert!(first.finish.is_ok(), "{:?}", first.finish);
    set_stopped(&home, "stopped", true);
    let held = transcript_in(source, &stopped, SESSION);
    write_rows_at(&held, &session_rows(source, SESSION, 9));
    let held_bytes = std::fs::metadata(&held).unwrap().len();
    write_rows_at(
        &transcript_in(source, &sending, OTHER),
        &session_rows(source, OTHER, 3),
    );
    server
        .by_session
        .lock()
        .unwrap()
        .insert(OTHER.into(), VecDeque::from([Answer::Shed; 8]));
    let sheds_left = || server.by_session.lock().unwrap()[OTHER].len();
    let shed = home.cycle(&server, &recording);
    let left = sheds_left();
    assert!(left < 8, "a shed answer was given: {:?}", shed.finish);
    assert!(shed.io.consumed >= held_bytes, "the held file is read");
    assert_eq!(stopped_holds(&shed), 1);
    home.now += 3600;
    crate::snapshot_sync::clear_source_upload_deadlines_for_test();
    let again = home.cycle(&server, &recording);
    assert!(sheds_left() < left, "the sibling is offered and shed again");
    let consumed = again.io.consumed;
    assert!(
        consumed < held_bytes,
        "the held file is not read again: {consumed}"
    );
    assert!(!again.batches.is_empty());
    assert_eq!(on_wire(&again, SESSION), 0);
}

/// Row 5's result: offered sessions, request counts and holds.
type Replayed = (Vec<String>, BTreeMap<String, Value>, Vec<usize>);

/// Row 5's flow: two sessions sent; then both grow, one file is deleted
/// and a replay is pending under a new generation, so the next pass resets
/// the index. With `stop` the folder is stopped across those changes, every pass
/// holds, and it starts again; without it the service meets the changes at
/// once. Returns the sessions the last pass offered, the server's request
/// counts and, with `stop`, the holds on the reset pass and the one after.
fn replay_after_deletion(stop: bool) -> Replayed {
    let source = SnapshotSource::ClaudeCode;
    let recording = Recording::start();
    let server = OracleServer::new(source, recording.handle());
    let mut home = OracleHome::new(source, &server);
    home.row = "stop_replay";
    std::fs::remove_file(home.transcript()).unwrap();
    let tree = add_folder(&home, "stoppable");
    let (live, gone) = (
        transcript_in(source, &tree, SESSION),
        transcript_in(source, &tree, OTHER),
    );
    write_rows_at(&live, &session_rows(source, SESSION, 2));
    write_rows_at(&gone, &session_rows(source, OTHER, 2));
    let sent = home.cycle(&server, &recording);
    assert!(sent.finish.is_ok(), "{:?}", sent.finish);
    set_stopped(&home, "stoppable", stop);
    write_rows_at(&live, &session_rows(source, SESSION, 3));
    write_rows_at(&gone, &session_rows(source, OTHER, 3));
    let placement = server.placement.lock().unwrap().clone();
    let mut held_other = None;
    if stop {
        let grown = home.cycle(&server, &recording);
        assert_holds(&grown, &server, &placement);
        assert_eq!(stopped_holds(&grown), 2);
        let other = grown
            .before
            .iter()
            .find(|item| item.source_session_id == OTHER);
        held_other = other.map(|item| item.snapshot_fingerprint.clone());
    }
    let mut index = ScanIndex::load(&home.index_path()).unwrap();
    let generation = index.replay_generation_for_test();
    assert!(generation.is_some());
    *generation = Some("stale-generation".into());
    index.save_fixture(&home.index_path()).unwrap();
    // An older completed revision arms the replay, as an upgrade does. A
    // missing record would read as a move, which holds old Claude history.
    let mut state = crate::backfill::load_backfill_state(&home.support);
    let replays = &mut state.completed_destination_replays;
    let completed = replays.get_mut(source.api_slug()).unwrap();
    assert_eq!(completed.len(), 1);
    completed
        .values_mut()
        .for_each(|revision| *revision = "stale-revision".into());
    crate::backfill::save_backfill_state(&home.support, &state).unwrap();
    std::fs::remove_file(&gone).unwrap();
    let mut holds = Vec::new();
    let reset = |cycle: &mut Cycle| {
        let generation = cycle.index.replay_generation_for_test();
        assert_ne!(generation.as_deref(), Some("stale-generation"), "reset");
    };
    if stop {
        let mut replay = home.cycle(&server, &recording);
        reset(&mut replay);
        assert_holds(&replay, &server, &placement);
        holds.push(stopped_holds(&replay));
        let held = &replay.index.quarantined_snapshot_fingerprints;
        assert!(
            !held.contains_key(held_other.as_ref().unwrap()),
            "deleted hold"
        );
        let after = home.cycle(&server, &recording);
        assert_holds(&after, &server, &placement);
        holds.push(stopped_holds(&after));
        set_stopped(&home, "stoppable", false);
    }
    let mut last = home.cycle(&server, &recording);
    assert!(last.finish.is_ok(), "{:?}", last.finish);
    if !stop {
        reset(&mut last);
    }
    assert_eq!(stopped_holds(&last), 0);
    let offered = last
        .finalized
        .iter()
        .map(|item| item.source_session_id.clone())
        .collect();
    assert_quiet(&mut home, &server, &recording);
    let placement = server.placement.lock().unwrap();
    let counts = placement
        .iter()
        .map(|(id, body)| (id.clone(), body["request_count"].clone()))
        .collect();
    (offered, counts, holds)
}

/// Row 5. A replay and a file deleted while stopped send nothing, and the
/// reset holds the live session again. Start then sends what the service
/// sends when it meets the same changes at once: the grown session.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn replay_and_deletion_while_stopped_then_start() {
    let (offered, counts, holds) = replay_after_deletion(true);
    let control = replay_after_deletion(false);
    let seen = format!("{offered:?} {counts:?}, holds {holds:?}; without the stop {control:?}");
    assert_eq!((&offered, &counts), (&control.0, &control.1), "{seen}");
    assert_eq!(counts[SESSION], 3, "{seen}");
    assert_eq!(counts[OTHER], 2, "{seen}");
    assert_eq!(holds, [1, 1], "{seen}");
}

/// [money] An automatically registered older copy must not replace an
/// accepted session with fewer requests when the original disappears.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn older_claude_copy_after_cleanup() {
    let source = SnapshotSource::ClaudeCode;
    let mut checks = vec![];
    for before in [true, false] {
        let recording = Recording::start();
        let server = OracleServer::new(source, recording.handle());
        let mut home = OracleHome::new(source, &server);
        home.row = if before {
            "copy_before_cleanup"
        } else {
            "copy_after_cleanup"
        };
        let original = home.transcript();
        let folder = home.fixture.home.join(".claude-work");
        let copy = transcript_in(source, &folder.join("projects"), SESSION);
        home.write_rows(&session_rows(source, SESSION, 2));
        let first = home.cycle(&server, &recording);
        assert_durable(&first);
        assert_eq!(placed_bodies(&server)[SESSION]["request_count"], 2);
        write_rows_at(&copy, &session_rows(source, SESSION, 2));
        home.write_rows(&session_rows(source, SESSION, 3));
        let grown = home.cycle(&server, &recording);
        assert_durable(&grown);
        let mut prior = emitted_route(&grown, source, &server);
        drop((first, grown));
        assert_eq!(prior.accepted[SESSION].body["request_count"], 3);

        for pass in 0..5 {
            if pass == 0 || pass == 2 {
                if (pass == 0) == before {
                    std::fs::write(folder.join("settings.json"), b"{}").unwrap();
                } else {
                    std::fs::remove_file(&original).unwrap();
                    home.age_listing();
                }
            }
            if pass == 4 {
                home.cold_restart();
            }
            let cycle = home.cycle(&server, &recording);
            assert!(cycle.finish.is_ok(), "{:?}", cycle.finish);
            let route = emitted_route(&cycle, source, &server);
            let sent = route.snapshots.get(SESSION);
            eprintln!(
                "copy before_cleanup={before} pass={pass} sent={:?} accepted={} original={} copy={}",
                sent.map(|body| &body["request_count"]),
                route.accepted[SESSION].body["request_count"],
                cycle.index.files.contains_key(&index_key(&original)),
                cycle.index.files.contains_key(&index_key(&copy))
            );
            if pass == 4 {
                assert!(cycle.index.files.contains_key(&index_key(&copy)));
            }
            if pass >= 2 {
                assert_eq!(Registry::load(&home.support).unwrap().rows[0].path, folder);
                checks.push((prior.clone(), route));
            } else {
                assert_eq!(route.accepted[SESSION].body["request_count"], 3);
                if sent.is_some() {
                    prior = route;
                }
            }
        }
    }
    for (prior, route) in checks {
        transition::money_oracle::assert_no_smaller_reemit(
            SESSION,
            &prior,
            &route,
            &prior,
            !route.snapshots.contains_key(SESSION),
        );
    }
}
