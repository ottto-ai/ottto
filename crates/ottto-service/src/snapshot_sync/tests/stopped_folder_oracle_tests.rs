// Stopped folders on the real runner. A stopped folder's files are read and
// kept, never sent; Start sends each held session once, as a cold Full reads
// it. Passes save and reload; `restart` drops the in-memory service state.
// Every input is synthetic.
use super::*;
use crate::snapshot_roots::confirmed::Registry;

const SESSION: &str = IDENTITY_PIPELINE_ROOT;
const RESUME: &str = "3448a80a-f36e-4cbc-a5bb-50fc66430ba5";

/// Registers `folder` in the folder list under `support` and returns its
/// transcript tree.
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
            "sessionId":session,"requestId":format!("req_{n}"),"cwd":"/synthetic/workspace",
            "message":{"id":format!("m{n}"),"model":"claude-haiku-4-5",
                "usage":{"input_tokens":10 * n,"output_tokens":n}}}),
        );
    }
    rows
}

fn route(cycle: &Cycle, source: SnapshotSource, server: &OracleServer) -> transition::RouteResult {
    let mut route = emitted_route(cycle, source, server);
    if source == SnapshotSource::Codex {
        route.codex_evidence = transition::codex_evidence_of_items(&cycle.index, &cycle.finalized);
    }
    route
}

/// The pass finished and sent nothing; the accepted value is unchanged.
fn assert_holds(cycle: &Cycle, server: &OracleServer, placement: &BTreeMap<String, Value>) {
    assert!(cycle.finish.is_ok(), "{:?}", cycle.finish);
    assert!(cycle.finalized.is_empty(), "{:?}", cycle.finalized);
    assert!(cycle.batches.is_empty());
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
    let cold = control.cycle(&server, &recording);
    assert!(cold.finish.is_ok(), "{:?}", cold.finish);
    assert_durable(&cold);
    route(&cold, source, &server)
}

/// Rows 1 and 2. A session sent and accepted (or first written while its
/// folder is stopped) grows while stopped: nothing is sent and a quiet pass
/// after a restart reads nothing. Start sends the whole session once, equal
/// to a cold Full; after its acceptance the mark is gone and a further quiet
/// pass reads and sends nothing.
fn stop_grow_restart_start(source: SnapshotSource, sent_first: bool) {
    let recording = Recording::start();
    let server = OracleServer::new(source, recording.handle());
    let mut home = OracleHome::new(source, &server);
    home.row = "stop_lifecycle";
    if source == SnapshotSource::ClaudeCode {
        std::fs::remove_file(home.transcript()).unwrap();
    }
    let path = transcript_in(source, &add_folder(&home, "stoppable"), SESSION);
    let key = index_key(&path);
    let prior = sent_first.then(|| {
        write_rows_at(&path, &session_rows(source, SESSION, 2));
        let sent = home.cycle(&server, &recording);
        assert!(sent.finish.is_ok(), "{:?}", sent.finish);
        assert_eq!(sent.finalized.len(), 1);
        assert_durable(&sent);
        route(&sent, source, &server)
    });
    set_stopped(&home, "stoppable", true);
    let placement = server.placement.lock().unwrap().clone();
    if !sent_first {
        write_rows_at(&path, &session_rows(source, SESSION, 2));
        assert_holds(&home.cycle(&server, &recording), &server, &placement);
    }
    write_rows_at(&path, &session_rows(source, SESSION, 3));
    let grown = home.cycle(&server, &recording);
    assert_holds(&grown, &server, &placement);
    assert!(grown.index.files.get(key.as_str()).unwrap().withheld);
    let quiet = assert_quiet(&mut home, &server, &recording);
    assert!(quiet.index.files.get(key.as_str()).unwrap().withheld);

    set_stopped(&home, "stoppable", false);
    let started = home.cycle(&server, &recording);
    assert!(started.finish.is_ok(), "{:?}", started.finish);
    assert_eq!((started.finalized.len(), started.batches.len()), (1, 1));
    assert_durable(&started);
    assert!(!started.index.files.get(key.as_str()).unwrap().withheld);
    let started_route = route(&started, source, &server);
    assert_quiet(&mut home, &server, &recording);
    let cold = cold_route(&home, &["stoppable"]);
    transition::money_oracle::assert_equivalent(&cold, &started_route);
    if let Some(prior) = prior {
        transition::money_oracle::assert_no_smaller_reemit(
            SESSION,
            &prior,
            &started_route,
            &cold,
            false,
        );
    }
}

#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn stopped_claude_session_grows_restarts_and_starts() {
    stop_grow_restart_start(SnapshotSource::ClaudeCode, true);
}

#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn stopped_codex_session_grows_restarts_and_starts() {
    stop_grow_restart_start(SnapshotSource::Codex, true);
}

#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn claude_session_first_written_while_stopped_starts_whole() {
    stop_grow_restart_start(SnapshotSource::ClaudeCode, false);
}

#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn codex_session_first_written_while_stopped_starts_whole() {
    stop_grow_restart_start(SnapshotSource::Codex, false);
}

/// Row 3. The same session in a sending and a stopped folder is sent. Once
/// the sending copy is deleted nothing more is sent and the accepted value
/// stays as it was.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn claude_session_in_a_sending_and_a_stopped_folder() {
    let source = SnapshotSource::ClaudeCode;
    let recording = Recording::start();
    let server = OracleServer::new(source, recording.handle());
    let mut home = OracleHome::new(source, &server);
    home.row = "stop_shared";
    std::fs::remove_file(home.transcript()).unwrap();
    let held = transcript_in(source, &add_folder(&home, "stopped"), SESSION);
    let sending = transcript_in(source, &add_folder(&home, "sending"), SESSION);
    for path in [&held, &sending] {
        write_rows_at(path, &session_rows(source, SESSION, 2));
    }
    set_stopped(&home, "stopped", true);
    let sent = home.cycle(&server, &recording);
    assert!(sent.finish.is_ok(), "{:?}", sent.finish);
    assert_eq!((sent.finalized.len(), sent.batches.len()), (1, 1));
    assert_durable(&sent);
    let placement = server.placement.lock().unwrap().clone();
    assert_eq!(placement[SESSION]["request_count"], 2);
    std::fs::remove_file(&sending).unwrap();
    assert_holds(&home.cycle(&server, &recording), &server, &placement);
    assert_quiet(&mut home, &server, &recording);
}

/// A parent in folder "owner" and its resume in folder "copy", which copies
/// the parent's two requests and adds one of its own. The parent is born
/// first, so it owns the copied requests.
fn copied_prefix_home(server: &OracleServer, stop: bool) -> OracleHome {
    let source = SnapshotSource::ClaudeCode;
    let mut home = OracleHome::new(source, server);
    home.row = "stop_copied_prefix";
    std::fs::remove_file(home.transcript()).unwrap();
    let parent = transcript_in(source, &add_folder(&home, "owner"), SESSION);
    let resume = transcript_in(source, &add_folder(&home, "copy"), RESUME);
    let rows = session_rows(source, SESSION, 2);
    let own = session_rows(source, RESUME, 3);
    let mut copy = vec![own[0].clone()];
    for original in &rows[1..] {
        let mut copied = original.clone();
        copied["sessionId"] = json!(RESUME);
        copy.push(copied);
    }
    copy.push(own[3].clone());
    write_rows_at(&parent, &rows);
    write_rows_at(&resume, &copy);
    home.births
        .insert(index_key(&parent), (NOW - 14400) * 1_000_000_000);
    home.births
        .insert(index_key(&resume), (NOW - 10800) * 1_000_000_000);
    if stop {
        set_stopped(&home, "owner", true);
    }
    home
}

/// Row 4. With the owner's folder stopped the resume sends what it sends
/// with both folders sending, and Start adds the owner's body: each request
/// is counted once in what is sent plus what is held.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn claude_copied_prefix_owner_in_a_stopped_folder() {
    let counts = |server: &OracleServer| {
        placed_bodies(server)
            .into_iter()
            .map(|(session, body)| {
                (
                    session,
                    (body["request_count"].clone(), body["input_tokens"].clone()),
                )
            })
            .collect::<BTreeMap<_, _>>()
    };
    let sessions = |cycle: &Cycle| {
        cycle
            .finalized
            .iter()
            .map(|item| item.source_session_id.clone())
            .collect::<Vec<_>>()
    };
    let recording = Recording::start();
    let control_server = OracleServer::new(SnapshotSource::ClaudeCode, recording.handle());
    let expected = {
        let mut control = copied_prefix_home(&control_server, false);
        let cold = control.cycle(&control_server, &recording);
        assert!(cold.finish.is_ok(), "{:?}", cold.finish);
        assert_durable(&cold);
        counts(&control_server)
    };
    let server = OracleServer::new(SnapshotSource::ClaudeCode, recording.handle());
    let mut home = copied_prefix_home(&server, true);
    let stopped = home.cycle(&server, &recording);
    assert!(stopped.finish.is_ok(), "{:?}", stopped.finish);
    assert_durable(&stopped);
    assert_eq!(sessions(&stopped), [RESUME]);
    let mut resume_only = expected.clone();
    resume_only.retain(|session, _| session == RESUME);
    assert_eq!(
        counts(&server),
        resume_only,
        "the resume claims no held request"
    );
    assert_quiet(&mut home, &server, &recording);
    set_stopped(&home, "owner", false);
    let started = home.cycle(&server, &recording);
    assert!(started.finish.is_ok(), "{:?}", started.finish);
    assert_durable(&started);
    assert_eq!(sessions(&started), [SESSION]);
    assert_eq!(counts(&server), expected);
    let total: u64 = expected
        .values()
        .map(|(requests, _)| requests.as_u64().unwrap())
        .sum();
    assert_eq!(total, 3, "each request once: {expected:?}");
}

/// Row 5. One Codex thread in a sending and a stopped home. The stopped
/// member must not be selected again on every pass: two later passes read
/// what they read without the stop.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn codex_thread_in_a_sending_and_a_stopped_home() {
    let source = SnapshotSource::Codex;
    let mut observed = Vec::new();
    for stop in [false, true] {
        let recording = Recording::start();
        let server = OracleServer::new(source, recording.handle());
        let mut home = OracleHome::new(source, &server);
        home.row = "stop_collision";
        for name in ["sending", "stopped"] {
            let path = transcript_in(source, &add_folder(&home, name), SESSION);
            write_rows_at(&path, &session_rows(source, SESSION, 2));
        }
        if stop {
            set_stopped(&home, "stopped", true);
        }
        let first = home.cycle(&server, &recording);
        assert!(first.finish.is_ok(), "{:?}", first.finish);
        let placement = server.placement.lock().unwrap().clone();
        home.restart();
        let later = [
            home.cycle(&server, &recording),
            home.cycle(&server, &recording),
        ];
        for cycle in &later {
            assert_holds(cycle, &server, &placement);
        }
        observed.push((
            first.batches.len(),
            later.each_ref().map(|cycle| {
                (
                    cycle.consumed,
                    cycle.steps.last().unwrap()["before"]["full_files"].clone(),
                )
            }),
        ));
    }
    println!("STOPPED_COLLISION_READS {observed:?}");
    assert_eq!(observed[1], observed[0], "a stop adds no send and no read");
}
