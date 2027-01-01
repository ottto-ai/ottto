//! The run gate, the run record, run health and upload metrics.

use super::super::checkpoint::{Backlog, RunRecord};
use super::super::health::{self, HealthEntry, HealthLog, HealthPoster, PostCounts, WorkerCounts};
use super::*;
use crate::snapshots::SnapshotSource::{ClaudeCode, Codex};

fn begin_run(dir: &Path, now: OffsetDateTime) -> anyhow::Result<Option<RunRecord>> {
    harvest::begin_run(dir, now, &Default::default())
}

/// A file created after the install, so its first run reads it whole as
/// new bytes.
fn whole_file(env: &Env, name: &str, now: OffsetDateTime) -> PathBuf {
    let cwd = env.cwd();
    let path = env.root.join(format!("p/{name}.jsonl"));
    let n = name.bytes().map(u32::from).sum::<u32>() % 9 + 1;
    write_records(&path, &claude_turn(&cwd, now.date(), n));
    path
}

// -------------------------------------------------------------------------
// Run health.
// -------------------------------------------------------------------------

/// The server's run-health request fields (it refuses any other).
const SERVER_FIELDS: [&str; 23] = [
    "agent_source",
    "machine_id",
    "run_date",
    "scan_completed_at",
    "files_checked",
    "audit_differences",
    "full_read_waiting_files",
    "full_read_backlog_bytes",
    "backlog_growth_days",
    "bytes_read",
    "cpu_seconds",
    "duration_ms",
    "accounted_bytes",
    "collector_version",
    "scopes_quarantined",
    "files_quarantined",
    "agent_resets",
    "checkpoint_restarts",
    "worker_timeouts",
    "worker_failures",
    "replay_suspect_requests",
    "session_days_not_sent",
    "session_days_oldest_unsent_days",
];

fn sample_stats() -> SourceStats {
    SourceStats {
        files_checked: 9200,
        full_read_waiting_files: 3,
        full_read_backlog_bytes: 4096,
        bytes_new: 1000,
        bytes_repair: 200,
        bytes_head: 30,
        bytes_failed: 4,
        cpu_micros: 2_600_000,
        wall_micros: 7_000_000,
        peak_accounted_bytes: 12345,
        scopes_quarantined: 1,
        files_quarantined: 2,
        agent_resets: 0,
        checkpoint_restarts: 5,
        lines: LineStats {
            replay_suspect_requests: 7,
            ..Default::default()
        },
        // Suspects from re-reading whole files stay on the pass log.
        replay_suspect_reread: 11,
        windows: BTreeMap::from(
            [
                ("oversize", 1),
                ("days_held_for_size", 2),
                ("days_given_up", 4),
                ("days_file_reads", 8),
            ]
            .map(|(name, days)| (name.to_string(), days)),
        ),
        oldest_unsent_day_age: Some(5),
        ..Default::default()
    }
}

#[test]
fn health_body_has_exactly_the_server_fields() {
    let day = day_of(Date::from_calendar_date(2026, Month::October, 22).unwrap());
    let completed = OffsetDateTime::from_unix_timestamp(1_792_670_400).unwrap();
    let entry = HealthEntry::finished("claude-code", &sample_stats(), 2, completed);
    let body = health::body(
        &entry,
        day,
        "machine-test",
        WorkerCounts {
            timeouts: 0,
            failures: 1,
        },
    )
    .unwrap();
    let keys: BTreeSet<&str> = body
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, SERVER_FIELDS.into_iter().collect());
    assert_eq!(
        body,
        json!({
            "agent_source": "claude-code",
            "machine_id": "machine-test",
            "run_date": "2026-10-22",
            "scan_completed_at": "2026-10-22T12:00:00Z",
            "files_checked": 9200,
            "audit_differences": 0,
            "full_read_waiting_files": 3,
            "full_read_backlog_bytes": 4096,
            "backlog_growth_days": 2,
            "bytes_read": 1234,
            "cpu_seconds": 3,
            "duration_ms": 7000,
            "accounted_bytes": 12345,
            "collector_version": ottto_core::compiled_release_version(),
            "scopes_quarantined": 1,
            "files_quarantined": 2,
            "agent_resets": 0,
            "checkpoint_restarts": 5,
            "worker_timeouts": 0,
            "worker_failures": 1,
            "replay_suspect_requests": 7,
            "session_days_not_sent": 7,
            "session_days_oldest_unsent_days": 5,
        })
    );
    // A run cut before it finished knows neither number: both are left out.
    let started = HealthEntry::started("claude-code", completed);
    let body = health::body(&started, day, "m", WorkerCounts::default()).unwrap();
    assert!(body
        .as_object()
        .unwrap()
        .keys()
        .all(|k| !k.contains("session_days")));
    // Out-of-range counts are held at the server's bounds, never refused.
    let huge = HealthEntry {
        files_checked: u64::MAX,
        backlog_growth_days: u64::MAX,
        bytes_read: u64::MAX,
        cpu_seconds: u64::MAX,
        duration_ms: u64::MAX,
        agent_resets: u64::MAX,
        replay_suspect_requests: u64::MAX,
        session_days_not_sent: Some(u64::MAX),
        session_days_oldest_unsent_days: Some(u64::MAX),
        ..entry.clone()
    };
    let body = health::body(&huge, day, "m", WorkerCounts::default()).unwrap();
    assert_eq!(body["files_checked"], 10_000_000);
    assert_eq!(body["backlog_growth_days"], 3_660);
    assert_eq!(body["bytes_read"], i64::MAX);
    assert_eq!(body["cpu_seconds"], 10_000_000);
    assert_eq!(body["duration_ms"], 7 * 24 * 60 * 60 * 1000);
    assert_eq!(body["agent_resets"], i32::MAX);
    assert_eq!(body["replay_suspect_requests"], i32::MAX);
    assert_eq!(body["session_days_not_sent"], i32::MAX);
    assert_eq!(body["session_days_oldest_unsent_days"], i32::MAX);
}

#[derive(Default)]
struct Poster {
    calls: Vec<(String, Value)>,
    refuse: BTreeSet<String>,
}

impl HealthPoster for Poster {
    fn post(&mut self, agent_source: &str, body: &Value) -> anyhow::Result<()> {
        self.calls.push((agent_source.to_string(), body.clone()));
        if self.refuse.contains(agent_source) {
            anyhow::bail!("backend refused composition run health: HTTP 500");
        }
        Ok(())
    }
}

/// [behaviour] Each run's health posts once per agent and is never retried;
/// a later run the same day posts its own counts once.
#[test]
fn health_posts_once_per_agent_per_run() {
    let dir = scratch("composition-health-once");
    let day = day_of(base_now().date());
    let completed = base_now();
    let mut log = HealthLog::begin(&dir, day, "device|machine|api");
    log.set(HealthEntry::started("claude-code", completed));
    log.set(HealthEntry::finished(
        "claude-code",
        &sample_stats(),
        0,
        completed,
    ));
    log.set(HealthEntry::started("codex", completed));
    log.set(HealthEntry::finished(
        "codex",
        &SourceStats::default(),
        0,
        completed,
    ));

    let mut poster = Poster {
        refuse: ["codex".to_string()].into(),
        ..Default::default()
    };
    let record = health::take_pending(&dir, day).unwrap();
    let counts = health::send(
        &record,
        "device|machine|api",
        "machine-test",
        WorkerCounts::default(),
        &mut poster,
    );
    assert_eq!(
        counts,
        PostCounts {
            sent: 1,
            failed: 1,
            refused: 0
        }
    );
    assert_eq!(poster.calls.len(), 2, "one request per agent");
    // The refused post is not sent again, nor the accepted one.
    assert!(health::take_pending(&dir, day).is_none());
    assert!(health::take_pending(&dir, day + 1).is_none());

    // Each later run the same day seeds its agents in its slot's order.
    let orders: Vec<Vec<String>> = [8, 16]
        .map(|hours| {
            harvest::begin_run_health(
                &dir,
                &dir,
                "device|machine|api",
                &[
                    crate::snapshots::SnapshotSource::ClaudeCode,
                    crate::snapshots::SnapshotSource::Codex,
                ],
                completed + time::Duration::hours(hours),
            );
            let record = health::take_pending(&dir, day).unwrap();
            record.entries.into_iter().map(|e| e.agent_source).collect()
        })
        .to_vec();
    assert_eq!(orders[0].len(), 2);
    assert_ne!(orders[0], orders[1]);

    // A later run the same day sends its own counts, once.
    let later = SourceStats {
        files_checked: 7,
        ..Default::default()
    };
    let mut log = HealthLog::begin(&dir, day, "device|machine|api");
    log.set(HealthEntry::finished(
        "claude-code",
        &later,
        0,
        completed + time::Duration::hours(8),
    ));
    let record = health::take_pending(&dir, day).unwrap();
    let mut poster = Poster::default();
    let counts = health::send(
        &record,
        "device|machine|api",
        "machine-test",
        WorkerCounts::default(),
        &mut poster,
    );
    assert_eq!(
        counts,
        PostCounts {
            sent: 1,
            ..PostCounts::default()
        }
    );
    assert_eq!(poster.calls.len(), 1);
    assert_eq!(poster.calls[0].1["files_checked"], 7);
    assert!(health::take_pending(&dir, day).is_none());
    // An unsent record is sent the next day, but not later.
    let mut log = HealthLog::begin(&dir, day, "device|machine|api");
    log.set(HealthEntry::finished("codex", &later, 0, completed));
    assert!(health::take_pending(&dir, day + 2).is_none());
    assert!(health::take_pending(&dir, day + 1).is_some());
    fs::remove_dir_all(dir).unwrap();
}

/// [behaviour] The backlog counts the days in a row it grew.
#[test]
fn backlog_counts_days_it_grew() {
    let mut backlog = Backlog::default();
    assert_eq!(backlog.record(10, 100), 1);
    assert_eq!(backlog.record(10, 300), 1, "a second run the same day");
    assert_eq!(backlog.record(11, 400), 2);
    assert_eq!(backlog.record(12, 500), 3);
    assert_eq!(backlog.record(13, 500), 0, "not growing");
    assert_eq!(backlog.record(14, 0), 0);
}

/// A local server answering every request with `status`; returns how many
/// requests it saw.
fn refusing_server(status: u16, body: &'static str) -> (String, std::thread::JoinHandle<usize>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let handle = std::thread::spawn(move || {
        let mut seen = 0;
        let quiet_until = |seen: usize| {
            Instant::now() + Duration::from_millis(if seen == 0 { 5000 } else { 750 })
        };
        let mut until = quiet_until(seen);
        while Instant::now() < until {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_millis(500)))
                        .unwrap();
                    let mut request = Vec::new();
                    let mut buffer = [0u8; 4096];
                    while let Ok(count) = stream.read(&mut buffer) {
                        if count == 0 {
                            break;
                        }
                        request.extend_from_slice(&buffer[..count]);
                        let text = String::from_utf8_lossy(&request);
                        if let Some(head) = text.find("\r\n\r\n") {
                            let length = text[..head]
                                .lines()
                                .find_map(|line| {
                                    line.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .map(|value| value.trim().parse::<usize>().unwrap())
                                })
                                .unwrap_or(0);
                            if request.len() >= head + 4 + length {
                                break;
                            }
                        }
                    }
                    seen += 1;
                    let _ = write!(
                        stream,
                        "HTTP/1.1 {status} Refused\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    until = quiet_until(seen);
                }
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
        seen
    });
    (address, handle)
}

#[test]
fn run_health_client_sends_one_request_for_a_refusal() {
    let day = day_of(Date::from_calendar_date(2026, Month::October, 22).unwrap());
    struct HttpPoster(crate::snapshot_client::SnapshotApiClient);
    impl HealthPoster for HttpPoster {
        fn post(&mut self, _: &str, body: &Value) -> anyhow::Result<()> {
            self.0
                .post_context_composition_run_health("synthetic-relay", body)
                .map(|_| ())
        }
    }

    let record = health::HealthRecord {
        run_day: day,
        destination: "device|machine|api".to_owned(),
        entries: vec![HealthEntry::finished(
            "codex",
            &sample_stats(),
            0,
            base_now(),
        )],
        ..Default::default()
    };
    // (sent, failed, refused)
    for (status, body, expected) in [
        (404, r#"{"detail":"refused"}"#, (0, 1, 0)),
        (422, r#"{"detail":"refused"}"#, (0, 1, 0)),
        (500, r#"{"detail":"refused"}"#, (0, 1, 0)),
        (503, r#"{"detail":"refused"}"#, (0, 1, 0)),
        (
            200,
            r#"{"accepted":false,"reason":"source_disabled","stored":false,"health_problem":false}"#,
            (0, 0, 1),
        ),
        (
            200,
            r#"{"accepted":false,"reason":"other","stored":false,"health_problem":false}"#,
            (1, 0, 0),
        ),
        (
            200,
            r#"{"accepted":true,"stored":false,"health_problem":false}"#,
            (1, 0, 0),
        ),
    ] {
        let (address, server) = refusing_server(status, body);
        let mut poster = HttpPoster(crate::snapshot_client::SnapshotApiClient::new(address));
        let counts = health::send(
            &record,
            &record.destination,
            "machine-test",
            WorkerCounts::default(),
            &mut poster,
        );
        assert_eq!(
            (counts.sent, counts.failed, counts.refused),
            expected,
            "{status} {body}"
        );
        assert_eq!(server.join().unwrap(), 1, "HTTP {status}: no retry");
    }
}

#[test]
fn health_for_another_destination_is_dropped_unsent() {
    let dir = scratch("composition-health-destination");
    let day = day_of(base_now().date());
    let mut log = HealthLog::begin(&dir, day, "old-device|machine|api");
    log.set(HealthEntry::finished(
        "claude-code",
        &sample_stats(),
        0,
        base_now(),
    ));
    let record = health::take_pending(&dir, day).unwrap();
    let mut poster = Poster::default();
    let counts = health::send(
        &record,
        "new-device|machine|api",
        "machine-test",
        WorkerCounts::default(),
        &mut poster,
    );
    assert!(poster.calls.is_empty());
    assert_eq!(
        counts,
        PostCounts {
            failed: 1,
            ..PostCounts::default()
        }
    );
    assert!(health::take_pending(&dir, day).is_none());
    fs::remove_dir_all(dir).unwrap();
}

/// A concurrent subprocess can inherit the flock descriptor until exec,
/// briefly keeping the lease alive after take_run_health closes its copy.
/// A lease held throughout this bounded probe must still fail the test.
fn probe_health_worker_lease(dir: &Path) -> Option<File> {
    let until = Instant::now() + Duration::from_millis(250);
    loop {
        if let Some(lease) = harvest::lock_state(dir).unwrap() {
            return Some(lease);
        }
        if Instant::now() >= until {
            return None;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn health_mark_releases_the_worker_lease_before_posting() {
    let dir = scratch("composition-health-release-lease");
    let now = base_now();
    let day = day_of(now.date());
    let mut log = HealthLog::begin(&dir, day, "device|machine|api");
    log.set(HealthEntry::started("claude-code", now));
    let record = harvest::take_run_health(&dir, day).unwrap();
    let lease = probe_health_worker_lease(&dir);
    assert!(
        lease.is_some(),
        "network work must not hold the worker lease"
    );
    assert!(health::take_pending(&dir, day).is_none());
    assert_eq!(record.entries.len(), 1);
    drop(lease);
    fs::remove_dir_all(dir).unwrap();
}

fn health_device() -> ottto_core::LocalDeviceBinding {
    ottto_core::LocalDeviceBinding {
        device_id: "synthetic".into(),
        machine_id: Some("a".repeat(64)),
        sources: vec!["codex".into()],
    }
}

#[test]
fn run_health_token_caps_an_oversized_response_without_retry() {
    use std::io::Read;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let client = crate::snapshot_client::SnapshotApiClient::new(format!(
        "http://{}",
        listener.local_addr().unwrap()
    ));
    let (release, wait) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || {
        let until = Instant::now() + Duration::from_secs(3);
        let mut seen = 0;
        while Instant::now() < until {
            if let Ok((mut socket, _)) = listener.accept() {
                seen += 1;
                // macOS may inherit O_NONBLOCK from the listener. The
                // request can arrive after accept; honor the read timeout
                // rather than racing that arrival with WouldBlock.
                socket.set_nonblocking(false).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut request = Vec::new();
                while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                    let mut buf = [0; 4096];
                    let n = socket.read(&mut buf).unwrap();
                    assert!(n > 0);
                    request.extend_from_slice(&buf[..n]);
                }
                socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000000000\r\n\r\n").unwrap();
                // A valid JSON prefix that cannot finish until far beyond the cap.
                socket.write_all(b"{\"token\":\"").unwrap();
                socket
                    .write_all(&vec![b'x'; crate::snapshot_retry::TOKEN_RESPONSE_BYTES + 1])
                    .unwrap();
                let _ = wait.recv_timeout(Duration::from_secs(3));
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(listener.accept().is_err());
        seen
    });
    let start = Instant::now();
    let result = client.issue_composition_health_relay_token(
        &health_device(),
        "synthetic-secret",
        crate::snapshots::SnapshotSource::Codex,
        Duration::from_secs(2),
    );
    let elapsed = start.elapsed();
    let _ = release.send(());
    assert_eq!(server.join().unwrap(), 1);
    let error = result.unwrap_err();
    assert!(error.to_string().contains("admission limit"), "{error}");
    assert!(
        elapsed < Duration::from_secs(1),
        "token decode took {elapsed:?}"
    );
}

#[test]
#[ignore = "private subprocess fixture"]
fn health_pre_scan_worker_fixture() {
    let Some(mode) = std::env::var_os("COMPOSITION_HEALTH_SETUP_FIXTURE") else {
        return;
    };
    let dir: PathBuf = serde_json::from_reader(std::io::stdin().lock()).unwrap();
    let _lease = harvest::lock_state(&dir).unwrap().unwrap();
    let now = base_now();
    // Exactly the production initialization, before any run_source call.
    let _health = harvest::begin_run_health(
        &dir,
        &dir,
        "device|machine|api",
        &[
            crate::snapshots::SnapshotSource::ClaudeCode,
            crate::snapshots::SnapshotSource::Codex,
        ],
        now,
    );
    if mode == "fail" {
        std::process::exit(7);
    }
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[test]
fn health_parent_reports_workers_stopped_before_run_source_and_keeps_opt_out() {
    use crate::snapshots::SnapshotSource;
    for (mode, worker) in [
        (
            "stall",
            WorkerCounts {
                timeouts: 1,
                failures: 0,
            },
        ),
        (
            "fail",
            WorkerCounts {
                timeouts: 0,
                failures: 1,
            },
        ),
    ] {
        let dir = scratch("composition-health-pre-scan");
        let marker = crate::context_composition::harvest::org_disabled_marker_path(
            &dir,
            SnapshotSource::Codex,
        );
        crate::upload_policy::harvest_allowed(&marker, "device|machine|api", Some(false));
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--exact",
            "context_composition::v2::tests::runs::health_pre_scan_worker_fixture",
            "--ignored",
            "--nocapture",
        ])
        .env("COMPOSITION_HEALTH_SETUP_FIXTURE", mode);
        let result: anyhow::Result<Value> =
            harvest::run_worker_process_timeout(&mut cmd, &dir, Duration::from_secs(2));
        let error = result.unwrap_err();
        assert_eq!(
            error.downcast_ref::<harvest::WorkerError>(),
            Some(if mode == "stall" {
                &harvest::WorkerError::Timeout
            } else {
                &harvest::WorkerError::Failed
            })
        );
        let day = day_of(base_now().date());
        let record = harvest::take_run_health(&dir, day).unwrap();
        assert_eq!(
            record.entries.len(),
            1,
            "known org opt-out stays suppressed"
        );
        assert_eq!(record.entries[0].agent_source, "claude-code");
        assert!(!record.entries[0].finished);
        let mut poster = Poster::default();
        let counts = health::send(
            &record,
            "device|machine|api",
            "machine-test",
            worker,
            &mut poster,
        );
        assert_eq!(counts.sent, 1);
        assert_eq!(poster.calls[0].1["worker_timeouts"], worker.timeouts);
        assert_eq!(poster.calls[0].1["worker_failures"], worker.failures);
        assert_eq!(poster.calls[0].1["bytes_read"], 0);
        assert!(harvest::take_run_health(&dir, day).is_none());
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn health_fresh_org_opt_out_removes_the_attempt_before_parent_post() {
    let dir = scratch("composition-health-opt-out");
    let now = base_now();
    let day = day_of(now.date());
    let mut health = harvest::begin_run_health(
        &dir,
        &dir,
        "device|machine|api",
        &[crate::snapshots::SnapshotSource::Codex],
        now,
    );
    health.remove("codex");
    assert!(harvest::take_run_health(&dir, day).is_none());
    fs::remove_dir_all(dir).unwrap();
}

/// [format] State an earlier build wrote (checkpoint, pin and run record
/// with retired audit and line-guard keys) loads. Its missing build allows
/// one run in the same slot and keeps the day's spent full-read budget.
#[test]
fn old_audit_state_loads_without_reset_and_omits_removed_keys() {
    let env = Env::new("composition-old-audit-state");
    let now = base_now();
    whole_file(&env, "a", now);
    assert_eq!(env.run(Source::Claude, now, None).new_files, 1);
    let scope = env.scope(Source::Claude);
    let checkpoint = scope.files.values().next().unwrap();
    let expected = serde_json::to_value(checkpoint).unwrap();
    let mut old = expected.clone();
    old["origin"] = json!(0);
    old["skipping"] = json!(false);
    old["parse"]["request1_start_measured"] = json!(true);
    old["parse"]["request1_verdict_mixed"] = json!(false);
    let loaded: Checkpoint = serde_json::from_value(old).unwrap();
    assert!(loaded.ids_known());
    assert!(loaded.parse.clone().into_state().is_some());
    assert_eq!(serde_json::to_value(&loaded).unwrap(), expected);
    assert_eq!(loaded.parser_version, PARSER_VERSION);
    let pin = read_index(&env.state, Source::Claude)
        .files
        .into_values()
        .next()
        .unwrap();
    let expected = serde_json::to_value(&pin).unwrap();
    let mut old = expected.clone();
    old["origin"] = json!(0);
    let loaded: super::super::checkpoint::Pin = serde_json::from_value(old).unwrap();
    assert_eq!(serde_json::to_value(loaded).unwrap(), expected);

    let day = day_of(now.date());
    let old = json!({
        "schema": STATE_SCHEMA, "last_run_day": day,
        "last_run_started": now.unix_timestamp(),
        "repair_day": day, "repair_used": 123,
        "audit_day": day, "audit_used": 456, "audit_after": {"claude-code": "a"},
        "backlog": {"claude-code": {"day": day, "bytes": 789, "growth_days": 2}}
    });
    super::super::checkpoint::write_json(&env.state.join("run.json"), &old).unwrap();
    let loaded: super::super::checkpoint::RunRecord = serde_json::from_value(old.clone()).unwrap();
    assert_eq!((loaded.schema, loaded.repair_used), (STATE_SCHEMA, 123));
    assert_eq!(loaded.last_run_started, Some(now.unix_timestamp()));
    assert!(loaded.last_run_build.is_none());
    let upgrade = reserve(&env, now, "a").unwrap();
    assert_eq!(upgrade.record.repair_used, 123);
    assert!(upgrade.finish(&env.state, "here".into()).unwrap().is_none());
    assert!(saved_run(&env).last_run_build.is_some());
    assert!(begin_run(&env.state, now + time::Duration::hours(2))
        .unwrap()
        .is_none());
    // The next slot runs; the day's repair budget is shared, not reset.
    let later = begin_run(&env.state, now + time::Duration::hours(8))
        .unwrap()
        .unwrap();
    assert_eq!(
        (later.last_run_day, later.repair_day, later.repair_used),
        (Some(day), day, 123)
    );
    let loaded = begin_run(&env.state, now + time::Duration::days(1))
        .unwrap()
        .unwrap();
    assert_eq!((loaded.repair_day, loaded.repair_used), (day + 1, 0));
    assert_eq!(loaded.last_run_day, Some(day + 1));
    assert_eq!(
        serde_json::to_value(&loaded.backlog).unwrap(),
        old["backlog"]
    );
    let saved = serde_json::to_value(loaded).unwrap();
    for key in ["audit_day", "audit_used", "audit_after"] {
        assert!(saved.get(key).is_none());
    }
    env.cleanup();
}

/// The previous release's day rule (one run per UTC day) applied to the run
/// record this build saved, decoded strictly: whether it would start
/// another run on `today`. Its record type and decoder are unchanged.
fn previous_release_runs(dir: &Path, today: Day) -> bool {
    let record: super::super::checkpoint::RunRecord =
        super::super::checkpoint::read_json(&dir.join("run.json"))
            .unwrap()
            .unwrap();
    !(record.schema == STATE_SCHEMA && record.last_run_day.is_some_and(|day| day >= today))
}

/// [regress] A run killed before it saved its spend leaves the day's later
/// runs no full reads, never a second budget; the next day has the whole
/// budget. (A run that ends saves its spend: the previous-writer fixture
/// carries a saved spend to the next slot.) The previous release reads what this build saved and runs no
/// more that day.
#[test]
fn killed_run_leaves_no_second_budget_and_the_previous_release_waits() {
    let dir = scratch("composition-killed-run");
    let midnight = base_now();
    let day = day_of(midnight.date());
    let at = |hours: i64| midnight + time::Duration::hours(hours);
    let path = dir.join("run.json");
    let first = begin_run(&dir, at(0)).unwrap().unwrap();
    assert_eq!(first.repair_used, 0);
    // Killed before its end: saved are the start and the whole budget.
    let saved: super::super::checkpoint::RunRecord =
        super::super::checkpoint::read_json(&path).unwrap().unwrap();
    assert_eq!(
        (
            saved.last_run_started,
            saved.last_run_day,
            saved.repair_used
        ),
        (
            Some(at(0).unix_timestamp()),
            Some(day),
            REPAIR_BYTES_PER_DAY
        )
    );
    assert!(!previous_release_runs(&dir, day));
    // The later slots that day run with no full-read budget left.
    for hours in [8, 16] {
        let next = begin_run(&dir, at(hours)).unwrap().unwrap();
        assert_eq!(next.repair_used, REPAIR_BYTES_PER_DAY);
    }
    // The next day has the whole budget.
    assert_eq!(begin_run(&dir, at(24)).unwrap().unwrap().repair_used, 0);
    assert!(!previous_release_runs(&dir, day + 1));
    assert!(previous_release_runs(&dir, day + 2));
    // A record that does not read, or has another schema, counts the day's
    // budget as spent.
    fs::write(&path, b"not json").unwrap();
    assert_eq!(
        begin_run(&dir, at(32)).unwrap().unwrap().repair_used,
        REPAIR_BYTES_PER_DAY
    );
    super::super::checkpoint::write_json(&path, &json!({"schema": STATE_SCHEMA + 1})).unwrap();
    assert_eq!(
        begin_run(&dir, at(40)).unwrap().unwrap().repair_used,
        REPAIR_BYTES_PER_DAY
    );
    // That run's start rewrote a valid record: the next day has the whole
    // budget again.
    assert!(!previous_release_runs(&dir, day + 1));
    assert_eq!(begin_run(&dir, at(48)).unwrap().unwrap().repair_used, 0);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn unbound_and_pi_only_wakes_leave_the_slot_for_registration() {
    let support = scratch("composition-unbound");
    let dir = harvest::state_dir(&support);
    let pi = ottto_core::LocalDeviceBinding {
        device_id: "synthetic".into(),
        machine_id: Some("machine".into()),
        sources: vec!["pi".into()],
    };
    for device in [None, Some(pi)] {
        harvest::run_for_device(
            &support,
            &support,
            &mut Default::default(),
            &Default::default(),
            device,
        )
        .unwrap();
        assert!(!dir.join("run.json").exists());
    }
    assert!(begin_run(&dir, OffsetDateTime::now_utc())
        .unwrap()
        .is_some());
    fs::remove_dir_all(support).unwrap();
}

#[test]
fn removed_sources_leave_the_slot_unused_even_with_a_claude_grant() {
    let support = scratch("composition-removed");
    let markers = support.join("snapshots");
    fs::create_dir_all(&markers).unwrap();
    for source in ["claude_code", "codex"] {
        fs::write(markers.join(format!("{source}.source-disabled")), "pending").unwrap();
    }
    let device = ottto_core::LocalDeviceBinding {
        device_id: "synthetic".into(),
        machine_id: Some("machine".into()),
        sources: vec!["claude_code".into()],
    };
    harvest::run_for_device(
        &support,
        &support,
        &mut Default::default(),
        &Default::default(),
        Some(device),
    )
    .unwrap();
    assert!(!harvest::state_dir(&support).join("run.json").exists());
    fs::remove_dir_all(support).unwrap();
}

fn reserve(env: &Env, at: OffsetDateTime, owner: &str) -> Option<harvest::Reservation> {
    harvest::begin_run_for_binding(&env.state, at, &env.clock, Some(owner), None).unwrap()
}

fn saved_run(env: &Env) -> RunRecord {
    checkpoint::read_json(&env.state.join("run.json"))
        .unwrap()
        .unwrap()
}

#[test]
fn a_build_change_allows_one_ordinary_run_in_the_same_slot_with_the_remaining_budget() {
    let env = Env::uninstalled("composition-build-change");
    let at = base_now() + time::Duration::hours(8);
    let start = |now, build: &str, early| {
        harvest::begin_run_for_build(&env.state, now, &env.clock, Some("a"), early, build.into())
            .unwrap()
    };
    let mut first = start(at, "old", None).unwrap();
    first.record.repair_used = 123;
    assert!(first.finish(&env.state, "here".into()).unwrap().is_none());
    let next = at + time::Duration::minutes(15);
    assert!(start(next, "old", None).is_none());
    assert!(start(at - time::Duration::minutes(1), "new", None).is_none());
    assert!(start(next, "new", Some(at.unix_timestamp())).is_none());
    let updated = start(next, "new", None).unwrap();
    assert_eq!(updated.record.repair_used, 123);
    assert_eq!(saved_run(&env).last_run_build.as_deref(), Some("new"));
    assert!(start(next + time::Duration::hours(1), "new", None).is_none());
    env.cleanup();
}

fn first_install(env: &Env, at: OffsetDateTime) {
    let mut reservation = reserve(env, at, "a").unwrap();
    assert!(saved_run(env).first_followup.is_none());
    let stats = env.run(Source::Claude, at, None);
    assert_eq!(stats.files_checked, 0);
    assert!(stats.first_install_finished());
    reservation.record.repair_used = 123;
    reservation.source_finished(ClaudeCode, &stats);
    let install = reservation
        .finish(&env.state, "here".into())
        .unwrap()
        .unwrap();
    assert_eq!(install.started, at.unix_timestamp());
    assert_eq!(install.namespace, "here");
    assert_eq!(install.sources, [ClaudeCode]);
    assert_eq!(saved_run(env).first_followup.as_deref(), Some("a"));
}

#[test]
fn an_update_keeps_the_pending_first_followup_delay() {
    let env = Env::uninstalled("composition-update-followup");
    let at = base_now();
    first_install(&env, at);
    let mut old = saved_run(&env);
    old.last_run_build = None;
    checkpoint::write_json(&env.state.join("run.json"), &old).unwrap();
    assert!(reserve(&env, at + time::Duration::minutes(15), "a").is_none());
    assert!(reserve(&env, at + time::Duration::hours(1), "a").is_some());
    assert!(saved_run(&env).first_followup.is_none());
    env.cleanup();
}

#[test]
fn missing_account_prevents_arming_and_cancels_a_saved_followup() {
    let at = base_now();
    let env = Env::uninstalled("composition-no-account");
    let mut pass = harvest::begin_run_for_binding(&env.state, at, &env.clock, None, None)
        .unwrap()
        .unwrap();
    let stats = env.run(Source::Claude, at, None);
    assert!(stats.first_install_finished());
    pass.source_finished(ClaudeCode, &stats);
    assert!(pass.finish(&env.state, "here".into()).unwrap().is_none());
    assert!(saved_run(&env).first_followup.is_none());
    env.cleanup();

    let env = Env::uninstalled("composition-lost-account");
    first_install(&env, at);
    let next = at + time::Duration::hours(1);
    assert!(
        harvest::begin_run_for_binding(&env.state, next, &env.clock, None, None)
            .unwrap()
            .is_none()
    );
    assert!(saved_run(&env).first_followup.is_none());
    assert!(reserve(&env, next, "a").is_none());
    env.cleanup();
}

#[test]
fn no_source_run_cannot_arm_a_followup() {
    let env = Env::uninstalled("composition-no-source");
    let pass = reserve(&env, base_now(), "a").unwrap();
    assert!(pass.finish(&env.state, "here".into()).unwrap().is_none());
    assert!(saved_run(&env).first_followup.is_none());
    env.cleanup();
}

#[test]
fn last_index_saved_after_deadline_cannot_arm_a_followup_even_without_a_cut() {
    let env = Env::uninstalled("composition-late-index");
    let now = base_now();
    let mut pass = reserve(&env, now, "a").unwrap();
    let mut run = Run {
        clock: &env.clock,
        roster: None,
        state_dir: env.state.clone(),
        now,
        deadline: Instant::now(),
        resolver: &mut FolderResolver::default(),
        repair_left: 0,
        repair_budget: REPAIR_BYTES_PER_DAY,
        large_turn: None,
        large_set_aside: None,
        start_verdicts: Default::default(),
    };
    let stats = run_source(&mut run, Source::Claude, &[], None, None);
    assert!(harvest::index_path(&env.state, Source::Claude).is_file());
    assert!(!stats.cut);
    assert!(!stats.first_install_finished());
    pass.source_finished(ClaudeCode, &stats);
    assert!(pass.finish(&env.state, "here".into()).unwrap().is_none());
    assert!(saved_run(&env).first_followup.is_none());
    env.cleanup();
}

#[test]
fn a_cut_or_failed_source_prevents_a_followup_in_either_order() {
    let at = base_now();
    for failed_first in [true, false] {
        let env = Env::uninstalled("composition-partial-install");
        let mut pass = reserve(&env, at, "a").unwrap();
        let clean = env.run(Source::Claude, at, None);
        let mut partial = env.run(Source::Codex, at, None);
        assert!(clean.first_install_finished());
        assert!(partial.first_install_finished());

        // Inject each outcome after a real first index save. The forward-only
        // install normally pins files without entering the timed read loop.
        partial.scan_errors = 1;
        assert!(!partial.first_install_finished());
        partial.scan_errors = 0;
        partial.cut = true;
        assert!(!partial.first_install_finished());
        let order = if failed_first {
            [(Codex, &partial), (ClaudeCode, &clean)]
        } else {
            [(ClaudeCode, &clean), (Codex, &partial)]
        };
        for (source, stats) in order {
            pass.source_finished(source, stats);
        }
        assert!(pass.finish(&env.state, "here".into()).unwrap().is_none());
        assert!(saved_run(&env).first_followup.is_none());
        assert!(reserve(&env, at + time::Duration::hours(1), "a").is_none());
        env.cleanup();
    }
}

#[test]
fn neither_early_nor_hourly_followup_rearms_when_another_source_installs() {
    let at = base_now() + time::Duration::hours(1);
    for (minutes, early) in [(10, Some(at.unix_timestamp())), (60, None)] {
        let env = Env::uninstalled("composition-first-hour");
        first_install(&env, at);
        for minutes in [-120, -1, 0, 59] {
            assert!(reserve(&env, at + time::Duration::minutes(minutes), "a").is_none());
        }
        let next = at + time::Duration::minutes(minutes);
        let mut pass =
            harvest::begin_run_for_binding(&env.state, next, &env.clock, Some("a"), early)
                .unwrap()
                .unwrap();
        assert_eq!(pass.record.repair_used, 123);
        assert!(pass.record.first_followup.is_none());
        let stats = env.run(Source::Codex, next, None);
        assert!(stats.first_install_finished());
        pass.source_finished(Codex, &stats);
        assert!(pass.finish(&env.state, "here".into()).unwrap().is_none());
        assert!(saved_run(&env).first_followup.is_none());
        assert!(reserve(&env, next + time::Duration::hours(1), "a").is_none());
        env.cleanup();
    }
}

#[test]
fn interrupted_followup_and_new_slot_both_consume_the_exception() {
    for hours in [1, 8] {
        let env = Env::uninstalled("composition-followup-reservation");
        let at = base_now();
        first_install(&env, at);
        let next = at + time::Duration::hours(hours);
        let pass = reserve(&env, next, "a").unwrap();
        assert!(pass.record.first_followup.is_none());
        let saved = saved_run(&env);
        assert!(saved.first_followup.is_none());
        assert_eq!(saved.repair_used, REPAIR_BYTES_PER_DAY);
        assert_eq!(saved.last_run_started, Some(next.unix_timestamp()));
        // Worker died without finishing.
        assert!(reserve(&env, next + time::Duration::hours(1), "a").is_none());
        env.cleanup();
    }
}

#[test]
fn different_binding_cancels_followup_even_if_the_first_account_returns() {
    let env = Env::uninstalled("composition-followup-switch");
    let at = base_now();
    first_install(&env, at);
    assert!(reserve(&env, at + time::Duration::minutes(5), "b").is_none());
    let saved = saved_run(&env);
    assert_eq!(saved.repair_used, 123);
    assert_eq!(saved.last_run_started, Some(at.unix_timestamp()));
    assert!(saved.first_followup.is_none());
    assert!(reserve(&env, at + time::Duration::hours(1), "a").is_none());
    env.cleanup();
}

#[test]
fn upgrade_and_corrupt_record_never_arm_even_for_a_new_source() {
    for prior in [r#"{"schema":1}"#, "{"] {
        let env = Env::uninstalled("composition-followup-upgrade");
        fs::create_dir_all(&env.state).unwrap();
        fs::write(env.state.join("run.json"), prior).unwrap();
        let at = base_now();
        let mut pass = reserve(&env, at, "a").unwrap();
        let stats = env.run(Source::Claude, at, None);
        assert!(stats.first_install_finished());
        pass.source_finished(ClaudeCode, &stats);
        assert!(pass.finish(&env.state, "here".into()).unwrap().is_none());
        assert!(saved_run(&env).first_followup.is_none());
        env.cleanup();
    }
}

#[test]
fn reset_cannot_arm_a_followup_when_run_record_is_missing() {
    let env = Env::new("composition-followup-reset");
    fs::remove_file(harvest::index_path(&env.state, Source::Claude)).unwrap();
    let at = base_now();
    let mut pass = reserve(&env, at, "a").unwrap();
    let stats = env.run(Source::Claude, at, None);
    assert_eq!(stats.agent_resets, 1);
    assert!(!stats.first_install_finished());
    pass.source_finished(ClaudeCode, &stats);
    assert!(pass.finish(&env.state, "here".into()).unwrap().is_none());
    assert!(saved_run(&env).first_followup.is_none());
    env.cleanup();
}

#[test]
fn previous_run_reader_ignores_and_drops_the_optional_followup() {
    #[derive(serde::Serialize, serde::Deserialize)]
    struct PreviousRecord {
        schema: u32,
        last_run_day: Option<Day>,
        last_run_started: Option<i64>,
        repair_day: Day,
        repair_used: u64,
        backlog: BTreeMap<String, Backlog>,
    }
    let env = Env::uninstalled("composition-followup-downgrade");
    first_install(&env, base_now());
    let path = env.state.join("run.json");
    let old: PreviousRecord = checkpoint::read_json(&path).unwrap().unwrap();
    assert_eq!(old.schema, STATE_SCHEMA);
    checkpoint::write_json(&path, &old).unwrap();
    let loaded = saved_run(&env);
    assert!(loaded.first_followup.is_none());
    assert!(loaded.last_run_build.is_none());
    assert_eq!(
        serde_json::to_value(loaded).unwrap(),
        serde_json::to_value(old).unwrap()
    );
    env.cleanup();
}

fn install_notice(at: OffsetDateTime) -> harvest::Install {
    harvest::Install {
        started: at.unix_timestamp(),
        finished_ns: (at + time::Duration::minutes(1)).unix_timestamp_nanos(),
        namespace: "here".into(),
        sources: vec![Codex],
    }
}

#[test]
fn install_reply_requires_a_successful_save_and_lists_every_finished_source() {
    let at = base_now();
    for fail in [false, true] {
        let env = Env::uninstalled("composition-install-reply");
        let mut pass = reserve(&env, at, "a").unwrap();
        pass.source_finished(Codex, &env.run(Source::Codex, at, None));
        pass.source_finished(ClaudeCode, &env.run(Source::Claude, at, None));
        if fail {
            // The existing record is a file, so saving under it must fail.
            assert!(pass
                .finish(&env.state.join("run.json"), "here".into())
                .is_err());
            assert!(saved_run(&env).first_followup.is_none());
        } else {
            let install = pass.finish(&env.state, "here".into()).unwrap().unwrap();
            assert_eq!(install.sources, [Codex, ClaudeCode]);
        }
        env.cleanup();
    }
}

#[test]
fn worker_discards_a_stale_reply_and_skips_mapping_on_a_refused_early_request() {
    let at = base_now();
    let dir = scratch("composition-refused-request");
    begin_run(&dir, at).unwrap().unwrap();
    let input = serde_json::to_vec(&json!({
        "seen": {}, "early": at.unix_timestamp(), "install": install_notice(at)
    }))
    .unwrap();
    let mut cache = harvest::WorktreeCache::read_request(input.as_slice()).unwrap();
    assert!(serde_json::to_value(&cache).unwrap()["install"].is_null());
    let clock = Default::default();
    let now = at + time::Duration::minutes(10);
    assert!(cache
        .reserve_or_map(&dir, now, &clock, Some("a"), |_| panic!("unexpected map"))
        .unwrap()
        .is_none());
    // The request is consumed. The next ordinary idle wake still maps.
    let mut mapped = false;
    assert!(cache
        .reserve_or_map(&dir, now, &clock, Some("a"), |_| mapped = true)
        .unwrap()
        .is_none());
    assert!(mapped);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn hourly_worker_needs_ten_minutes_of_margin_before_slot_end() {
    let at = base_now() + time::Duration::hours(6);
    let limit = at + time::Duration::minutes(50);
    for (now, armed) in [
        (limit - time::Duration::seconds(1), true),
        (limit, false),
        (at + time::Duration::minutes(59), false),
    ] {
        let wake = harvest::RegistrationWake::default();
        assert_eq!(
            wake.arm(install_notice(at), now, Instant::now()).is_some(),
            armed
        );
    }
}

#[test]
fn only_activity_after_install_on_the_imported_destination_latches_until_ten_minutes() {
    use crate::snapshots::SnapshotSource::Pi;
    let dir = scratch("composition-latch");
    let at = base_now();
    begin_run(&dir, at).unwrap().unwrap();
    let wake = harvest::RegistrationWake::default();
    let start = Instant::now();
    let floor = wake
        .arm(install_notice(at), at + time::Duration::minutes(2), start)
        .unwrap();
    assert_eq!(floor, start + Duration::from_secs(8 * 60));
    let active = at + time::Duration::minutes(2);
    for (source, destination, timestamp) in [
        (Codex, "here", at),
        (Codex, "here", at + time::Duration::minutes(1)),
        (Codex, "away", active),
        (Pi, "here", active),
        (ClaudeCode, "here", active),
    ] {
        wake.activity(
            source,
            destination,
            || Some(timestamp),
            || panic!("irrelevant activity"),
        );
    }
    wake.activity(
        Codex,
        "here",
        || Some(active),
        || {
            // A registration takes the same lock and cannot erase this hint.
            wake.signal();
            true
        },
    );
    // Simulate reaching the floor without sleeping for the full interval.
    let now = Instant::now();
    let floor = now + Duration::from_millis(20);
    let deadline = now + Duration::from_millis(250);
    assert_eq!(
        wake.wait(&dir, deadline, floor),
        harvest::Wake::Early(at.unix_timestamp())
    );
    assert!(Instant::now() >= floor);
    // Dispatch failed before the worker could reserve. No second attempt,
    // and the original hourly wake is still due.
    wake.activity(
        Codex,
        "here",
        || panic!("already tried"),
        || panic!("tier read"),
    );
    assert_eq!(wake.wait(&dir, deadline, floor), harvest::Wake::Hourly);
    assert!(Instant::now() >= deadline);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn activity_before_tier_advance_is_not_replayed_when_the_tier_changes() {
    let dir = scratch("composition-tier");
    let at = base_now();
    let wake = harvest::RegistrationWake::default();
    let now = at + time::Duration::minutes(15);
    let floor = wake.arm(install_notice(at), now, Instant::now()).unwrap();
    let save = |days| {
        let mut state = crate::backfill::BackfillState::default();
        state.first_read_tiers.insert(
            "here".into(),
            crate::backfill::FirstReadTier {
                days,
                ..Default::default()
            },
        );
        crate::backfill::save_backfill_state(&dir, &state).unwrap();
    };
    let imported = || harvest::first_day_imported(&dir, "here", Codex);
    assert!(!imported());
    save(1);
    wake.activity(Codex, "here", || Some(now), imported);
    save(3);
    assert!(imported());
    assert!(!harvest::first_day_imported(&dir, "away", Codex));
    let deadline = Instant::now() + Duration::from_millis(10);
    assert_eq!(wake.wait(&dir, deadline, floor), harvest::Wake::Hourly);

    crate::backfill::record_first_read_tier_stop(&dir, Codex, "here").unwrap();
    assert!(!imported());
    assert!(harvest::first_day_imported(&dir, "here", ClaudeCode));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn restart_or_hourly_slot_crossover_leaves_activity_inert_and_the_normal_run_due() {
    for hour in [0, 7] {
        let at = base_now() + time::Duration::hours(hour);
        let env = Env::uninstalled("composition-restart");
        first_install(&env, at);
        let wake = harvest::RegistrationWake::default();
        let floor = wake.arm(
            install_notice(at),
            at + time::Duration::minutes(1),
            Instant::now(),
        );
        assert_eq!(floor.is_some(), hour == 0);
        let wake = if hour == 0 {
            harvest::RegistrationWake::default()
        } else {
            wake
        };
        wake.activity(
            Codex,
            "here",
            || panic!("unarmed scan"),
            || panic!("tier read"),
        );
        let now = Instant::now();
        assert_eq!(wake.wait(&env.state, now, now), harvest::Wake::Hourly);
        assert!(reserve(&env, at + time::Duration::minutes(59), "a").is_none());
        assert!(reserve(&env, at + time::Duration::hours(1), "a").is_some());
        assert!(saved_run(&env).first_followup.is_none());
        env.cleanup();
    }
}

#[test]
fn early_worker_requires_the_same_pending_install_and_reserves_before_reading() {
    let at = base_now();
    let env = Env::uninstalled("composition-early");
    let early = |minutes, start| {
        harvest::begin_run_for_binding(
            &env.state,
            at + time::Duration::minutes(minutes),
            &env.clock,
            Some("a"),
            Some(start),
        )
        .unwrap()
    };
    let start = at.unix_timestamp();
    assert!(early(10, start).is_none());
    assert!(!env.state.join("run.json").exists());
    first_install(&env, at);
    assert!(early(9, start).is_none());
    assert!(early(10, start + 1).is_none());
    assert!(early(480, start).is_none());
    assert_eq!(saved_run(&env).first_followup.as_deref(), Some("a"));
    // The worker dies immediately after the reservation.
    assert_eq!(early(10, start).unwrap().record.repair_used, 123);
    assert!(saved_run(&env).first_followup.is_none());
    assert!(early(20, start).is_none());
    assert!(reserve(&env, at + time::Duration::hours(2), "a").is_none());
    env.cleanup();
}

#[test]
fn early_worker_cancels_a_changed_account() {
    let at = base_now();
    let env = Env::uninstalled("composition-early-switch");
    first_install(&env, at);
    assert!(harvest::begin_run_for_binding(
        &env.state,
        at + time::Duration::minutes(10),
        &env.clock,
        Some("b"),
        Some(at.unix_timestamp()),
    )
    .unwrap()
    .is_none());
    assert!(saved_run(&env).first_followup.is_none());
    assert!(reserve(&env, at + time::Duration::hours(1), "a").is_none());
    env.cleanup();
}

#[test]
fn registration_wakes_coalesce_and_stop_after_reservation() {
    let dir = scratch("composition-registration");
    let wake = harvest::RegistrationWake::default();
    wake.signal();
    wake.signal();
    let now = Instant::now();
    assert_eq!(wake.wait(&dir, now, now), harvest::Wake::Registration);
    assert_eq!(wake.wait(&dir, now, now), harvest::Wake::Hourly);
    wake.signal();
    begin_run(&dir, base_now()).unwrap().unwrap();
    assert_eq!(wake.wait(&dir, now, now), harvest::Wake::Hourly);
    wake.signal();
    assert_eq!(wake.wait(&dir, now, now), harvest::Wake::Hourly);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn ignored_registration_does_not_restart_the_wait() {
    let dir = scratch("composition-registration-deadline");
    begin_run(&dir, base_now()).unwrap().unwrap();
    let wake = harvest::RegistrationWake::default();
    let interval = Duration::from_millis(500);
    let elapsed = std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(300));
            wake.signal();
        });
        let start = Instant::now();
        assert_eq!(
            wake.wait(&dir, start + interval, start),
            harvest::Wake::Hourly
        );
        start.elapsed()
    });
    // Restarting the interval on receipt would take at least 800 ms.
    assert!(
        elapsed >= interval && elapsed < Duration::from_millis(750),
        "{elapsed:?}"
    );
    fs::remove_dir_all(dir).unwrap();
}

/// [behaviour] One build gets one ordinary run per 8-hour UTC slot: three a day,
/// never two in one slot (a crash loop, a clock moved back), and one run
/// after a long sleep. The source order alternates by slot.
#[test]
fn run_gate_allows_one_run_per_eight_hour_utc_slot() {
    let dir = scratch("composition-run-slots");
    let midnight = base_now();
    let due = |minutes: i64| {
        begin_run(&dir, midnight + time::Duration::minutes(minutes))
            .unwrap()
            .is_some()
    };
    // Every 15 minutes through one day, from 00:15.
    let runs: Vec<i64> = (1..96).map(|n| 15 * n).filter(|m| due(*m)).collect();
    assert_eq!(runs, [15, 8 * 60, 16 * 60]);
    // The clock moved back into an earlier slot.
    assert!(!due(15 * 60));
    // Asleep for days: one run on waking, then none in that slot.
    assert!(due(3 * 24 * 60 + 60));
    assert!(!due(3 * 24 * 60 + 5 * 60));
    let first = |slot: i64| harvest::source_order(slot)[0].1;
    let day = harvest::run_slot(midnight.unix_timestamp());
    for slot in day..day + 3 {
        assert_ne!(first(slot), first(slot + 1));
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn unchanged_warm_files_read_zero_transcript_bytes_the_next_day() {
    for source in [Source::Claude, Source::Codex] {
        let env = Env::new(&format!("composition-no-daily-reread-{source:?}"));
        let now = base_now();
        let (path, _) = write_session(&env, source, "a", now.date());
        let stats = env.run(source, now, None);
        assert_eq!(
            (stats.new_files, stats.bytes_new),
            (1, fs::metadata(path).unwrap().len())
        );
        let before = env.scope(source);
        let checkpoint = before.files.values().next().unwrap();
        assert!(checkpoint.cold.is_none());
        assert!(
            checkpoint
                .parse
                .clone()
                .into_state()
                .unwrap()
                .request1_closed
        );
        assert!(!checkpoint
            .contribution
            .clone()
            .into_share()
            .unwrap()
            .parts
            .is_empty());
        super::super::checkpoint::TRANSCRIPT_BYTES.with(|bytes| bytes.set(0));
        let stats = env.run(source, now + time::Duration::days(1), None);
        assert_eq!(
            super::super::checkpoint::TRANSCRIPT_BYTES.with(|bytes| bytes.get()),
            0
        );
        assert_eq!(
            (
                stats.bytes_new + stats.bytes_repair + stats.bytes_head,
                stats.scopes_committed
            ),
            (0, 0)
        );
        let after = env.scope(source);
        assert_eq!(after.generation, before.generation);
        assert_eq!(after.agg, before.agg);
        env.cleanup();
    }
}

#[test]
fn pending_old_health_keeps_positive_audit_differences_and_posts_once() {
    let dir = scratch("composition-old-audit-health");
    let day = day_of(base_now().date());
    let old = json!({
        "schema": STATE_SCHEMA, "run_day": day, "destination": "device|machine|api",
        "posted": false, "entries": [{"agent_source": "claude-code", "finished": true,
            "scan_completed_at": base_now().unix_timestamp(), "audit_differences": 7, "bytes_read": 1734}]
    });
    super::super::checkpoint::write_json(&dir.join("health.json"), &old).unwrap();
    let record = health::take_pending(&dir, day + 1).unwrap();
    assert_eq!(record.entries[0].audit_differences, 7);
    let mut poster = Poster::default();
    assert_eq!(
        health::send(
            &record,
            "device|machine|api",
            "machine-test",
            WorkerCounts::default(),
            &mut poster
        ),
        PostCounts {
            sent: 1,
            ..PostCounts::default()
        }
    );
    assert_eq!(poster.calls.len(), 1);
    assert_eq!(poster.calls[0].1["audit_differences"], 7);
    assert_eq!(poster.calls[0].1["bytes_read"], 1734);
    assert!(health::take_pending(&dir, day + 1).is_none());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn history_wakes_coalesce_without_consuming_install_or_early_activity() {
    use harvest::Wake;
    let at = base_now();
    let dir = scratch("composition-history-wake");
    let wake = harvest::RegistrationWake::default();
    wake.history();
    wake.history();
    let start = Instant::now();
    let deadline = start + Duration::from_secs(1);
    let floor = wake.arm(install_notice(at), at, start).unwrap();
    assert_eq!(wake.wait(&dir, deadline, floor), Wake::History);
    wake.activity(
        Codex,
        "here",
        || Some(at + time::Duration::minutes(2)),
        || true,
    );
    wake.history();
    wake.history();
    assert_eq!(wake.wait(&dir, deadline, floor), Wake::History);
    assert_eq!(
        wake.wait(&dir, deadline, start),
        Wake::Early(at.unix_timestamp())
    );
    wake.history();
    assert_eq!(wake.wait(&dir, start, start), Wake::Hourly);
    assert_eq!(wake.wait(&dir, deadline, start), Wake::History);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_mac_with_no_saved_run_starts_at_its_first_import_step() {
    use harvest::Wake;
    let dir = scratch("composition-first-wait");
    let wake = harvest::RegistrationWake::default();
    let (short, long) = (Duration::from_millis(50), Duration::from_secs(60));
    // Registration alone does not end the wait.
    wake.signal();
    let start = Instant::now();
    wake.first(&dir, short);
    assert!(start.elapsed() >= short);
    // The step's wake does, and both signals are left for the loop.
    wake.history();
    wake.first(&dir, long);
    assert!(start.elapsed() < long);
    let until = Instant::now() + long;
    assert_eq!(wake.wait(&dir, until, until), Wake::Registration);
    assert_eq!(wake.wait(&dir, until, until), Wake::History);
    // With a saved run the uptime wait is kept, whatever is signalled.
    fs::write(dir.join("run.json"), "{}").unwrap();
    wake.history();
    let start = Instant::now();
    wake.first(&dir, short);
    assert!(start.elapsed() >= short);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn history_uses_saved_backlog_without_reserving_or_spending_the_followup() {
    let at = base_now();
    let env = Env::uninstalled("composition-history-slot");
    first_install(&env, at);
    let mut record = saved_run(&env);
    let streak = Backlog {
        day: day_of(at.date()),
        bytes: 1234,
        growth_days: 4,
    };
    record.backlog.insert("codex".into(), streak);
    let path = env.state.join("run.json");
    checkpoint::write_json(&path, &record).unwrap();
    let before = fs::read(&path).unwrap();
    let mut cache =
        harvest::WorktreeCache::read_request(&br#"{"seen":{}, "history":true}"#[..]).unwrap();
    let mut pass = cache
        .reserve_or_map(&env.state, at, &env.clock, Some("a"), |_| {
            panic!("idle map")
        })
        .unwrap()
        .unwrap();
    assert_eq!(pass.record.repair_used, REPAIR_BYTES_PER_DAY);
    assert_eq!(
        harvest::large_turn(streak.day, pass.record.repair_used),
        None
    );
    assert_eq!(pass.record.backlog["codex"], streak);
    pass.source_finished(Codex, &env.run(Source::Codex, at, None));
    assert!(pass.finish(&env.state, "here".into()).unwrap().is_none());
    assert_eq!(fs::read(path).unwrap(), before);
    assert!(reserve(&env, at + time::Duration::hours(1), "a").is_some());
    env.cleanup();
}

#[test]
fn history_follows_the_last_finished_tier_then_the_full_census_window() {
    use crate::backfill::*;
    let dir = scratch("composition-history-tier");
    record_first_census(&dir, Codex, "here", "2026-11-01T10:00:00.123Z", true).unwrap();
    let cutoff = || harvest::history_cutoff(&load_backfill_state(&dir), "here", Codex);
    assert_eq!(cutoff(), None);
    for _ in 0..2 {
        record_first_read_tier_pass(&dir, Codex, "here", &[Codex]).unwrap();
    }
    let mut state = load_backfill_state(&dir);
    assert_eq!(harvest::history_cutoff(&state, "here", ClaudeCode), None);
    assert_eq!(harvest::history_cutoff(&state, "away", Codex), None);
    let anchor = OffsetDateTime::parse(
        "2026-11-01T10:00:00Z",
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap()
    .unix_timestamp();
    assert_eq!(cutoff(), Some((anchor - 3 * 86400, 123_000_000)));
    mark_backfill_complete_for_destination(&mut state, Codex, "here");
    assert_eq!(
        harvest::history_cutoff(&state, "here", Codex),
        Some((anchor - 60 * 86400, 123_000_000))
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn history_skips_an_unchanged_pin_that_named_no_folder() {
    let env = Env::uninstalled("composition-history-unscoped");
    let source = Source::Claude;
    let now = base_now();
    let path = env.root.join("p/s1.jsonl");
    write_records(&path, &claude_turn("", now.date(), 1));
    env.run(source, now, None);
    record_opening_verdict(&env, source, &path, now, false);
    let history = || env.history(source, now, "synthetic-destination", (0, 0));
    assert_eq!(history().unscoped, 1);
    assert_eq!(history().bytes_head, 0);
    env.cleanup();
}

#[test]
fn failed_history_reads_leave_the_boundary_and_count_healthy_siblings() {
    let source = Source::Claude;
    let now = base_now();
    for fault in ["partial", "error", "cut", "replacement", "shrink"] {
        let env = Env::uninstalled(&format!("composition-history-{fault}"));
        let path = env.root.join("p/bad.jsonl");
        let good = env.root.join("p/good.jsonl");
        let rows = claude_turn(&env.cwd(), now.date(), 1);
        write_records(&path, &rows);
        if fault == "partial" {
            File::options()
                .append(true)
                .open(&path)
                .unwrap()
                .write_all(b"{")
                .unwrap();
        }
        // A real deadline stops later shards. Other misses must let siblings run.
        if fault != "cut" {
            write_records(
                &good,
                &as_session(claude_turn(&env.cwd(), now.date(), 2), "good"),
            );
            record_opening_verdict(&env, source, &good, now, false);
        }
        record_opening_verdict(&env, source, &path, now, false);
        env.run(source, now, None);
        let original = fs::metadata(&path).unwrap().len();
        match fault {
            "error" => harvest::tests::set_fail_read(Some(&path)),
            "cut" => harvest::tests::cut_read(&path),
            "replacement" => rewrite_by_rename(&path, &rows),
            "shrink" => write_records(&path, &rows[..1]),
            _ => {}
        }
        let stats = env.history(source, now, "synthetic-destination", (0, 0));
        harvest::tests::set_fail_read(None);
        assert_eq!(stats.cut, fault == "cut");
        if matches!(fault, "error" | "cut" | "partial") {
            assert_eq!(stats.windows["history_files_skipped"], 1, "{fault}");
        }
        let index = read_index(&env.state, source);
        let pin = index
            .files
            .values()
            .find(|p| Path::new(&p.path) == path)
            .unwrap();
        assert_eq!((pin.failures, pin.quarantined), (0, false));
        if fault != "shrink" {
            assert_eq!(pin.start, original, "{fault}");
        }
        assert_eq!(stats.files_failed, 0);
        if fault == "cut" {
            assert_eq!(stats.bytes_new, 0);
        } else {
            assert_eq!(
                stats.bytes_new,
                fs::metadata(&good).unwrap().len(),
                "{fault}"
            );
            assert_eq!(
                v2_rows(&env.scope(source).agg),
                v2_rows(&read_whole(source, &[&good]).agg)
            );
        }
        env.cleanup();
    }
}

#[test]
fn history_preserves_a_concurrent_new_opening_until_its_answer_arrives() {
    let source = Source::Claude;
    let env = Env::uninstalled("composition-history-concurrent");
    let (old, born, _) = opening_verdict_fixture(&env, source);
    env.run(source, born, None);
    record_opening_verdict(&env, source, &old, born, true);
    let new = env.root.join("p/new.jsonl");
    write_records(
        &new,
        &as_session(claude_turn(&env.cwd(), born.date(), 8), "new"),
    );
    let now = OffsetDateTime::now_utc() + time::Duration::minutes(2);
    let stats = env.history(source, now, "synthetic-destination", (0, 0));
    assert_eq!(stats.bytes_new, fs::metadata(&old).unwrap().len());
    assert_eq!(stats.verdict_deferred, 1);
    record_opening_verdict(&env, source, &new, now, false);
    assert_eq!(
        env.run(source, now, None).bytes_new,
        fs::metadata(&new).unwrap().len()
    );
    env.cleanup();
}

/// The totals files of `scope` on disk.
fn totals_files(env: &Env, scope: &str) -> Vec<PathBuf> {
    let files = super::super::scope::scope_files(&scope_path(&env.state, Source::Claude, scope));
    let totals = files.into_iter().filter(|file| {
        let name = file.file_name().unwrap().to_string_lossy().into_owned();
        name.contains(".totals.")
    });
    totals.collect()
}

/// [format] A folder's saved state keeps an empty totals file, which a build
/// that sends daily totals starts from. Without it, or with a damaged one, the
/// folder goes on from where it was read.
#[test]
fn the_totals_file_is_empty_and_nothing_depends_on_it() {
    let damages: [fn(&Path); 3] = [
        |_| {},
        |file| fs::remove_file(file).unwrap(),
        |file| fs::write(file, b"damaged").unwrap(),
    ];
    for damage in damages {
        let env = Env::new("totals-file");
        let now = base_now();
        let path = whole_file(&env, "a", now);
        env.run(Source::Claude, now, None);
        let first = env.scope(Source::Claude);
        let [file] = &totals_files(&env, &first.scope_id)[..] else {
            panic!("one totals file")
        };
        let kept = checkpoint::read_json::<Value>(file).unwrap().unwrap();
        assert_eq!(kept, json!({"aggregate": {}, "file_sessions": []}));
        assert!(total_tokens(&first.agg) > 0);

        damage(file);
        let more = claude_turn(&env.cwd(), now.date(), 9);
        append_records(&path, &more);
        let stats = env.run(Source::Claude, now + time::Duration::hours(8), None);
        assert_eq!((stats.files_read, stats.scan_errors), (1, 0));
        assert_eq!(stats.bytes_new, body(&more).len() as u64);
        let second = env.scope(Source::Claude);
        assert_eq!(second.generation, first.generation + 1);
        assert!(total_tokens(&second.agg) > total_tokens(&first.agg));
        let files = totals_files(&env, &second.scope_id);
        assert_eq!(files.len(), 1);
        let kept = checkpoint::read_json::<Value>(&files[0]).unwrap().unwrap();
        assert_eq!(kept, json!({"aggregate": {}, "file_sessions": []}));
        env.cleanup();
    }
}
