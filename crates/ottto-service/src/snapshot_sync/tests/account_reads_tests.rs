//! The account reads setting as the daemon hears it from the server.
use super::super::status::{ask_account_reads_setting, current_receipt_window_days};
use super::*;
use crate::agent_status::{account_reads_off, account_reads_unanswered};
use std::sync::atomic::{AtomicBool, Ordering};

/// [behaviour] The check-in's settings request and the plain one both carry
/// the answer, also with every app paused; an answer without the field, or no
/// answer at all, leaves an "off" in force.
#[test]
fn a_settings_answer_turns_account_reads_off_and_only_an_explicit_on_ends_it() {
    if !crate::test_isolation::run_here() {
        return;
    }
    let support = test_dir("account-reads-hint");
    std::fs::create_dir_all(&support).expect("create support dir");
    let _support = EnvVarGuard::set_path("OTTTO_LOCAL_PLATFORM_SUPPORT_DIR", &support);
    let device = report_kind_test_device();
    ottto_core::FileDeviceStore::new(support.join(ottto_core::account_store::DEVICE_FILE_NAME))
        .save(&device)
        .expect("save device");
    let server = |extra| {
        SnapshotApiClient::new(snapshot_status_server_with_hint_extras(
            Arc::new(Mutex::new(Vec::new())),
            vec![(183, extra)],
        ))
    };
    let check_in = |extra| {
        current_receipt_window_days(&server(extra), "relay", SnapshotSource::Codex, &device)
            .expect("check-in settings")
    };
    assert!(account_reads_unanswered());
    check_in(r#","account_reads_enabled":false"#);
    assert!(account_reads_off());
    check_in("");
    assert!(account_reads_off());
    assert!(ask_account_reads_setting(
        &SnapshotApiClient::new("http://127.0.0.1:9".to_string()),
        &device,
        "device-secret",
    )
    .is_err());
    assert!(account_reads_off());

    crate::snapshot_sync::disable_snapshot_source(&support, SnapshotSource::Codex).expect("pause");
    let ask = |extra| {
        ask_account_reads_setting(&server(extra), &device, "device-secret").expect("settings");
    };
    ask(r#","account_reads_enabled":true"#);
    assert!(!account_reads_off() && !account_reads_unanswered());
    ask(r#","account_reads_enabled":false"#);
    assert!(account_reads_off());
    let _ = std::fs::remove_dir_all(support);
}

const ACCEPTED: &str = r#","local_account_reads_contract":"local_account_reads.v1""#;

/// A server for one address: relay tokens, the settings answer in `extra`, and
/// health requests, whose `local_account_reads_enabled` it records. `withdraw`
/// makes it hold one heartbeat until a newer answer no longer accepts the field.
#[derive(Clone, Default)]
struct ReportServer {
    extra: Arc<Mutex<String>>,
    reported: Arc<Mutex<Vec<Option<serde_json::Value>>>>,
    withdraw: Arc<AtomicBool>,
}

impl ReportServer {
    fn start(&self) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind report server");
        let address = listener.local_addr().expect("local address");
        let server = self.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let body = server.answer(&read_complete_http_request(&mut stream));
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
        format!("http://{address}")
    }

    fn answer(&self, request: &str) -> String {
        if request.contains("/relay-token") {
            return r#"{"token":"relay","expires_at":"2099-06-01T10:15:00Z"}"#.to_string();
        }
        if !request.contains("/apps/health/") {
            let extra = self.extra.lock().expect("extra");
            return format!(
                r#"{{"source":"codex","server_time":"2026-01-01T00:00:00Z","record_count_15m":0,"record_count_24h":0,"local_usage_reconciliation_enabled":true,"backfill_window_days":183,"history_start_state":"none","history_start_at":null,"recommended_scan_after":"2026-01-01T00:05:00Z"{extra}}}"#
            );
        }
        let body = request.split("\r\n\r\n").nth(1).expect("body");
        let body: serde_json::Value = serde_json::from_str(body).expect("json");
        self.reported
            .lock()
            .expect("reported")
            .push(body.get("local_account_reads_enabled").cloned());
        if self.withdraw.swap(false, Ordering::SeqCst) {
            crate::agent_status::note_account_reads_answer(
                "device_test",
                std::time::Instant::now(),
                Some(false),
                None,
            );
        }
        "{}".to_string()
    }
}

/// [behaviour] The heartbeat and the projection carry the state only while the
/// newest answer of the server they go to accepts the field, and only a state
/// that is known. A server without it refuses unknown fields.
#[test]
#[serial]
fn a_health_report_carries_account_reads_only_for_a_server_that_accepts_it() {
    let backend = source_control_backend(&["codex"], &[]);
    let (server, older) = (ReportServer::default(), ReportServer::default());
    let (url, older_url) = (server.start(), older.start());
    let connect_to = |url: &str| {
        let mut connection = FileConnectionStore::default()
            .load()
            .expect("load connection")
            .expect("connection");
        connection.api_base_url = url.to_string();
        FileConnectionStore::default()
            .save(&connection)
            .expect("save connection");
    };
    let client = SnapshotApiClient::new(url.as_str());
    let ask = |extra: String| {
        *server.extra.lock().expect("extra") = extra;
        ask_account_reads_setting(&client, &backend.device, "device-secret").expect("settings");
    };
    let reported = |server: &ReportServer| {
        server.reported.lock().expect("reported").clear();
        upload_local_health_projection_now(&test_daemon("otm_test")).expect("report");
        let sent = server.reported.lock().expect("reported").clone();
        <[_; 2]>::try_from(sent).expect("heartbeat and projection")
    };
    let both = |state: Option<bool>| [state.map(Into::into), state.map(Into::into)];
    let on = r#","account_reads_enabled":true"#;
    let off = r#","account_reads_enabled":false"#;
    connect_to(&url);
    assert_eq!(reported(&server), both(None), "no answer yet");
    ask(on.to_string());
    assert_eq!(reported(&server), both(None), "an answer without the value");
    ask(format!("{on}{}", ACCEPTED.replace(".v1", ".v2")));
    assert_eq!(reported(&server), both(None), "another value");
    ask(format!("{on}{ACCEPTED}"));
    assert_eq!(reported(&server), both(Some(true)));
    ask(format!("{off}{ACCEPTED}"));
    assert_eq!(reported(&server), both(Some(false)));

    // The same registration at another address, before its own answer.
    connect_to(&older_url);
    assert_eq!(reported(&older), both(None), "another server");
    connect_to(&url);
    assert_eq!(reported(&server), both(Some(false)));

    // An answer requested earlier arrives after one that no longer accepts it.
    let earlier = std::time::Instant::now();
    ask(off.to_string());
    let late = crate::snapshot_client::decode_activity_hint(
        serde_json::from_str(&format!(
            r#"{{"source":"codex","server_time":"2026-01-01T00:00:00Z","record_count_15m":0,"record_count_24h":0,"local_usage_reconciliation_enabled":true,"backfill_window_days":183,"history_start_state":"none","history_start_at":null,"recommended_scan_after":"2026-01-01T00:05:00Z"{on}{ACCEPTED}}}"#
        ))
        .expect("json"),
    )
    .expect("hint");
    client.note_account_reads(&backend.device.device_id, earlier, &late);
    assert_eq!(reported(&server), both(None), "a late older answer");

    // Withdrawn while the heartbeat is on its way: the projection has none.
    ask(format!("{off}{ACCEPTED}"));
    server.withdraw.store(true, Ordering::SeqCst);
    assert_eq!(reported(&server), [Some(false.into()), None]);

    ask(format!("{on}{ACCEPTED}"));
    crate::agent_status::account_reads_connection_changed(false).expect("sign out");
    assert_eq!(reported(&server), both(None), "after a sign-out");
    let _ = std::fs::remove_dir_all(&backend.root);
}
