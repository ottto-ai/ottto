//! The account reads setting as the daemon hears it from the server.
use super::super::status::{ask_account_reads_setting, current_receipt_window_days};
use super::*;
use crate::agent_status::{account_reads_off, account_reads_unanswered};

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

/// [behaviour] The health report and the heartbeat carry the state only after
/// this connection's last answer said that the server accepts the field, and
/// only a state that is known. A server without it refuses unknown fields.
#[test]
#[serial]
fn a_health_report_carries_account_reads_only_for_a_server_that_accepts_it() {
    let backend = source_control_backend(&["codex"], &[]);
    let ask = |extra| {
        let url = snapshot_status_server_with_hint_extras(
            Arc::new(Mutex::new(Vec::new())),
            vec![(183, extra)],
        );
        ask_account_reads_setting(
            &SnapshotApiClient::new(url),
            &backend.device,
            "device-secret",
        )
        .expect("settings");
    };
    let reported = || {
        backend.captured.lock().expect("captured").clear();
        upload_local_health_projection_now(&test_daemon("otm_test")).expect("report");
        let captured = backend.captured.lock().expect("captured").clone();
        let sent = captured
            .iter()
            .filter(|request| request.contains("/apps/health/"))
            .map(|request| {
                let body = request.split("\r\n\r\n").nth(1).expect("body");
                let body: serde_json::Value = serde_json::from_str(body).expect("json");
                body.get("local_account_reads_enabled").cloned()
            })
            .collect::<Vec<_>>();
        assert_eq!(sent.len(), 2, "heartbeat and projection");
        assert_eq!(sent[0], sent[1]);
        sent[0].clone()
    };
    assert_eq!(reported(), None, "no answer yet");
    ask(r#","account_reads_enabled":true"#);
    assert_eq!(reported(), None, "a hint without the value");
    ask(r#","account_reads_enabled":true,"local_account_reads_contract":"local_account_reads.v2""#);
    assert_eq!(reported(), None, "another value");
    let on_accepted =
        r#","account_reads_enabled":true,"local_account_reads_contract":"local_account_reads.v1""#;
    let off_accepted =
        r#","account_reads_enabled":false,"local_account_reads_contract":"local_account_reads.v1""#;
    ask(on_accepted);
    assert_eq!(reported(), Some(serde_json::json!(true)));
    ask(off_accepted);
    assert_eq!(reported(), Some(serde_json::json!(false)));
    ask(r#","account_reads_enabled":false"#);
    assert_eq!(reported(), None, "a server that no longer accepts it");
    ask(on_accepted);
    crate::agent_status::account_reads_connection_changed(false).expect("sign out");
    assert_eq!(reported(), None, "after a sign-out");
    let _ = std::fs::remove_dir_all(&backend.root);
}
