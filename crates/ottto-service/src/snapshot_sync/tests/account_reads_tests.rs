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
