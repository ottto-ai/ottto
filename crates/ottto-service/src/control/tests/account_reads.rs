//! Sign-ins and approvals while the account reads setting is off.
use super::*;

fn turn_account_reads_off(support: &Path) {
    ottto_core::FileDeviceStore::new(support.join(ottto_core::account_store::DEVICE_FILE_NAME))
        .save(&ottto_core::LocalDeviceBinding {
            device_id: "synthetic-device".to_string(),
            machine_id: None,
            sources: Vec::new(),
        })
        .expect("save device");
    crate::agent_status::note_account_reads_answer(
        "synthetic-device",
        std::time::Instant::now(),
        Some(false),
        false,
    );
    assert!(crate::agent_status::account_reads_off());
}

/// [behaviour] Off: an open Codex sign-in still reads the account it signs in;
/// a late check of a stopped one does not, and leaves it stopped.
#[test]
fn only_an_open_codex_sign_in_reads_while_account_reads_are_off() {
    if !crate::test_isolation::run_here() {
        return;
    }
    let scratch = crate::test_scratch::ScratchDir::new("control-account-reads");
    let root = scratch.canonicalize().expect("canonical scratch dir");
    let _support = EnvVarGuard::set_path("OTTTO_LOCAL_PLATFORM_SUPPORT_DIR", &root);
    let runs = root.join("app-server-runs");
    write_signed_out_fake_codex(&root.join("bin"), &runs, None);
    let _commands = EnvVarGuard::set_path("OTTTO_COMMAND_SEARCH_PATH", &root.join("bin"));
    turn_account_reads_off(&root);
    let operation_id = "codex_setup_0123456789abcdef0123456789abcdef";
    let home = open_waiting_codex_setup(operation_id);
    write_synthetic_codex_auth(&home, "{}");
    check_waiting_codex_setup(operation_id, 1, false);
    assert_eq!(counted_lines(&runs), 1);

    stop_waiting_for_codex_account(1, operation_id).expect("stop");
    fs::create_dir_all(&home).expect("home");
    write_synthetic_codex_auth(&home, "{\"tokens\":null}");
    let checked = check_codex_account(1, operation_id, true).expect("late check");
    assert_eq!(
        checked.setup_operation.state,
        CodexAccountSetupOperationStateV1::SetupStopped
    );
    assert_eq!(counted_lines(&runs), 1);
}

/// [behaviour] Off: the checks that finish a Codex sign-in all run: the check
/// of a waiting setup, its validation and the fresh read of its workspace.
/// Once it has finished nothing reads for it, by any later start, and another
/// open sign-in reads only its own login.
#[cfg(unix)]
#[test]
#[serial]
fn a_finished_codex_sign_in_reads_nothing_more_while_account_reads_are_off() {
    use crate::agent_status::{collect_registered_codex_slot_for_setup, CodexSetupRead};
    let fixture = SignInFixture::new("codex-sign-in-reads-off", Duration::from_secs(60));
    turn_account_reads_off(&fixture.root);
    let reads = |slot_id: &str, operation_id: &str| {
        let waiting = CodexSetupRead::WaitingForLogin {
            operation_id,
            explicit: true,
        };
        collect_registered_codex_slot_for_setup(slot_id, waiting).is_ok()
            || collect_registered_codex_slot_for_setup(
                slot_id,
                CodexSetupRead::Validation { operation_id },
            )
            .is_ok()
    };
    let later_starts = |slot_id: &str, operation_id: &str| {
        let before = fixture.app_server_runs();
        assert!(!reads(slot_id, operation_id));
        let _ = check_codex_account(1, operation_id, true);
        assert_eq!(crate::agent_status::refresh_codex_quota_now().read, 0);
        let tomorrow = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time")
            .as_secs()
            + 24 * 60 * 60;
        assert_eq!(crate::agent_status::codex_scheduled_round_now(tomorrow), 0);
        assert_eq!(fixture.app_server_runs(), before);
    };

    // Ottto runs `codex login`: the validation and the workspace check read.
    let (first_slot, first_home, ..) = fixture.connected_account(SIGN_IN_OPERATION);
    assert_eq!(fixture.app_server_runs(), 2);
    later_starts(&first_slot, SIGN_IN_OPERATION);

    // A sign-in whose login the waiting check finds: that read validates it,
    // and the workspace check reads once more.
    let second = "codex_setup_6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
    let second_home = open_waiting_codex_setup(second);
    let expires_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_secs() as i64
        + 24 * 60 * 60;
    write_synthetic_codex_auth(
        &second_home,
        &synthetic_codex_auth_with_claims("second-user", "second-workspace", expires_at),
    );
    // While it is open, the first login stays unread, also under its name.
    assert!(!reads(&first_slot, SIGN_IN_OPERATION));
    assert!(!reads(&first_slot, second));
    assert_eq!(fixture.app_server_runs(), 2);
    let checked = check_codex_account(1, second, false).expect("waiting check");
    assert_eq!(
        checked.setup_operation.state,
        CodexAccountSetupOperationStateV1::Complete
    );
    assert_eq!(fixture.app_server_runs(), 4);
    let second_slot = checked.setup_operation.slot_id.expect("slot");
    later_starts(&second_slot, second);
    assert_eq!(fixture.app_server_runs_for(&first_home), 2);
}
