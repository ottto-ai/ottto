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
