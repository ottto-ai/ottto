//! The account reads setting: which reads may start in each state, what a
//! status still shows while it is off, and that turning it off and on again
//! leaves accounts and home bindings as they were.
use super::super::account_reads::{
    account_read_held, account_reads_connection_changed, account_reads_off, account_reads_waiting,
    forget_memory_for_restart, note_account_reads_answer, AccountRead, ReadHeld,
};
use super::*;
use crate::snapshots::SnapshotSource;

const DEVICE: &str = "synthetic-device";

fn connect(support: &Path, device_id: &str) {
    ottto_core::FileDeviceStore::new(support.join(ottto_core::account_store::DEVICE_FILE_NAME))
        .save(&ottto_core::LocalDeviceBinding {
            device_id: device_id.to_string(),
            machine_id: None,
            sources: vec!["codex".to_string(), "claude_code".to_string()],
        })
        .expect("save device");
}

fn disconnect(support: &Path) {
    fs::remove_file(support.join(ottto_core::account_store::DEVICE_FILE_NAME))
        .expect("remove device");
}

fn answer(enabled: Option<bool>) {
    note_account_reads_answer(DEVICE, Instant::now(), enabled);
}

fn held(read: AccountRead) -> Option<ReadHeld> {
    account_read_held(SnapshotSource::Codex, read)
}

fn support_dir(scratch: &crate::test_scratch::ScratchDir) -> (PathBuf, EnvVarGuard) {
    let support = scratch.canonicalize().expect("canonical scratch dir");
    let guard = EnvVarGuard::set_os(
        "OTTTO_LOCAL_PLATFORM_SUPPORT_DIR",
        support.as_os_str().to_os_string(),
    );
    (support, guard)
}

/// [behaviour] Never connected reads as before; a connection waits for its
/// first answer; only an explicit "on" ends an "off", through an absent field,
/// a restart and a sign-out.
#[test]
fn account_reads_follow_the_last_answer_of_the_connection() {
    if !crate::test_isolation::run_here() {
        return;
    }
    let scratch = crate::test_scratch::ScratchDir::new("account-reads-answers");
    let (support, _guard) = support_dir(&scratch);
    use AccountRead::{Automatic, ByHand};

    assert_eq!(held(Automatic), None, "never connected");
    answer(Some(false));
    assert_eq!(held(Automatic), None, "an answer needs a connection");

    connect(&support, DEVICE);
    assert_eq!(held(Automatic), Some(ReadHeld::Waiting));
    assert_eq!(held(ByHand), Some(ReadHeld::Waiting));
    assert!(account_reads_waiting() && !account_reads_off());
    note_account_reads_answer("another-device", Instant::now(), Some(true));
    assert_eq!(held(ByHand), Some(ReadHeld::Waiting));

    // A server that never states the field, and none did before.
    answer(None);
    assert_eq!(held(Automatic), None);

    let before_off = Instant::now();
    answer(Some(false));
    for step in ["answered", "failed fetch", "absent field", "restart"] {
        match step {
            "absent field" => answer(None),
            "restart" => forget_memory_for_restart(),
            // A failed fetch brings no answer at all.
            _ => {}
        }
        assert_eq!(held(Automatic), Some(ReadHeld::Off), "{step}");
        assert_eq!(held(ByHand), Some(ReadHeld::Off), "{step}");
    }
    answer(Some(false));
    note_account_reads_answer(DEVICE, before_off, Some(true));
    assert_eq!(held(ByHand), Some(ReadHeld::Off), "an older answer");

    account_reads_connection_changed(false).expect("sign out");
    disconnect(&support);
    account_reads_connection_changed(false).expect("signed out");
    assert_eq!(held(Automatic), Some(ReadHeld::Off), "signed out");
    connect(&support, DEVICE);
    answer(None);
    assert_eq!(held(Automatic), Some(ReadHeld::Off), "connected again");
    answer(Some(true));
    assert_eq!(held(Automatic), None);

    // An "on" ends with its connection; the next one waits for its own.
    account_reads_connection_changed(false).expect("sign out");
    connect(&support, "next-device");
    assert_eq!(held(ByHand), Some(ReadHeld::Waiting));

    // Forgetting this Mac drops an "off" too.
    connect(&support, DEVICE);
    answer(Some(false));
    disconnect(&support);
    account_reads_connection_changed(true).expect("forget");
    assert_eq!(held(Automatic), None);
}

/// [behaviour] An "off" that cannot be saved still counts, and an unusable
/// file never lets reads run.
#[test]
fn an_unsaved_off_counts_and_an_unusable_answer_waits() {
    if !crate::test_isolation::run_here() {
        return;
    }
    let scratch = crate::test_scratch::ScratchDir::new("account-reads-unsaved");
    let (support, _guard) = support_dir(&scratch);
    connect(&support, DEVICE);
    let file = support.join("account-reads.json");
    fs::create_dir(&file).expect("a directory in the file's place");
    answer(Some(false));
    assert_eq!(held(AccountRead::ByHand), Some(ReadHeld::Off));
    answer(None);
    assert_eq!(held(AccountRead::ByHand), Some(ReadHeld::Off));
    forget_memory_for_restart();
    assert_eq!(held(AccountRead::ByHand), Some(ReadHeld::Waiting));
    fs::remove_dir(&file).unwrap();
    fs::write(&file, "{").unwrap();
    assert_eq!(held(AccountRead::ByHand), Some(ReadHeld::Waiting));
}

/// [behaviour] Pausing Codex stops its automatic reads; a refresh by hand
/// still reads, and Claude is not affected.
#[test]
fn a_paused_app_is_read_only_by_hand() {
    if !crate::test_isolation::run_here() {
        return;
    }
    let (root, _home, _guards) = synthetic_default_codex_install("account-reads-paused");
    let support = root.join("support");
    connect(&support, DEVICE);
    answer(Some(true));
    crate::snapshot_sync::disable_snapshot_source(&support, SnapshotSource::Codex).expect("pause");
    assert_eq!(held(AccountRead::Automatic), Some(ReadHeld::Paused));
    assert_eq!(
        account_read_held(SnapshotSource::ClaudeCode, AccountRead::Automatic),
        None
    );
    let before = codex_app_server_runs();
    assert_eq!(
        codex_saved_quota::scheduled_round_now(current_unix_seconds()),
        0
    );
    assert_eq!(codex_app_server_runs(), before);
    assert_eq!(refresh_codex_quota_now().read, 1);
    assert!(codex_app_server_runs() > before);
    let _ = fs::remove_dir_all(root);
}

/// The account, workspace and home a session count is placed by.
type Placement = Vec<(PathBuf, String, String)>;

fn codex_collection() -> (AgentStatusCollection, Placement) {
    let collection = collect_agent_status_collection(
        &SourceKind::Codex,
        crate::current_rfc3339_timestamp(),
        crate::current_rfc3339_timestamp(),
    );
    let placement = collection
        .codex_home_bindings
        .iter()
        .map(|binding| {
            (
                binding.home.clone(),
                binding.account_identifier_hash.clone(),
                binding.workspace_identifier_hash.clone(),
            )
        })
        .collect();
    (collection, placement)
}

fn has_limits(snapshot: &AgentStatusSnapshot) -> bool {
    snapshot
        .quota_windows
        .iter()
        .any(|window| window.used_percent.is_some())
        || !snapshot.credit_balances.is_empty()
}

/// [behaviour] Off: no Codex read by schedule or by hand, no limits in any
/// status, the same account, workspace and home binding (so sessions count
/// where they did), and a sign-in still reads. On again: all as before.
#[test]
fn codex_off_reads_nothing_hides_limits_and_keeps_the_account() {
    if !crate::test_isolation::run_here() {
        return;
    }
    let (root, home, _guards) = synthetic_default_codex_install("account-reads-off");
    connect(&root.join("support"), DEVICE);
    answer(Some(true));
    assert_eq!(refresh_codex_quota_now().read, 1);
    let (on, placed) = codex_collection();
    assert!(on.snapshots.iter().any(has_limits));
    assert_eq!(placed.len(), 1);

    answer(Some(false));
    // A status from before the change loses its limits at every way out.
    let withheld = crate::agent_status::without_withheld_limits(on.snapshots[0].clone());
    assert!(!has_limits(&withheld));
    assert_eq!(withheld.account, on.snapshots[0].account);
    assert!(
        !crate::snapshot_sync::backend_agent_status_rows(&on.snapshots)
            .iter()
            .any(has_limits)
    );

    let before = codex_app_server_runs();
    let (off, still_placed) = codex_collection();
    assert_eq!(still_placed, placed);
    assert!(!off.snapshots.iter().any(has_limits));
    assert!(!has_limits(&off.source_health_snapshot));
    let account = |collection: &AgentStatusCollection| {
        let account = collection.snapshots[0].account.clone().expect("account");
        (
            account.account_identifier_hash,
            account.organization_identifier_hash,
            account.login_state,
        )
    };
    assert_eq!(account(&off), account(&on));
    assert!(off.snapshots[0]
        .diagnostics
        .iter()
        .all(|diagnostic| diagnostic.severity == AgentDiagnosticSeverity::Info));
    assert_eq!(
        codex_saved_quota::scheduled_round_now(current_unix_seconds() + 24 * 60 * 60),
        0
    );
    let refresh = refresh_codex_quota_now();
    assert_eq!((refresh.read, refresh.rate_limited), (0, 0));
    assert_eq!(codex_app_server_runs(), before);

    // The read that finishes a sign-in runs.
    let _ = collect_codex_usage_for_home(
        &home,
        CodexHomeTrust::ProviderDefault,
        CodexQuotaRead::Provider,
    )
    .expect("sign-in read");
    assert_eq!(codex_app_server_runs(), before + 1);
    assert!(!codex_collection().0.snapshots.iter().any(has_limits));

    answer(Some(true));
    let (again, placed_again) = codex_collection();
    assert_eq!(placed_again, placed);
    assert_eq!(account(&again), account(&on));
    assert!(again.snapshots.iter().any(has_limits));
    let _ = fs::remove_dir_all(root);
}

/// [behaviour] Off: no Claude request or renewal, no saved provider limits in
/// a status or an account list, and the login keeps its account.
#[test]
fn claude_off_reads_nothing_hides_limits_and_keeps_the_account() {
    if !crate::test_isolation::run_here() {
        return;
    }
    let fixture = ClaudeBindingFixture::new("account-reads-off");
    fixture.sign_in(MAX_20X);
    let slot_id = fixture.register();
    connect(&fixture.root.join("support"), DEVICE);
    answer(Some(true));
    let on = fixture.collect();
    assert!(on.iter().any(has_limits));
    assert!(fixture.slot(&slot_id).collection.quota_snapshot.is_some());

    answer(Some(false));
    // Before the next pass, from the saved state of the last one.
    assert!(fixture.slot(&slot_id).collection.quota_snapshot.is_none());
    let calls = CLAUDE_OAUTH_PROVIDER_CALLS.load(std::sync::atomic::Ordering::SeqCst);
    fixture.clear_spawns();
    let off = fixture.collect();
    assert!(!off.iter().any(has_limits));
    let slot = fixture.slot(&slot_id).collection;
    assert_eq!(
        slot.state,
        ClaudeConfigSlotCollectionStateV1::CollectionPaused
    );
    assert!(slot.quota_snapshot.is_none() && !slot.has_account_windows);
    assert_eq!(
        slot.account_identifier_hash
            .zip(slot.organization_identifier_hash),
        Some(ClaudeBindingFixture::hashes(MAX_20X))
    );
    assert_eq!(
        CLAUDE_OAUTH_PROVIDER_CALLS.load(std::sync::atomic::Ordering::SeqCst),
        calls
    );
    assert!(fixture.slot_spawns().is_empty());

    answer(Some(true));
    let again = fixture.collect();
    let bindings =
        |rows: &[AgentStatusSnapshot]| rows.iter().map(snapshot_binding).collect::<Vec<_>>();
    assert_eq!(bindings(&again), bindings(&on));
    assert!(again.iter().any(has_limits));
}
