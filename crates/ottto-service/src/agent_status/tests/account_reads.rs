//! The account reads setting: which reads may start in each state, what a
//! status still shows while it is off, and that turning it off and on again
//! leaves accounts and home bindings as they were.
use super::super::account_reads::{
    account_read_held, account_reads_connection_changed, account_reads_off,
    account_reads_unanswered, forget_memory_for_restart, note_account_reads_answer, AccountRead,
    ReadHeld,
};
use super::*;
use crate::claude_refresher::{ConsentGate, SettingsConsentGate};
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
    note_account_reads_answer(DEVICE, Instant::now(), enabled, None);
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
    assert!(account_reads_unanswered() && !account_reads_off());
    note_account_reads_answer("another-device", Instant::now(), Some(true), None);
    assert_eq!(held(ByHand), Some(ReadHeld::Waiting));

    // A server that never states the field, and none did before.
    answer(None);
    assert_eq!(held(Automatic), None);
    assert!(!account_reads_unanswered());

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
    note_account_reads_answer(DEVICE, before_off, Some(true), None);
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

    // An earlier connection's "off" holds, and the new one asks for its own.
    connect(&support, DEVICE);
    answer(Some(false));
    account_reads_connection_changed(false).expect("sign out");
    connect(&support, "next-device");
    assert_eq!(held(ByHand), Some(ReadHeld::Off));
    assert!(account_reads_unanswered());
    note_account_reads_answer("next-device", Instant::now(), None, None);
    assert_eq!(held(ByHand), None);

    // Forgetting this Mac drops an "off" too.
    connect(&support, DEVICE);
    answer(Some(false));
    disconnect(&support);
    account_reads_connection_changed(true).expect("forget");
    assert_eq!(held(Automatic), None);
}

/// [behaviour] An "off" that cannot be saved still counts, and a saved answer
/// that cannot be read may be one: only an explicit "on" ends it.
#[test]
fn an_unsaved_or_unreadable_answer_never_lets_reads_run() {
    if !crate::test_isolation::run_here() {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let scratch = crate::test_scratch::ScratchDir::new("account-reads-unsaved");
    let (support, _guard) = support_dir(&scratch);
    let file = support.join("account-reads.json");
    let by_hand = || held(AccountRead::ByHand);
    connect(&support, DEVICE);
    fs::create_dir(&file).expect("a directory in the file's place");
    answer(Some(false));
    assert_eq!(by_hand(), Some(ReadHeld::Off));
    forget_memory_for_restart();
    assert_eq!(by_hand(), Some(ReadHeld::Off));
    fs::remove_dir(&file).unwrap();

    fs::write(&file, "{").unwrap();
    for _ in 0..2 {
        assert_eq!(by_hand(), Some(ReadHeld::Off));
        answer(None);
        account_reads_connection_changed(false).expect("sign out");
    }
    answer(Some(true));
    assert_eq!(by_hand(), None);

    // The older "on" does not come back after a restart, although no file can
    // be created next to it.
    fs::set_permissions(&support, fs::Permissions::from_mode(0o500)).unwrap();
    answer(Some(false));
    forget_memory_for_restart();
    let after_restart = by_hand();
    fs::set_permissions(&support, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(after_restart, Some(ReadHeld::Off));
    answer(Some(true));
    assert_eq!(by_hand(), None);

    // An "off" that arrives while the registration cannot be read counts too.
    let device = support.join(ottto_core::account_store::DEVICE_FILE_NAME);
    let registration = fs::read(&device).unwrap();
    fs::write(&device, "{").unwrap();
    answer(Some(false));
    fs::write(&device, registration).unwrap();
    assert_eq!(by_hand(), Some(ReadHeld::Off));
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

/// [behaviour] A managed login without limits is not a connection that needs
/// attention while the setting withholds them; a signed-out one still is.
#[test]
fn a_codex_login_without_limits_needs_no_attention_while_reads_are_off() {
    let mut candidate = codex_candidate_for_test(
        "codex_slot_a",
        CodexAccountSlotOwnershipV1::Managed,
        "managed_user",
        "managed_workspace",
        1,
    );
    super::super::account_reads::mark_account_reads_off(&mut candidate.snapshot);
    candidate.snapshot.quota_windows.clear();
    candidate.status = codex_collection_status_from_snapshot(&candidate.snapshot);
    assert_eq!(
        candidate.status.state,
        CodexAccountSlotCollectionStateV1::ProviderUnavailable
    );
    let health = |candidate: &CodexSlotCandidate| {
        codex_source_health_snapshot(
            std::slice::from_ref(candidate),
            "2026-08-23T00:00:00Z",
            "2026-08-23T00:15:00Z",
        )
    };
    let attention = |candidate: &CodexSlotCandidate| {
        codex_source_health_codes(&health(candidate))
            .iter()
            .any(|code| code.starts_with("codex_registered_slot_needs_attention"))
    };
    let mut signed_out = codex_candidate_for_test(
        "codex_slot_b",
        CodexAccountSlotOwnershipV1::Managed,
        "managed_user",
        "managed_workspace",
        1,
    );
    signed_out.status.state = CodexAccountSlotCollectionStateV1::NeedsLogin;
    assert!(!attention(&candidate));
    assert!(attention(&signed_out));
    // It stands in for a default login that is missing, like a login with
    // limits does.
    assert_eq!(health(&candidate).status, AgentStatusState::Available);

    // Another account signed in there still needs attention.
    candidate.slot.registered_binding = Some(("other".to_string(), "other".to_string()));
    candidate.binding = enforce_codex_registered_binding(
        &candidate.slot,
        &mut candidate.snapshot,
        &mut candidate.status,
    );
    assert!(attention(&candidate));
}

/// [regress] A percentage in the detected uses outlived the status it came
/// from; Claude's "no weekly limit" and a Codex list read before the change
/// still said something about the limits.
#[test]
fn off_clears_every_copy_of_a_provider_limit() {
    if !crate::test_isolation::run_here() {
        return;
    }
    let scratch = crate::test_scratch::ScratchDir::new("account-reads-copies");
    let (support, _guard) = support_dir(&scratch);
    connect(&support, DEVICE);
    answer(Some(false));
    let daemon = daemon_with_health(codex_no_limits());
    let mut health = daemon.status(TOKEN).expect("status").sources.remove(0);
    health.detected_uses = vec![serde_json::from_value(serde_json::json!({
        "gateway_provider": "openai",
        "subscription_product": "pro",
        "last_seen_at": "2026-08-23T00:00:00Z",
        "quota_window_state": "ok",
        "quota_used_percent": 44,
        "quota_resets_at": "2026-08-24T00:00:00Z",
    }))
    .expect("detected use")];
    crate::source_health::withhold_limits(&mut health);
    let detected = &health.detected_uses[0];
    assert_eq!(
        (detected.quota_used_percent, &detected.quota_resets_at),
        (None, &None)
    );
    assert_eq!(detected.subscription_product.as_deref(), Some("pro"));

    let mut claude = codex_no_limits();
    claude.source = SourceKind::ClaudeCode;
    claude.capabilities = vec![unsupported_capability(
        CLAUDE_ACCOUNT_WEEKLY_NOT_OFFERED_CAPABILITY,
        "synthetic",
    )];
    let claude = withheld_limits_filter()(claude);
    assert!(claude.capabilities.is_empty());

    // A kept status that had no limits to lose says why it has none.
    let bare = withheld_limits_filter()(codex_no_limits());
    assert!(bare
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == "account_reads_off"));

    let mut list = empty_codex_accounts_status();
    list.default_slot.collection.quota_snapshot = Some(CodexAccountSlotQuotaSnapshotV1 {
        captured_at: "2026-08-23T00:00:00Z".to_string(),
        quota_windows: Vec::new(),
        credit_balances: Vec::new(),
    });
    assert!(without_withheld_codex_limits(list.clone())
        .default_slot
        .collection
        .quota_snapshot
        .is_none());
    answer(Some(true));
    assert_eq!(without_withheld_codex_limits(list.clone()), list);
}

fn codex_no_limits() -> AgentStatusSnapshot {
    codex_candidate_for_test(
        "default",
        CodexAccountSlotOwnershipV1::Default,
        "user",
        "workspace",
        1,
    )
    .snapshot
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

const TOKEN: &str = "synthetic-control-token-0123456789abcdef";

fn daemon_with_health(snapshot: AgentStatusSnapshot) -> crate::LocalDaemon {
    let daemon = crate::LocalDaemon::new(
        ottto_protocol::MachineIdentity {
            machine_id: "machine_test".to_string(),
            installation_id: "install_test".to_string(),
            display_name: "Test Mac".to_string(),
            hostname: "test-mac.local".to_string(),
            os: ottto_protocol::OperatingSystem::Macos,
            arch: "arm64".to_string(),
            local_platform_version: "0.1.0".to_string(),
            hardware_uuid: None,
            account_scope: None,
        },
        crate::ControlToken::new(TOKEN).expect("control token"),
        "2026-05-05T09:10:00Z",
    );
    daemon.record_agent_status_health(snapshot).expect("health");
    daemon
}

fn status_health_has_limits(daemon: &crate::LocalDaemon) -> bool {
    daemon
        .status(TOKEN)
        .expect("status")
        .sources
        .iter()
        .filter_map(|health| health.agent_status.as_ref())
        .any(has_limits)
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
    let daemon = daemon_with_health(on.source_health_snapshot.clone());
    assert!(status_health_has_limits(&daemon));

    answer(Some(false));
    // A status from before the change loses its limits at every way out.
    let withheld = withheld_limits_filter()(on.snapshots[0].clone());
    assert!(!has_limits(&withheld));
    assert_eq!(withheld.account, on.snapshots[0].account);
    // One body has one answer, also when the setting changes in between.
    answer(Some(true));
    let filter = withheld_limits_filter();
    let first = filter(on.snapshots[0].clone());
    answer(Some(false));
    assert_eq!(filter(on.snapshots[0].clone()), first);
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

    assert!(!status_health_has_limits(&daemon), "a copy from before");

    // A sign-in that nobody has open does not read.
    let closed = CodexQuotaRead::SignIn {
        operation_id: "codex_setup_0123456789abcdef0123456789abcdef",
        slot_id: "default",
    };
    assert!(collect_codex_usage_for_home(&home, CodexHomeTrust::Managed, closed).is_err());
    assert_eq!(codex_app_server_runs(), before);

    answer(Some(true));
    // Turned off after the read was admitted: nothing starts, and the held
    // read leaves the saved one as it was.
    assert!(codex_saved_quota::read_provider_and_save(
        &home,
        CodexHomeTrust::ProviderDefault,
        |_, _| true,
        &|| false,
    )
    .is_none());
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
    let owner = |token| claude_token_owner::proven_owner(&slot_id, token, true);
    assert!(owner("synthetic-token-one").is_some());
    // The last step before a `claude` run that renews a login.
    ottto_core::FileClaudeConfigSlotSettingsStore::default()
        .set_upkeep_consent(1, true)
        .expect("consent");
    let renewal_starts = || {
        SettingsConsentGate
            .spawn_if_consented(&mut || std::process::Command::new("/usr/bin/true").spawn())
            .is_some_and(|child| child.expect("spawn").wait().is_ok())
    };
    assert!(renewal_starts());

    answer(Some(false));
    assert!(owner("synthetic-token-two").is_none());
    assert!(!renewal_starts());
    // Before the next pass, from the saved state of the last one.
    assert!(fixture.slot(&slot_id).collection.quota_snapshot.is_none());
    let calls = CLAUDE_OAUTH_PROVIDER_CALLS.load(std::sync::atomic::Ordering::SeqCst);
    fixture.clear_spawns();
    let off = fixture.collect();
    assert!(!off.iter().any(has_limits));
    let says_why = |row: &AgentStatusSnapshot| {
        row.diagnostics
            .iter()
            .any(|d| d.code == "account_reads_off")
    };
    assert!(crate::snapshot_sync::backend_agent_status_rows(&off)
        .iter()
        .all(says_why));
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

    // With reads on, pausing Claude Code stops the renewal; pausing Codex not.
    let pause = |source| {
        crate::snapshot_sync::disable_snapshot_source(&fixture.root.join("support"), source)
            .expect("pause");
    };
    pause(SnapshotSource::Codex);
    assert!(renewal_starts());
    pause(SnapshotSource::ClaudeCode);
    assert!(!renewal_starts());
}

/// [regress] A person's refresh that was stopped right before its request
/// counted as answered, so it was not read when the setting came back on.
#[test]
fn a_claude_refresh_stopped_at_its_request_is_no_attempt() {
    if !crate::test_isolation::run_here() {
        return;
    }
    let fixture = ClaudeBindingFixture::new("account-reads-refresh");
    connect(&fixture.root.join("support"), DEVICE);
    answer(Some(true));
    let calls = || CLAUDE_OAUTH_PROVIDER_CALLS.load(std::sync::atomic::Ordering::SeqCst);
    let before = calls();
    crate::agent_status::request_claude_explicit_refresh();
    static STOPPED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    *CLAUDE_OAUTH_BEFORE_SEND_HOOK.lock().unwrap() = Some(|| {
        STOPPED.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(!claude_explicit_refresh_attempts().is_empty());
        answer(Some(false));
    });
    // An account without a stored reading, so nothing but the refresh decides.
    let (account, organization) = ClaudeBindingFixture::hashes(("account-new", "org-new"));
    let outcome = collect_claude_oauth_usage_with_credential(
        &account,
        &organization,
        Some("fixture-access".to_string()),
        Some(binding_test_time(60)),
        &ClaudeOAuthUsageCaller::Default,
        current_unix_seconds,
    );
    assert!(outcome.result.is_err());
    *CLAUDE_OAUTH_BEFORE_SEND_HOOK.lock().unwrap() = None;
    assert!(STOPPED.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(calls(), before);
    assert!(claude_explicit_refresh_attempts().is_empty());
}

/// [regress] Off kept an earlier provider reading of the default login and
/// showed it again as a stale row. Only the status line's limits stay.
#[test]
fn claude_default_login_keeps_only_status_line_limits_while_off() {
    if !crate::test_isolation::run_here() {
        return;
    }
    let fixture = ClaudeBindingFixture::new("account-reads-default");
    let home = fixture.root.join("home");
    let support = fixture.root.join("support");
    fs::create_dir_all(home.join(".claude")).unwrap();
    sign_in_slot_dir(&home.join(".claude"), MAX_20X);
    fs::rename(home.join(".claude/.claude.json"), home.join(".claude.json")).unwrap();
    connect(&support, DEVICE);
    answer(Some(true));
    assert!(fixture.collect().iter().any(has_limits));

    answer(Some(false));
    let off = fixture.collect();
    assert!(!off.iter().any(has_limits), "{off:?}");
    assert!(!off
        .iter()
        .flat_map(|row| &row.diagnostics)
        .any(|diagnostic| diagnostic.code == "claude_oauth_usage_unavailable"));

    let now = current_unix_seconds();
    let (account, organization) = ClaudeBindingFixture::hashes(MAX_20X);
    let save_status_line = |organization: Option<String>, seconds_ago: u64| {
        write_claude_statusline_cache(
            &support,
            &ClaudeStatusLineRateLimitCache {
                schema_version: CLAUDE_STATUSLINE_RATE_LIMIT_CACHE_SCHEMA_VERSION,
                observed_under_account_identifier_hash: account.clone(),
                observed_under_organization_identifier_hash: organization,
                observed_under_account_method: "config_dir".to_string(),
                observed_at_epoch_seconds: now - seconds_ago,
                windows: vec![ClaudeStatusLineRateLimitWindow {
                    name: "seven_day".to_string(),
                    used_percent: 44,
                    resets_at_epoch_seconds: now + 7 * 24 * 60 * 60,
                }],
            },
        )
        .expect("write status line cache");
    };
    // An older window of the status line is no reason to repair the login.
    save_status_line(Some(organization), 16 * 60);
    let stale = collect_agent_status_collection(
        &SourceKind::ClaudeCode,
        crate::current_rfc3339_timestamp(),
        crate::current_rfc3339_timestamp(),
    );
    assert!(stale
        .source_health_snapshot
        .quota_windows
        .iter()
        .any(|window| window.organization_identifier_hash.is_some()));
    assert!(!stale
        .source_health_snapshot
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code.contains("needs_attention")));

    save_status_line(None, 0);
    let shown: Vec<_> = crate::snapshot_sync::backend_agent_status_rows(&fixture.collect())
        .iter()
        .flat_map(|row| &row.quota_windows)
        .filter_map(|window| window.used_percent)
        .collect();
    assert_eq!(shown, [44]);
}

/// [behaviour] A Claude setup finishes without limits only when this check
/// read the login itself; a check stopped earlier may repeat older hashes.
#[test]
fn a_claude_login_counts_as_checked_only_when_this_check_read_it() {
    if !crate::test_isolation::run_here() {
        return;
    }
    let fixture = ClaudeBindingFixture::new("account-reads-setup");
    fixture.sign_in(MAX_20X);
    let slot_id = fixture.register();
    let support = fixture.root.join("support");
    connect(&support, DEVICE);
    answer(Some(false));
    let check = |at: &str| {
        collect_registered_claude_slot_status(&slot_id, at.to_string(), binding_test_time(15))
    };
    let (first, second) = (binding_test_time(0), binding_test_time(1));
    assert_eq!(claude_slot_observed_at(&slot_id).unwrap(), None);
    let checked = check(&first);
    assert!(
        claude_login_checked_without_limits(&checked, None),
        "{checked:?}"
    );
    // A later check that read nothing hands the kept status back, also when it
    // runs in the same second.
    let kept = claude_slot_observed_at(&slot_id).unwrap();
    assert_eq!(kept.as_ref(), Some(&first));
    assert!(!claude_login_checked_without_limits(
        &checked,
        kept.as_deref()
    ));
    assert!(claude_login_checked_without_limits(
        &check(&second),
        kept.as_deref()
    ));

    fs::write(support.join(CLAUDE_OAUTH_USAGE_NETWORK_DISABLED_FILE), "").unwrap();
    let stopped = check(&binding_test_time(2));
    assert_eq!(
        stopped.state,
        ClaudeConfigSlotCollectionStateV1::CollectionPaused
    );
    assert!(!claude_login_checked_without_limits(
        &stopped,
        Some(&second)
    ));
    // Unreadable is not "none kept".
    fs::write(claude_slot_collection_state_path(), "{").unwrap();
    assert!(claude_slot_observed_at(&slot_id).is_err());
}
