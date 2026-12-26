//! Local setup and sign-in checks.
use super::*;
use crate::claude_spawn_gate::test_support::FakeClaudeEnv;

fn verify_env(label: &str) -> FakeClaudeEnv {
    // Managed settings require a HOME without symlinked ancestors.
    let tmp = fs::canonicalize(std::env::temp_dir()).unwrap();
    let _tmp = EnvVarGuard::set_path("TMPDIR", &tmp);
    FakeClaudeEnv::new(label)
}

fn registered_daemon(fake: &FakeClaudeEnv) -> (LocalDaemon, EnvVarGuard) {
    let secrets = fake.root.join("secrets");
    fs::create_dir_all(&secrets).unwrap();
    let guard = EnvVarGuard::set_path(OTTTO_SECRET_FALLBACK_DIR_ENV, &secrets);
    FileDeviceStore::default()
        .save(&relogin_device("device_test", &["claude_code", "pi"]))
        .unwrap();
    KeychainSecretStore::new(OTTTO_RELAY_DEVICE_SECRET_ACCOUNT)
        .save("device_secret_test")
        .unwrap();
    KeychainSecretStore::new(OTTTO_SETUP_RUN_TOKEN_ACCOUNT)
        .save("setup_test")
        .unwrap();
    let mut connection = refresh_binding("verify", "2030-01-01T00:00:00Z");
    connection.api_base_url = "http://127.0.0.1:1".into();
    FileConnectionStore::default().save(&connection).unwrap();
    (
        daemon()
            .with_account(connected_account())
            .with_connection(Some(connection)),
        guard,
    )
}

fn check(daemon: &LocalDaemon, source: SourceKind, repair: bool) -> SourceVerificationResult {
    let response = handle_request(
        daemon,
        cli_request("verify", LocalControlCommand::Verify { source, repair }),
    );
    assert!(response.ok, "{response:?}");
    serde_json::from_value(response.payload.unwrap()).unwrap()
}

fn assert_ready(result: SourceVerificationResult) {
    assert_eq!(result.message.code, "setup_ready", "{result:?}");
    assert_eq!(result.status, SourceVerificationStatus::Warning);
    assert_eq!(result.records_seen, 0);
    assert!(!result.verified);
    assert!(result.route_results.is_empty());
    assert_eq!(
        result.check,
        Some(SourceVerificationCheck {
            method: Some(SourceVerificationMethod::ConfigurationCheck),
            scope: SourceVerificationScope::Configuration
        })
    );
}

#[test]
#[serial]
fn verify_repair_and_queued_checks_never_start_claude_or_pi() {
    let _lock = lock_backend_test_env();
    let fake = verify_env("verify");
    let (daemon, _secrets) = registered_daemon(&fake);
    let home = fake.root.join("home");
    let bin = fake.root.join("bin");
    let pi_log = fake.root.join("pi-spawns.log");
    crate::test_scratch::write_executable(
        &bin.join("pi"),
        format!(
            "#!/bin/sh\n[ \"$1\" = --version ] || echo started >> '{}'\n",
            pi_log.display()
        )
        .as_bytes(),
        0o755,
    );
    let _path = EnvVarGuard::set_os(
        "PATH",
        std::env::join_paths([bin.as_path(), Path::new("/usr/bin"), Path::new("/bin")]).unwrap(),
    );
    for name in ["claude", "pi"] {
        assert_eq!(
            crate::command_env::executable_path(name),
            Some(bin.join(name))
        );
    }
    fake.default_login_expires_in(time::Duration::hours(2));
    fs::write(
        home.join(".claude/settings.json"),
        r#"{"env":{"CLAUDE_CODE_USE_BEDROCK":"1"}}"#,
    )
    .unwrap();
    let pi = home.join(".pi/agent");
    let _pi = EnvVarGuard::set_path("PI_CODING_AGENT_DIR", &pi);
    fs::create_dir_all(&pi).unwrap();
    fs::write(
        pi.join("settings.json"),
        r#"{"defaultProvider":"google","defaultModel":"gemini-2.5-pro"}"#,
    )
    .unwrap();
    fs::write(
        pi.join("auth.json"),
        r#"{"google":{"type":"api_key","key":"fixture"}}"#,
    )
    .unwrap();
    for source in [SourceKind::ClaudeCode, SourceKind::Pi] {
        assert_ready(check(&daemon, source.clone(), true));
        assert_ready(check(&daemon, source, false));
    }
    let (base, requests) = held_setup_run_backend();
    let server = thread::spawn(move || {
        let next = |path: &str| {
            let request = requests.recv_timeout(Duration::from_secs(10)).unwrap();
            assert!(request.path.ends_with(path), "{}", request.path);
            request
        };
        for (action, path) in [
            (
                r#"{"action":{"id":"a","source":"claude_code","action_type":"verify_source"}}"#,
                "/actions/a/complete",
            ),
            (
                r#"{"action":{"id":"b","source":"pi","action_type":"verify_source"}}"#,
                "/actions/b/complete",
            ),
        ] {
            next("/heartbeat").answer(200, "{}");
            next("/next-action").answer(200, action);
            let completion = next(path);
            let body: serde_json::Value =
                serde_json::from_str(http_request_body(&completion.request)).unwrap();
            assert_eq!(
                body,
                json!({"status":"cancelled","message":"setup_test_removed","result":{"reason":"setup_test_removed"}})
            );
            completion.answer(
                200,
                r#"{"run":{"id":"verify","status":"complete","machine_id":"machine_test"}}"#,
            );
        }
        next("/heartbeat").answer(200, "{}");
        next("/next-action").answer(200, r#"{"action":null}"#);
    });
    let mut credentials = SetupRunCredentials {
        connection: daemon.connection_for_authorized_client().unwrap().unwrap(),
        setup_run_token: "setup_test".into(),
    };
    credentials.connection.api_base_url = base.clone();
    let jobs = process_setup_actions(&daemon, &base, &mut credentials, &test_machine()).unwrap();
    server.join().unwrap();
    assert_eq!(jobs.len(), 2);
    assert!(jobs
        .iter()
        .all(|job| job.status == "cancelled" && job.verification.is_none()));
    fs::write(
        pi.join("settings.json"),
        r#"{"defaultProvider":"anthropic","defaultModel":"claude-sonnet-4-5"}"#,
    )
    .unwrap();
    assert_ready(check(&daemon, SourceKind::Pi, false));
    assert!(fake.spawns().is_empty());
    assert!(!pi_log.exists());
    assert!(!pi.join("sessions").exists());
}

#[test]
#[serial]
fn paused_repair_leaves_config_and_health_untouched() {
    let _lock = lock_backend_test_env();
    let fake = verify_env("verify-paused");
    let (daemon, _secrets) = registered_daemon(&fake);
    crate::snapshot_sync::disable_snapshot_source(
        &fake.root.join("support"),
        crate::snapshots::SnapshotSource::ClaudeCode,
    )
    .unwrap();
    let events = daemon.state().unwrap().local_health_events.clone();
    let result = check(&daemon, SourceKind::ClaudeCode, true);
    assert_eq!(daemon.state().unwrap().local_health_events, events);
    assert_eq!(result.message.code, "source_paused");
    assert_eq!(result.status, SourceVerificationStatus::Warning);
    assert!(!fake.root.join("home/.claude/settings.json").exists());
    assert!(daemon.state().unwrap().command_ledger.is_empty());
    assert!(daemon.state().unwrap().sources.is_empty());
}

#[test]
#[serial]
fn connected_offline_check_requires_the_app_grant() {
    let _lock = lock_backend_test_env();
    let fake = verify_env("verify-offline");
    let (daemon, _secrets) = registered_daemon(&fake);
    fs::create_dir_all(fake.root.join("home/.claude")).unwrap();
    KeychainSecretStore::new(OTTTO_SETUP_RUN_TOKEN_ACCOUNT)
        .delete()
        .unwrap();
    crate::test_scratch::write_executable(&fake.root.join("bin/pi"), b"#!/bin/sh\nexit 1\n", 0o755);
    assert_ready(check(&daemon, SourceKind::ClaudeCode, true));
    assert_ready(check(&daemon, SourceKind::Pi, false));
    daemon.state().unwrap().account.state = LocalAccountState::ClaimPending;
    let pending = check(&daemon, SourceKind::Pi, false);
    assert_eq!(pending.message.code, "claim_pending");
    assert_eq!(
        pending.status,
        SourceVerificationStatus::AccountNotConnected
    );
    daemon.state().unwrap().account.state = LocalAccountState::Connected;
    FileDeviceStore::default()
        .save(&relogin_device("device_test", &["codex"]))
        .unwrap();
    for source in [SourceKind::ClaudeCode, SourceKind::Pi] {
        let result = check(&daemon, source, false);
        assert_eq!(result.message.code, "relay_device_not_provisioned");
        assert_eq!(
            result.check.unwrap().scope,
            SourceVerificationScope::NotEstablished
        );
    }
}

#[test]
#[serial]
fn an_unreadable_refresh_reply_is_not_a_failed_check_and_a_pause_during_it_wins() {
    let _lock = lock_backend_test_env();
    let fake = verify_env("verify-held-refresh");
    let (mut daemon, _secrets) = registered_daemon(&fake);
    KeychainSecretStore::new(OTTTO_SETUP_RUN_TOKEN_ACCOUNT)
        .delete()
        .unwrap();
    crate::test_scratch::write_executable(&fake.root.join("bin/pi"), b"#!/bin/sh\nexit 1\n", 0o755);
    let support = fake.root.join("support");
    for (source, pause, code) in [
        (SourceKind::ClaudeCode, true, "source_paused"),
        (SourceKind::Pi, false, "setup_ready"),
    ] {
        let (base, requests) = held_setup_run_backend();
        let mut connection = refresh_binding("verify", "2030-01-01T00:00:00Z");
        connection.api_base_url = base;
        daemon = daemon.with_connection(Some(connection));
        let support = support.clone();
        let server = thread::spawn(move || {
            let request = requests.recv_timeout(Duration::from_secs(10)).unwrap();
            assert!(request.path.ends_with("/refresh"), "{}", request.path);
            if pause {
                crate::snapshot_sync::disable_snapshot_source(
                    &support,
                    crate::snapshots::SnapshotSource::ClaudeCode,
                )
                .unwrap();
            }
            request.answer(200, "<html>Network sign-in</html>");
        });
        let result = verify_source(
            &daemon,
            &RequestAuthorization::DaemonInternal,
            source,
            false,
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(result.message.code, code);
        assert_eq!(daemon.state().unwrap().sources.is_empty(), pause);
    }
}

#[test]
#[serial]
fn claude_sign_in_takes_priority_over_drift_unless_another_login_works() {
    let _lock = lock_backend_test_env();
    let fake = verify_env("verify-login");
    let (daemon, _secrets) = registered_daemon(&fake);
    let account = fake.default_account("fixture");
    let now = time::OffsetDateTime::now_utc();
    let ms = |at: time::OffsetDateTime| at.unix_timestamp() * 1_000;
    let cases = [
        (
            "past_absolute_deadline",
            serde_json::json!({
                "accessToken": "fixture-access",
                "refreshToken": "fixture-refresh",
                "expiresAt": ms(now - time::Duration::hours(3)),
                "refreshTokenExpiresAt": ms(now - time::Duration::hours(1)),
                "scopes": ["user:inference"],
            }),
        ),
        (
            "no_refresh_token",
            serde_json::json!({
                "accessToken": "fixture-access",
                "expiresAt": ms(now + time::Duration::hours(2)),
                "scopes": ["user:inference"],
            }),
        ),
        (
            "signed_out_by_cli",
            serde_json::json!({"accessToken": "", "refreshToken": "", "expiresAt": 0}),
        ),
    ];
    for (name, oauth) in cases {
        fake.write_default_login(oauth);
        let result = check(&daemon, SourceKind::ClaudeCode, false);
        assert_eq!(
            result.status,
            SourceVerificationStatus::ReconnectRequired,
            "{name}"
        );
        assert_eq!(result.message.code, CLAUDE_OAUTH_REAUTH_REQUIRED_CODE);
        assert!(result.route_results.is_empty());
    }
    fake.default_login_expires_in(-time::Duration::hours(1));
    assert_ready(check(&daemon, SourceKind::ClaudeCode, true));
    let login = crate::agent_status::read_claude_live_login_for_slot(
        &ottto_core::ClaudeConfigDirSlot::Default,
    );
    let expiry = login.metadata.unwrap().access_expires_at.unwrap();
    fs::write(fake.root.join("support/claude-login-refresh-state.json"), json!({"failed":{"default":{
        "access_expires_at":expiry,"failed_at":"2026-05-05T10:00:00Z","outcome":"expiry_unchanged","retry_allowed":false
    }}}).to_string()).unwrap();
    assert_eq!(
        check(&daemon, SourceKind::ClaudeCode, false).message.code,
        CLAUDE_OAUTH_REAUTH_REQUIRED_CODE
    );
    fake.write_default_login(json!({"accessToken":"","refreshToken":"","expiresAt":0}));
    {
        let _bedrock = EnvVarGuard::set_str("CLAUDE_CODE_USE_BEDROCK", "1");
        assert_ready(check(&daemon, SourceKind::ClaudeCode, false));
    }
    let accounts = FileClaudeConfigSlotSettingsStore::default()
        .register_path(1, fake.root.join("work").display().to_string())
        .unwrap();
    let slot = &accounts.external_slots[0].slot_id;
    for (access_expires_at, code) in [
        ("2020-01-01T00:00:00Z", CLAUDE_OAUTH_REAUTH_REQUIRED_CODE),
        ("2099-01-01T00:00:00Z", "setup_ready"),
    ] {
        fs::write(
            fake.root.join("support").join("claude-config-slot-collection-state.json"),
            json!({"schema_version":1,"slots":{slot:{"state":"fresh","access_expires_at":access_expires_at}}})
                .to_string(),
        )
        .unwrap();
        assert_eq!(
            check(&daemon, SourceKind::ClaudeCode, false).message.code,
            code,
            "{access_expires_at}"
        );
    }
    assert!(fake.spawns().is_empty());
    assert!(crate::provider_calls::test_lines(
        crate::provider_calls::CallKind::ClaudeSmokePrompt,
        &account
    )
    .is_empty());
}
