//! Connecting a Mac again after its earlier account or installation is gone.

use super::*;

/// A completed browser sign-in by another account. It plans no rotation: the
/// old device was disconnected on the server, so its credential is ignored.
pub(super) const OTHER_ACCOUNT_COMPLETION: &str = r#"{
    "setup_run_id":"setup-next","setup_run_token":"setup-token-next",
    "setup_run_token_expires_at":"2099-01-01T00:00:00Z","machine_id":"machine_test",
    "relay_device_credential_preparation":{
        "preparation_id":"preparation-next","capability":"device_credential_prepare_confirm_v1",
        "expires_at":"2099-01-01T00:00:00Z","credential_generation":1,
        "device":{"id":"device-next","machine_id":"machine_test","sources":["codex"]},
        "candidate_secret":"candidate-next","identity_continuity_capability":null,
        "credential_rotation_planned":false,"prior_device_id":null},
    "connected_at":"2026-05-05T09:20:00Z",
    "user":{"id":"user-next","email":"next@example.com","display_name":null},
    "organization":{"id":"org-next","name":"Next Org"},
    "backfill_policy":"from","backfill_cutoff_at":"2026-05-05T09:00:00Z"}"#;

pub(super) const OTHER_ACCOUNT_CONFIRMATION: &str = r#"{
    "preparation_id":"preparation-next","status":"confirmed",
    "confirmed_at":"2026-05-05T09:20:01Z","credential_generation":1,
    "device":{"id":"device-next","machine_id":"machine_test","sources":["codex"]},
    "identity_continuity_capability":null,"credential_rotation_performed":false,
    "rotated_prior_device_id":null}"#;

fn next_account_claim(expires_at: &str) -> PendingAuthClaim {
    PendingAuthClaim {
        claim_code: "claim-next".into(),
        claim_token: "claim-token-next".into(),
        nonce: "nonce-next-1234567890".into(),
        claim_url: "https://ottto.net/setup/claim?code=claim-next".into(),
        expires_at: expires_at.into(),
    }
}

fn active_credential() -> (Option<String>, Option<String>) {
    (
        FileDeviceStore::default()
            .load()
            .unwrap()
            .map(|device| device.device_id),
        KeychainSecretStore::new(OTTTO_RELAY_DEVICE_SECRET_ACCOUNT)
            .load()
            .ok(),
    )
}

fn retained_credential() -> (Option<String>, Option<String>) {
    (
        FileDeviceStore::new(default_prior_device_path())
            .load()
            .unwrap()
            .map(|device| device.device_id),
        KeychainSecretStore::new(OTTTO_PRIOR_RELAY_DEVICE_SECRET_ACCOUNT)
            .load()
            .ok(),
    )
}

fn old_credential() -> (Option<String>, Option<String>) {
    (
        Some("device-connected".into()),
        Some("connected-secret".into()),
    )
}

fn saved_start() -> (Option<String>, Option<String>) {
    let state = crate::backfill::load_backfill_state(&default_support_dir());
    (state.backfill_cutoff_at, state.backfill_cutoff_user_id)
}

fn next_start() -> (Option<String>, Option<String>) {
    (
        Some("2026-05-05T09:00:00Z".into()),
        Some("user-next".into()),
    )
}

fn next_credential() -> (Option<String>, Option<String>) {
    (Some("device-next".into()), Some("candidate-next".into()))
}

/// A record no upload pass can have written. A stop of running uploads
/// replaces it.
fn damage_upload_record() -> PathBuf {
    let path = default_support_dir().join("context_composition/v2/install-codex.json");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, b"{").unwrap();
    path
}

// Read `result` before joining the scripted server: a refused completion never
// sends the confirmation the server still waits for. Without HOME the sync
// that follows a connect cannot start.
#[test]
#[serial]
fn another_account_connects_after_the_old_one_was_disconnected() {
    let _lock = lock_backend_test_env();
    let (base, server) = scripted_json_backend(vec![
        (200, OTHER_ACCOUNT_COMPLETION),
        (200, OTHER_ACCOUNT_CONFIRMATION),
    ]);
    let (_root, _guards, _old, _) = connected_binding_fixture("connect-next", base.clone());
    let _api = EnvVarGuard::set_str("OTTTO_API_BASE_URL", &base);
    let _home = EnvVarGuard::remove("HOME");
    relogin_local_logout();
    assert_eq!(retained_credential(), old_credential());
    let daemon = daemon();
    let claim = next_account_claim("2099-01-01T00:00:00Z");
    daemon.begin_auth_with_claim(claim.clone()).unwrap();

    let result = complete_pending_auth_claim(&daemon, &test_machine(), claim);

    let connected = result.expect("the new account connects");
    assert_eq!(connected.account.user.unwrap().id, "user-next");
    let requests = server.join().unwrap();
    let sent: serde_json::Value = serde_json::from_str(http_request_body(&requests[0])).unwrap();
    assert_eq!(sent["relay_device_id"], "device-connected");
    assert_eq!(sent["prior_device_secret"], "connected-secret");
    assert!(requests[1].contains("/device-credential-preparations/preparation-next/confirm"));
    assert_eq!(active_credential(), next_credential());
    assert_eq!(retained_credential(), (None, None));
    assert_eq!(saved_start(), next_start());
}

/// The earlier account is gone but was never logged out here, so its binding
/// and credential are still the active ones and nobody is asked about it.
#[test]
#[serial]
fn another_account_replaces_a_binding_whose_account_is_gone() {
    let _lock = lock_backend_test_env();
    let (base, server) = scripted_json_backend(vec![
        (200, OTHER_ACCOUNT_COMPLETION),
        (200, OTHER_ACCOUNT_CONFIRMATION),
    ]);
    let (_root, _guards, daemon, _) = connected_binding_fixture("connect-gone", base.clone());
    let _api = EnvVarGuard::set_str("OTTTO_API_BASE_URL", &base);
    let _home = EnvVarGuard::remove("HOME");
    let claim = next_account_claim("2099-01-01T00:00:00Z");
    daemon.begin_auth_with_claim(claim.clone()).unwrap();
    daemon
        .mark_reattach_required(
            StableMessage {
                code: "reattach_required".into(),
                text: "synthetic".into(),
            },
            true,
        )
        .unwrap();
    let record = damage_upload_record();

    let result = complete_pending_auth_claim(&daemon, &test_machine(), claim);

    let connected = result.expect("the new account connects");
    assert_eq!(connected.account.user.unwrap().id, "user-next");
    server.join().unwrap();
    assert_eq!(active_credential(), next_credential());
    assert_eq!(saved_start(), next_start());
    assert!(
        fs::metadata(record).unwrap().len() > 1,
        "running uploads are stopped"
    );
}

#[test]
#[serial]
fn another_account_is_offered_the_switch_while_the_old_one_is_still_saved() {
    let _lock = lock_backend_test_env();
    let (base, server) = scripted_json_backend(vec![
        (200, OTHER_ACCOUNT_COMPLETION),
        (200, OTHER_ACCOUNT_CONFIRMATION),
    ]);
    let (_root, _guards, daemon, _) = connected_binding_fixture("connect-switch", base.clone());
    let _api = EnvVarGuard::set_str("OTTTO_API_BASE_URL", &base);
    let _home = EnvVarGuard::remove("HOME");

    let result = complete_pending_auth_claim(
        &daemon,
        &test_machine(),
        next_account_claim("2099-01-01T00:00:00Z"),
    );

    assert!(
        matches!(&result, Err(LocalApiError::AccountSwitchCandidate { new_user_email, .. })
            if new_user_email == "next@example.com"),
        "{result:?}"
    );
    // Nothing is replaced before the person agrees to the switch.
    assert_eq!(active_credential(), old_credential());
    let authority = FilePendingDeviceCredentialStore::default()
        .load()
        .unwrap()
        .unwrap()
        .request_authority
        .unwrap();
    assert_eq!(authority.prior_device_id, None);
    assert_eq!(authority.prior_secret_commitment_sha256, None);

    let switched = handle_request(
        &daemon,
        cli_request(
            "switch",
            LocalControlCommand::AuthSwitchAccount {
                claim_code: "claim-next".into(),
            },
        ),
    );

    assert!(switched.ok, "{switched:?}");
    server.join().unwrap();
    assert_eq!(active_credential(), next_credential());
    assert_eq!(saved_start(), next_start());
    // The old device is gone on the server: no release is attempted for it.
    assert!(matches!(
        history_stores().marker.load(),
        Err(TokenStoreError::Missing)
    ));
}

#[test]
#[serial]
fn a_connect_interrupted_before_its_confirmation_finishes_at_the_next_start() {
    let _lock = lock_backend_test_env();
    let (base, server) = scripted_json_backend(vec![
        (200, OTHER_ACCOUNT_COMPLETION),
        (200, OTHER_ACCOUNT_CONFIRMATION),
    ]);
    let (_root, _guards, daemon, _) = connected_binding_fixture("connect-crash", base.clone());
    let _api = EnvVarGuard::set_str("OTTTO_API_BASE_URL", &base);
    assert!(matches!(
        complete_pending_auth_claim(
            &daemon,
            &test_machine(),
            next_account_claim("2099-01-01T00:00:00Z"),
        ),
        Err(LocalApiError::AccountSwitchCandidate { .. })
    ));
    let store = FilePendingDeviceCredentialStore::default();
    let mut pending = store.load().unwrap().unwrap();
    pending.confirmation_authorized = true;
    store.save(&pending).unwrap();

    assert_eq!(recover_pending_device_credential_at_startup(), Ok(true));

    server.join().unwrap();
    assert_eq!(active_credential(), next_credential());
    assert_eq!(saved_start(), next_start());
    assert_eq!(
        FileAccountStore::default().load().unwrap().user.unwrap().id,
        "user-next"
    );
}

/// Only a new device with a start date is accepted in place of the rotation.
#[test]
#[serial]
fn any_other_answer_without_the_rotation_is_refused() {
    let _lock = lock_backend_test_env();
    let changes = [
        ("/backfill_policy", json!("full")),
        ("/backfill_policy", json!(null)),
        ("/backfill_cutoff_at", json!(null)),
        ("/backfill_cutoff_at", json!("not a date")),
        (
            "/relay_device_credential_preparation/credential_rotation_planned",
            json!(true),
        ),
        (
            "/relay_device_credential_preparation/prior_device_id",
            json!("device-other"),
        ),
        (
            "/relay_device_credential_preparation/identity_continuity_capability",
            json!(IDENTITY_CONTINUITY_CAPABILITY),
        ),
    ];
    for (field, value) in changes {
        let mut answer: serde_json::Value = serde_json::from_str(OTHER_ACCOUNT_COMPLETION).unwrap();
        *answer.pointer_mut(field).unwrap() = value.clone();
        let (base, server) =
            scripted_json_backend(vec![(200, Box::leak(answer.to_string().into_boxed_str()))]);
        let (_root, _guards, _old, _) = connected_binding_fixture("connect-other", base.clone());
        let _api = EnvVarGuard::set_str("OTTTO_API_BASE_URL", &base);
        relogin_local_logout();
        let daemon = daemon();
        let claim = next_account_claim("2099-01-01T00:00:00Z");
        daemon.begin_auth_with_claim(claim.clone()).unwrap();

        let result = complete_pending_auth_claim(&daemon, &test_machine(), claim);

        assert!(
            matches!(&result, Err(LocalApiError::Backend(details))
                if details.kind == BackendErrorKind::ResponseUnexpected),
            "{field}={value}: {result:?}"
        );
        server.join().unwrap();
        assert_eq!(retained_credential(), old_credential(), "{field}={value}");
        assert_eq!(active_credential(), (None, None), "{field}={value}");
        assert_eq!(saved_start(), (None, None), "{field}={value}");
    }
}

/// The preparation planned no rotation, so a confirmation cannot report one.
#[test]
#[serial]
fn a_confirmation_with_a_rotation_nobody_prepared_is_refused() {
    let _lock = lock_backend_test_env();
    let mut answer: serde_json::Value = serde_json::from_str(OTHER_ACCOUNT_CONFIRMATION).unwrap();
    answer["credential_rotation_performed"] = json!(true);
    answer["rotated_prior_device_id"] = json!("device-other");
    let (base, server) = scripted_json_backend(vec![
        (200, OTHER_ACCOUNT_COMPLETION),
        (200, Box::leak(answer.to_string().into_boxed_str())),
    ]);
    let (_root, _guards, _old, _) = connected_binding_fixture("connect-rotated", base.clone());
    let _api = EnvVarGuard::set_str("OTTTO_API_BASE_URL", &base);
    relogin_local_logout();
    let daemon = daemon();
    let claim = next_account_claim("2099-01-01T00:00:00Z");
    daemon.begin_auth_with_claim(claim.clone()).unwrap();

    let result = complete_pending_auth_claim(&daemon, &test_machine(), claim);

    assert!(
        matches!(&result, Err(LocalApiError::Backend(details))
            if details.kind == BackendErrorKind::ResponseUnexpected),
        "{result:?}"
    );
    server.join().unwrap();
    assert_eq!(retained_credential(), old_credential());
    assert_eq!(active_credential(), (None, None));
}

#[test]
#[serial]
fn a_failed_confirmation_keeps_the_old_credential() {
    let _lock = lock_backend_test_env();
    let (base, server) = scripted_json_backend(vec![
        (200, OTHER_ACCOUNT_COMPLETION),
        (409, r#"{"detail":"synthetic refusal"}"#),
    ]);
    let (_root, _guards, _old, _) = connected_binding_fixture("connect-refused", base.clone());
    let _api = EnvVarGuard::set_str("OTTTO_API_BASE_URL", &base);
    relogin_local_logout();
    let daemon = daemon();
    let claim = next_account_claim("2099-01-01T00:00:00Z");
    daemon.begin_auth_with_claim(claim.clone()).unwrap();

    let result = complete_pending_auth_claim(&daemon, &test_machine(), claim);

    assert!(
        matches!(&result, Err(LocalApiError::Backend(details))
            if details.status == Some(409) && details.endpoint.contains("/confirm")),
        "{result:?}"
    );
    server.join().unwrap();
    assert_eq!(retained_credential(), old_credential());
    assert_eq!(active_credential(), (None, None));
}

fn save_sign_in(stores: &HistoryStores, base: &str, expires_at: &str) {
    let mut claim: SetupClaimCreateResponse = serde_json::from_str(RECEIPT_CLAIM_SUCCESS).unwrap();
    claim.expires_at = expires_at.into();
    let nonce = claim.client_nonce.clone().unwrap();
    persist_history_browser_claim(&claim, &nonce, &test_machine(), base, stores).unwrap();
}

/// The saved sign-in lives in the Keychain and outlives a deleted Ottto folder.
fn check_sign_in_of_an_earlier_installation(expires_at: &str) {
    let _lock = lock_backend_test_env();
    let _env = history_choice_test_env();
    let (base, server) = scripted_json_backend(vec![(200, RECEIPT_CLAIM_SUCCESS)]);
    let stores = history_choice_test_stores();
    history_choice_stage_test_release(&stores, &base, 100);
    history_choice_store_test_receipt(&stores, 100);
    save_sign_in(&stores, &base, expires_at);
    let mut machine = test_machine();
    machine.installation_id = "install-after-folder-was-deleted".into();

    let resumed = resume_history_browser_claim_with_stores(&machine, &base, &stores);

    assert!(matches!(resumed, Ok(None)));
    for store in [
        &stores.receipt,
        &stores.marker,
        &stores.proof,
        &stores.browser,
    ] {
        assert!(matches!(store.load(), Err(TokenStoreError::Missing)));
    }
    // The next sign-in opens like a first one.
    assert_eq!(
        history_choice_create(&base, &stores, 101)
            .unwrap()
            .claim_code,
        "claim"
    );
    assert!(history_choice_request_body(&server.join().unwrap()[0])
        .get("revocation_receipt")
        .is_none());
}

#[test]
#[serial]
fn an_open_sign_in_of_an_earlier_installation_does_not_block_a_new_one() {
    check_sign_in_of_an_earlier_installation("2099-01-01T00:00:00Z");
}

#[test]
#[serial]
fn an_expired_sign_in_of_an_earlier_installation_does_not_block_a_new_one() {
    check_sign_in_of_an_earlier_installation("2020-01-01T00:00:00Z");
}

#[test]
#[serial]
fn a_sign_in_of_this_installation_or_another_place_is_never_removed() {
    let _lock = lock_backend_test_env();
    let _env = history_choice_test_env();
    let base = DEFAULT_API_BASE_URL;
    let stores = history_choice_test_stores();
    let mut other_login = test_machine();
    other_login.installation_id = "another-installation".into();
    other_login.account_scope = Some("another-macos-login".into());
    let mut other_installation = test_machine();
    other_installation.installation_id = "another-installation".into();
    for (expires_at, open) in [
        ("2099-01-01T00:00:00Z", true),
        ("2020-01-01T00:00:00Z", false),
    ] {
        save_sign_in(&stores, base, expires_at);
        let resumed = resume_history_browser_claim_with_stores(&test_machine(), base, &stores);
        assert_eq!(resumed.unwrap().is_some(), open);
        for (machine, base) in [
            (&other_login, base),
            (&other_installation, "https://other.example.com"),
        ] {
            assert!(matches!(
                resume_history_browser_claim_with_stores(machine, base, &stores),
                Err(LocalApiError::StatePoisoned)
            ));
        }
        assert!(stores.browser.load().is_ok());
    }
}
