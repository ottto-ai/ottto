//! Accounts that connect this Mac again, one after the other.

use super::connect_after_disconnect::{OTHER_ACCOUNT_COMPLETION, OTHER_ACCOUNT_CONFIRMATION};
use super::*;

/// The account `connected_binding_fixture` starts with, and another one.
pub(crate) const SAME: &str = "test";
pub(crate) const OTHER: &str = "next";

/// How the account before leaves the Mac.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Leaves {
    /// The next account signs in on top of it in the browser.
    NotBefore,
    /// `ottto login` runs, and the server gives this answer.
    Ended(&'static str),
    SignedOut,
    Forgotten,
}

const DISCONNECTED: &str = r#"{"setup_run_id":"setup-ended","run_status":"disconnected",
    "client_disconnected":true,"disconnected_at":"2026-05-05T09:19:00Z","device_released":true}"#;

const ROTATED_COMPLETION: &str = r#"{
    "setup_run_id":"setup-0","setup_run_token":"setup-token-0",
    "setup_run_token_expires_at":"2099-01-01T00:00:00Z","machine_id":"machine_test",
    "relay_device_credential_preparation":{
        "preparation_id":"preparation-0","capability":"device_credential_prepare_confirm_v1",
        "expires_at":"2099-01-01T00:00:00Z","credential_generation":2,
        "device":{"id":"device-0","machine_id":"machine_test","sources":["codex"]},
        "candidate_secret":"candidate-0","identity_continuity_capability":"prior_device_credential_v1",
        "credential_rotation_planned":true,"prior_device_id":"device-connected"},
    "connected_at":"2026-05-05T09:20:00Z",
    "user":{"id":"user_test","email":"test@example.com","display_name":null},
    "organization":{"id":"org_test","name":"Test Org"}}"#;

const ROTATED_CONFIRMATION: &str = r#"{
    "preparation_id":"preparation-0","status":"confirmed",
    "confirmed_at":"2026-05-05T09:20:01Z","credential_generation":2,
    "device":{"id":"device-0","machine_id":"machine_test","sources":["codex"]},
    "identity_continuity_capability":"prior_device_credential_v1","credential_rotation_performed":true,
    "rotated_prior_device_id":"device-connected"}"#;

/// The server's two answers when `account` connects as the `step`th one.
fn answers(leaves: Leaves, step: usize, account: &str) -> [(u16, &'static str); 2] {
    // It knows the Mac's credential only while the same account still holds it.
    let kept = matches!(leaves, Leaves::NotBefore | Leaves::Ended(_));
    if step == 0 && account == SAME && kept {
        return [(200, ROTATED_COMPLETION), (200, ROTATED_CONFIRMATION)];
    }
    [OTHER_ACCOUNT_COMPLETION, OTHER_ACCOUNT_CONFIRMATION].map(|answer| {
        let mut answer = answer.to_owned();
        for name in ["setup", "setup-token", "preparation", "device", "candidate"] {
            answer = answer.replace(&format!("{name}-next"), &format!("{name}-{step}"));
        }
        if account == SAME {
            answer = answer
                .replace("user-next", "user_test")
                .replace("org-next", "org_test");
        }
        (200, &*Box::leak(answer.into_boxed_str()))
    })
}

/// Runs `before`, then connects each of `accounts` in turn and runs `after`
/// under it. The account before it leaves as `leaves` says.
pub(crate) fn around_connecting<D, T>(
    leaves: Leaves,
    accounts: &[&str],
    before: impl FnOnce() -> D,
    mut after: impl FnMut(&mut D) -> T,
) -> Vec<T> {
    let _lock = lock_backend_test_env();
    let mut replies = Vec::new();
    for (step, account) in accounts.iter().enumerate() {
        match leaves {
            Leaves::NotBefore => {}
            Leaves::Ended(answer) => replies.push((401, answer)),
            Leaves::SignedOut | Leaves::Forgotten => replies.push((200, DISCONNECTED)),
        }
        replies.extend(answers(leaves, step, account));
    }
    let (base, server) = scripted_json_backend(replies);
    let (root, _guards, daemon, _) = connected_binding_fixture("connect-again", base.clone());
    let _api = EnvVarGuard::set_str("OTTTO_API_BASE_URL", &base);
    let _home = EnvVarGuard::remove("HOME");
    let mut kept = before();
    let mut results = Vec::new();
    for (step, account) in accounts.iter().enumerate() {
        leave(&daemon, leaves);
        connect(&daemon, step);
        let user = FileAccountStore::default().load().unwrap().user.unwrap();
        assert!(user.id.ends_with(account), "{leaves:?} {step} {}", user.id);
        results.push(after(&mut kept));
    }
    server.join().unwrap();
    let _ = fs::remove_dir_all(root);
    results
}

fn leave(daemon: &LocalDaemon, leaves: Leaves) {
    match leaves {
        Leaves::NotBefore => {}
        Leaves::Ended(_) => {
            let token = RequestAuthorization::Token("token".into());
            let error = setup_run(daemon, &token, Vec::new(), None, None, None)
                .expect_err("the server ended this connection");
            assert_eq!(cli_error(error).code, CliErrorCode::NeedsUserAction);
        }
        Leaves::SignedOut | Leaves::Forgotten => {
            let forget = matches!(leaves, Leaves::Forgotten);
            let left = handle_request(daemon, auth_reset_request("leave", false, forget));
            assert!(left.ok, "{left:?}");
        }
    }
}

fn connect(daemon: &LocalDaemon, step: usize) {
    let claim_code = format!("claim-{step}");
    let claim = PendingAuthClaim {
        claim_code: claim_code.clone(),
        claim_token: format!("claim-token-{step}"),
        nonce: "nonce-next-1234567890".into(),
        claim_url: format!("https://ottto.net/setup/claim?code={claim_code}"),
        expires_at: "2099-01-01T00:00:00Z".into(),
    };
    daemon.begin_auth_with_claim(claim.clone()).unwrap();
    match complete_pending_auth_claim(daemon, &test_machine(), claim) {
        // The Mac asks first when another account is still signed in.
        Err(LocalApiError::AccountSwitchCandidate { .. }) => {
            let switch = LocalControlCommand::AuthSwitchAccount { claim_code };
            let switched = handle_request(daemon, cli_request("switch", switch));
            assert!(switched.ok, "{switched:?}");
        }
        connected => drop(connected.expect("the account connects")),
    }
}
