//! The Claude live check on the default login: a login the daemon already
//! knows is unusable starts no prompt, every Claude Code "sign in again"
//! wording maps to the reauth code, the user text never carries CLI output,
//! and each result names the default login's account.

use super::*;
use crate::provider_calls::CallKind;

/// Claude Code's wordings for a login it can no longer use, old and new.
const REAUTH_WORDINGS: &[&str] = &[
    "Failed to authenticate: OAuth session expired and could not be refreshed",
    "Token is expired. Run /login to sign in again.",
    "OAuth token expired",
    "Failed to authenticate: this login reached its time limit and cannot be renewed. Run `claude auth login` to sign in again, or set CLAUDE_CODE_OAUTH_TOKEN for unattended jobs.",
    "Failed to authenticate. API Error: 401 {\"type\":\"error\",\"error\":{\"type\":\"authentication_error\",\"message\":\"Invalid bearer token\"}}",
    "This login cannot be renewed.",
];

#[test]
fn every_claude_sign_in_again_wording_is_reauth() {
    for wording in REAUTH_WORDINGS {
        assert!(
            command_diagnostic_requires_claude_reauth(Some(wording)),
            "{wording}"
        );
        let diagnostic = redact_command_diagnostic(wording);
        let mut smoke = SmokeResult {
            command_found: true,
            succeeded: false,
            exit_status: Some(1),
            duration_ms: 12,
            message: CLAUDE_SMOKE_FAILED_MESSAGE.to_string(),
            diagnostic: diagnostic.clone(),
            error_code: Some("smoke_command_failed".to_string()),
            local_session_observed: None,
        };
        classify_source_smoke_failure(&SourceKind::ClaudeCode, &mut smoke);
        assert_eq!(
            smoke.error_code.as_deref(),
            Some(CLAUDE_OAUTH_REAUTH_REQUIRED_CODE),
            "{wording}"
        );
        let result = smoke_failure_verification_result(SourceKind::ClaudeCode, &smoke, None);
        assert_eq!(result.status, SourceVerificationStatus::ReconnectRequired);
        assert_eq!(result.message.text, CLAUDE_SIGN_IN_AGAIN_MESSAGE);
        let [route] = result.route_results.as_slice() else {
            panic!("one default-login route result: {wording}");
        };
        assert_eq!(
            route.error_code.as_deref(),
            Some(CLAUDE_OAUTH_REAUTH_REQUIRED_CODE)
        );
        assert_eq!(route.message, result.message);
        // The redacted CLI output stays in the diagnostic field only.
        assert_eq!(route.diagnostic, diagnostic);
    }
    for unrelated in [
        "Unable to fetch usage credits due to network error",
        "API Error: 529 Overloaded",
        "MCP server \"github\": failed to authenticate (HTTP 403)",
        "warning: the cache lease cannot be renewed",
    ] {
        assert!(!command_diagnostic_requires_claude_reauth(Some(unrelated)));
    }
}

/// Any other failure keeps CLI output out of the user text.
#[test]
#[serial]
fn claude_smoke_failure_text_never_carries_cli_output() {
    let fake = crate::claude_spawn_gate::test_support::FakeClaudeEnv::new("smoke-raw");
    let account = fake.default_account("smoke-raw-account-uuid");
    fake.default_login_expires_in(time::Duration::hours(2));
    crate::test_scratch::write_executable(
        &fake.root.join("bin").join("claude"),
        b"#!/bin/sh\necho 'API Error: 529 Overloaded request_id=req_fixture' >&2\nexit 1\n",
        0o755,
    );
    let smoke = run_claude_smoke_prompt();
    assert!(!smoke.succeeded);
    assert_eq!(smoke.error_code.as_deref(), Some("smoke_command_failed"));
    assert_eq!(smoke.message, CLAUDE_SMOKE_FAILED_MESSAGE);
    let diagnostic = smoke.diagnostic.clone().expect("redacted diagnostic");
    assert!(diagnostic.contains("529 Overloaded"));

    let result = smoke_failure_verification_result(SourceKind::ClaudeCode, &smoke, None);
    assert_eq!(result.status, SourceVerificationStatus::Failed);
    assert_eq!(result.message.text, CLAUDE_SMOKE_FAILED_MESSAGE);
    let [route] = result.route_results.as_slice() else {
        panic!("one default-login route result");
    };
    assert_eq!(
        route.account_identifier_hash.as_deref(),
        Some(account.as_str())
    );
    assert_eq!(route.status, SourceVerificationStatus::Failed);
    assert_eq!(route.diagnostic.as_deref(), Some(diagnostic.as_str()));
    assert!(route.command_found && !route.command_succeeded);
}

/// A default login signed out by Claude Code, without a refresh token, or
/// past its absolute deadline gets the reauth result with no spawn and no
/// provider call, attributed to that login.
#[test]
#[serial]
fn claude_smoke_skips_a_default_login_that_needs_sign_in() {
    let now = time::OffsetDateTime::now_utc();
    let ms = |at: time::OffsetDateTime| at.unix_timestamp() * 1_000;
    let cases = [
        (
            "past_absolute_deadline",
            "needs_login",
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
            "needs_login",
            serde_json::json!({
                "accessToken": "fixture-access",
                "expiresAt": ms(now + time::Duration::hours(2)),
                "scopes": ["user:inference"],
            }),
        ),
        (
            "signed_out_by_cli",
            "signed_out_by_cli",
            serde_json::json!({"accessToken": "", "refreshToken": "", "expiresAt": 0}),
        ),
    ];
    for (name, state, oauth) in cases {
        let fake = crate::claude_spawn_gate::test_support::FakeClaudeEnv::new("smoke-reauth");
        let account = fake.default_account("smoke-reauth-account-uuid");
        fake.write_default_login(oauth);

        let smoke = run_claude_smoke_prompt();
        assert!(!smoke.succeeded, "{name}");
        assert_eq!(
            smoke.error_code.as_deref(),
            Some(CLAUDE_OAUTH_REAUTH_REQUIRED_CODE),
            "{name}"
        );
        assert_eq!(smoke.message, CLAUDE_SIGN_IN_AGAIN_MESSAGE, "{name}");
        let expected_diagnostic = format!("login_state:{state}");
        assert_eq!(
            smoke.diagnostic.as_deref(),
            Some(expected_diagnostic.as_str())
        );
        assert!(
            fake.spawns().is_empty(),
            "{name}: Claude Code was not started"
        );
        assert!(
            crate::provider_calls::test_lines(CallKind::ClaudeSmokePrompt, &account).is_empty(),
            "{name}: no provider call"
        );

        let result = smoke_failure_verification_result(SourceKind::ClaudeCode, &smoke, None);
        assert_eq!(
            result.status,
            SourceVerificationStatus::ReconnectRequired,
            "{name}"
        );
        assert_eq!(result.message.code, CLAUDE_OAUTH_REAUTH_REQUIRED_CODE);
        let [route] = result.route_results.as_slice() else {
            panic!("{name}: one default-login route result");
        };
        assert_eq!(
            route.account_identifier_hash.as_deref(),
            Some(account.as_str()),
            "{name}"
        );
        assert_eq!(route.status, SourceVerificationStatus::ReconnectRequired);
        assert!(!route.verified);
    }
}

/// A configured API key (or Bedrock or Vertex route) is what `claude -p`
/// uses, so an expired stored login neither skips the run nor takes the
/// blame for its outcome.
#[test]
#[serial]
fn claude_smoke_with_alternative_auth_runs_and_names_no_login() {
    let fake = crate::claude_spawn_gate::test_support::FakeClaudeEnv::new("smoke-alt-auth");
    fake.default_account("smoke-alt-auth-account-uuid");
    let now = time::OffsetDateTime::now_utc();
    fake.write_default_login(serde_json::json!({
        "accessToken": "fixture-access",
        "refreshToken": "fixture-refresh",
        "expiresAt": (now - time::Duration::hours(3)).unix_timestamp() * 1_000,
        "refreshTokenExpiresAt": (now - time::Duration::hours(1)).unix_timestamp() * 1_000,
        "scopes": ["user:inference"],
    }));
    let settings = fake.root.join("home").join(".claude").join("settings.json");
    std::fs::write(&settings, r#"{"env":{"CLAUDE_CODE_USE_BEDROCK":"1"}}"#).unwrap();

    let smoke = run_claude_smoke_prompt();
    assert!(smoke.succeeded, "{}", smoke.message);
    assert_eq!(fake.spawns().len(), 1, "the configured route was checked");

    crate::test_scratch::write_executable(
        &fake.root.join("bin").join("claude"),
        b"#!/bin/sh\necho 'API Error: 403 bedrock access denied' >&2\nexit 1\n",
        0o755,
    );
    let smoke = run_claude_smoke_prompt();
    assert!(!smoke.succeeded);
    let result = smoke_failure_verification_result(SourceKind::ClaudeCode, &smoke, None);
    assert!(result.route_results.is_empty(), "no login takes the blame");
}

/// The skip for an account added in Ottto names no default login, and a
/// missing `claude` binary stays the source-wide CLI notice.
#[test]
fn claude_results_without_a_default_login_carry_no_route() {
    let skipped = SmokeResult {
        command_found: true,
        succeeded: false,
        exit_status: None,
        duration_ms: 0,
        message: "skipped".to_string(),
        diagnostic: None,
        error_code: Some(crate::agent_status::CLAUDE_OTTTO_SIGNED_IN.to_string()),
        local_session_observed: None,
    };
    let result = smoke_failure_verification_result(SourceKind::ClaudeCode, &skipped, None);
    assert!(result.route_results.is_empty());

    let missing = SmokeResult {
        command_found: false,
        error_code: Some("command_not_found".to_string()),
        ..skipped
    };
    let result = smoke_failure_verification_result(SourceKind::ClaudeCode, &missing, None);
    assert_eq!(result.message.code, AGENT_CLI_UNAVAILABLE_CODE);
    assert!(result.route_results.is_empty());
}

/// The route repeats the source result: an older app that lists it shows the
/// same plain text.
#[test]
fn claude_default_login_route_repeats_the_source_result() {
    let smoke = SmokeResult {
        command_found: true,
        succeeded: false,
        exit_status: None,
        duration_ms: 0,
        message: CLAUDE_SIGN_IN_AGAIN_MESSAGE.to_string(),
        diagnostic: Some("login_state:needs_login".to_string()),
        error_code: Some(CLAUDE_OAUTH_REAUTH_REQUIRED_CODE.to_string()),
        local_session_observed: None,
    };
    let result = smoke_failure_verification_result(
        SourceKind::ClaudeCode,
        &smoke,
        Some("2026-12-01T00:00:00Z".to_string()),
    );
    let route = claude_default_login_route_result(&result, &smoke, Some("hash".to_string()));
    assert_eq!(route.provider.as_deref(), Some("anthropic"));
    assert_eq!(route.account_identifier_hash.as_deref(), Some("hash"));
    assert_eq!(route.smoke_after, result.smoke_after);
    assert_eq!(route.message, result.message);
    let json = serde_json::to_value(&route).unwrap();
    assert_eq!(json["account_identifier_hash"], "hash");
}
