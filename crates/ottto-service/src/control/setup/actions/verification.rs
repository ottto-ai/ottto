//! setup actions verification for local control.

use crate::control::backend_error_indicates_account_gone;
use crate::control::execute_write_config_repair;
use crate::control::json;
use crate::control::patch_disabled_message;
use crate::control::reconcile_codex_source_off;
use crate::control::require_authorized_local_client;
use crate::control::setup_run_token_for_connection;
use crate::control::setup_source_paused;
use crate::control::snapshot_device_credentials_include_source;
use crate::control::source_config_state_for_daemon;
use crate::control::source_display_name;
use crate::control::source_patch_disabled;
use crate::control::source_requires_config_patch;
use crate::control::source_slug;
use crate::control::status_for;
use crate::control::terminal_refresh_rejection;
use crate::control::BackendErrorKind;
use crate::control::LocalAccountState;
use crate::control::LocalApiError;
use crate::control::LocalDaemon;
use crate::control::RequestAuthorization;
use crate::control::SourceConfigState;
use crate::control::SourceKind;
use crate::control::SourceVerificationCheck;
use crate::control::SourceVerificationMethod;
use crate::control::SourceVerificationResult;
use crate::control::SourceVerificationScope;
use crate::control::SourceVerificationStatus;
use crate::control::StableMessage;
use crate::control::CLAUDE_OAUTH_REAUTH_REQUIRED_CODE;
use crate::control::SOURCE_NOT_INSTALLED_CODE;

/// Status, message and backend result of a setup action, plus the
/// verification result a verify_source action computed.
pub(in crate::control) type SetupVerifyActionOutcome = (
    String,
    String,
    serde_json::Value,
    Option<SourceVerificationResult>,
);

pub(in crate::control) fn run_verify_source_action(
    daemon: &LocalDaemon,
) -> Result<SetupVerifyActionOutcome, LocalApiError> {
    reconcile_codex_source_off()?;
    let result = verify_source(
        daemon,
        &RequestAuthorization::DaemonInternal,
        SourceKind::Codex,
        false,
    )?;
    let ready = result.message.code == "codex_local_import" && result.config.drift.is_empty();
    let mut facts = json!({
        "status": result.status, "verified": false, "records_seen": 0,
        "local_import_ready": ready, "live_telemetry_required": false,
        "message_code": result.message.code,
    });
    if !ready {
        facts["error_code"] = json!(result.message.code);
        facts["error_message"] = json!(result.message.text);
    }
    Ok((
        if ready { "succeeded" } else { "failed" }.to_string(),
        result.message.text.clone(),
        facts,
        Some(result),
    ))
}

fn codex_local_import_verification(config: SourceConfigState) -> SourceVerificationResult {
    verification_result_with_config(SourceKind::Codex, config, SourceVerificationStatus::Warning, "codex_local_import", "Codex uses local session import. Live telemetry is disabled; this check does not prove an upload. Restart existing Codex processes after configuration cleanup and check collector status for import progress.")
}

pub(in crate::control) fn verify_source(
    daemon: &LocalDaemon,
    authorization: &RequestAuthorization,
    source: SourceKind,
    repair: bool,
) -> Result<SourceVerificationResult, LocalApiError> {
    require_authorized_local_client(daemon, authorization)?;
    let mut result = verify_source_unchecked(daemon, authorization, source, repair)?;
    if result.message.code != "source_paused" {
        daemon.record_verification_result(&result)?;
    }
    let scope = match result.message.code.as_str() {
        "codex_local_import" | "setup_ready" => SourceVerificationScope::Configuration,
        _ => SourceVerificationScope::NotEstablished,
    };
    result.check = Some(SourceVerificationCheck {
        method: Some(SourceVerificationMethod::ConfigurationCheck),
        scope,
    });
    Ok(result)
}

fn verify_source_unchecked(
    daemon: &LocalDaemon,
    authorization: &RequestAuthorization,
    source: SourceKind,
    repair: bool,
) -> Result<SourceVerificationResult, LocalApiError> {
    let mut config = source_config_state_for_daemon(daemon, &source)?;
    if setup_source_paused(&source) {
        if !source_patch_disabled(&source) {
            return Ok(verification_result_with_config(
                source,
                config,
                SourceVerificationStatus::Warning,
                "source_paused",
                "Collection is paused. Resume collection in Ottto to check setup.",
            ));
        }
        let message = patch_disabled_message(&source);
        return Ok(verification_result_with_config(
            source,
            config,
            SourceVerificationStatus::Warning,
            "patch_disabled",
            &message.text,
        ));
    }

    if source_requires_config_patch(&source) && !config.drift.is_empty() {
        if repair {
            execute_write_config_repair(daemon, authorization, &source)?;
            config = source_config_state_for_daemon(daemon, &source)?;
        }
        if !config.drift.is_empty() && source != SourceKind::ClaudeCode {
            return Ok(config_drift_verification_result(source, config, repair));
        }
    }

    let status = status_for(daemon, authorization)?;
    let recoverable_pending_account =
        status.account.state == LocalAccountState::ClaimPending && status.account.user.is_some();
    if status.account.state != LocalAccountState::Connected
        && (source == SourceKind::Codex || !recoverable_pending_account)
    {
        return Ok(verification_result_with_config(
            source,
            config,
            SourceVerificationStatus::AccountNotConnected,
            "account_not_connected",
            "This Mac isn't connected to Ottto yet. Use Sign in in the Ottto app, then try verifying again.",
        ));
    }

    let Some(connection) = daemon.connection_for_authorized_client()? else {
        return Ok(verification_result_with_config(
            source,
            config,
            SourceVerificationStatus::ReconnectRequired,
            "reconnect_required",
            "This Mac needs a fresh Ottto sign-in. Use Sign in in the Ottto app, then try verifying again.",
        ));
    };

    if source != SourceKind::Codex {
        match setup_run_token_for_connection(&connection.api_base_url, &connection) {
            Ok(_) if recoverable_pending_account => {
                daemon.clear_recoverable_pending_auth_for_authorized_client()?
            }
            Ok(_) => {}
            Err(LocalApiError::Backend(details))
                if matches!(
                    details.kind,
                    BackendErrorKind::Unreachable | BackendErrorKind::Unavailable
                ) =>
            {
                if recoverable_pending_account {
                    return Ok(verification_result_with_config(
                        source,
                        config,
                        SourceVerificationStatus::AccountNotConnected,
                        "claim_pending",
                        "Finish connecting this Mac to Ottto when you're online.",
                    ));
                }
            }
            Err(error @ LocalApiError::IdentityMutationInProgress) => return Err(error),
            Err(error) => {
                if backend_error_indicates_account_gone(&error) {
                    let _ = daemon.mark_account_not_found();
                }
                if let Some(rejection) = terminal_refresh_rejection(&error) {
                    let _ = daemon.record_setup_run_read_rejected(&connection, rejection);
                }
                return Ok(verification_result_with_config(
                    source,
                    config,
                    SourceVerificationStatus::ReconnectRequired,
                    "setup_run_token_missing",
                    "This Mac's local Ottto connection needs a fresh sign-in. Use Sign in in the Ottto app, then try verifying again.",
                ));
            }
        }
    }

    Ok(if !source_binary_present(&source) {
        not_installed_verification_result(source, config)
    } else if !snapshot_device_credentials_include_source(source_slug(&source), true) {
        let text = if source == SourceKind::Codex {
            "Codex local import needs this Mac's source registration. Finish setup in Ottto, then check again."
        } else {
            "This app needs this Mac's source registration. Finish setup in Ottto, then check again."
        };
        verification_result_with_config(
            source,
            config,
            SourceVerificationStatus::Warning,
            "relay_device_not_provisioned",
            text,
        )
    } else if source == SourceKind::Codex {
        codex_local_import_verification(config)
    } else if source == SourceKind::ClaudeCode && claude_needs_sign_in(daemon)? {
        verification_result_with_config(
            source,
            config,
            SourceVerificationStatus::ReconnectRequired,
            CLAUDE_OAUTH_REAUTH_REQUIRED_CODE,
            "This Claude login needs you to sign in again. Ottto itself is still connected.",
        )
    } else if !config.drift.is_empty() {
        config_drift_verification_result(source, config, repair)
    } else {
        let text = format!(
            "Setup is ready. Usage shows up after you next use {}.",
            source_display_name(&source)
        );
        verification_result_with_config(
            source,
            config,
            SourceVerificationStatus::Warning,
            "setup_ready",
            &text,
        )
    })
}

fn claude_needs_sign_in(daemon: &LocalDaemon) -> Result<bool, LocalApiError> {
    use crate::agent_status::ClaudeLocalLoginState as State;
    let connected = daemon
        .state()?
        .sources
        .iter()
        .find(|health| health.source == SourceKind::ClaudeCode)
        .and_then(|health| health.agent_status.as_ref())
        .is_some_and(|snapshot| {
            snapshot
                .diagnostics
                .iter()
                .any(|d| d.code == crate::agent_status::CLAUDE_OTTTO_SIGNED_IN)
        });
    if connected || crate::agent_status::claude_default_print_mode_uses_alternative_auth(false) {
        return Ok(false);
    }
    let login = crate::agent_status::read_claude_live_login_for_slot(
        &ottto_core::ClaudeConfigDirSlot::Default,
    );
    Ok(
        matches!(login.state, State::SignedOutByCli | State::NeedsLogin)
            || (login.state == State::RefreshPending
                && crate::claude_refresher::default_refresh_requires_sign_in(&login)),
    )
}

fn config_drift_verification_result(
    source: SourceKind,
    config: SourceConfigState,
    repair_requested: bool,
) -> SourceVerificationResult {
    if source == SourceKind::Codex
        && config
            .drift
            .iter()
            .any(|drift| drift.key == "codex.config_toml")
    {
        return verification_result_with_config(source, config, SourceVerificationStatus::Failed,
            "manual_fence_review_required",
            "Codex configuration needs manual review. Ottto left it unchanged. Review the Ottto telemetry entries and fence markers in ~/.codex/config.toml, then run Verify again.");
    }
    let missing = !config.discovered
        || config
            .drift
            .iter()
            .any(|drift| drift.key.ends_with("config_file"));
    let code = if repair_requested {
        "config_drift_after_repair"
    } else if missing {
        "config_missing"
    } else {
        "config_drift"
    };
    let text = if repair_requested {
        format!(
            "{} telemetry config still does not match the active Ottto relay after repair.",
            source_display_name(&source)
        )
    } else if missing {
        format!(
            "{} telemetry config is missing. Use Repair in the Ottto app to update it, then run Verify again.",
            source_display_name(&source)
        )
    } else {
        format!(
            "{} telemetry config does not match the active Ottto relay. Use Repair in the Ottto app to update it, then run Verify again.",
            source_display_name(&source)
        )
    };
    verification_result_with_config(
        source,
        config,
        SourceVerificationStatus::Failed,
        code,
        &text,
    )
}

pub(in crate::control) fn verification_result_with_config(
    source: SourceKind,
    config: SourceConfigState,
    status: SourceVerificationStatus,
    code: &str,
    text: &str,
) -> SourceVerificationResult {
    SourceVerificationResult {
        source,
        config,
        status,
        verified: false,
        records_seen: 0,
        last_record_id: None,
        last_received_at: None,
        smoke_after: None,
        message: StableMessage {
            code: code.to_string(),
            text: text.to_string(),
        },
        route_results: Vec::new(),
        check: None,
    }
}

pub(in crate::control) fn truncate_diagnostic(value: &str) -> String {
    const MAX_DIAGNOSTIC_CHARS: usize = 280;
    if value.chars().count() <= MAX_DIAGNOSTIC_CHARS {
        return value.to_string();
    }
    let mut truncated = value.chars().take(MAX_DIAGNOSTIC_CHARS).collect::<String>();
    truncated.push_str("...");
    truncated
}

/// Whether the source's CLI binary is genuinely present on this machine, using
/// the canonical presence contract (binary found, or — for Codex/Pi — a genuine
/// user config directory). Claude requires the binary: a lone
/// `~/.claude/settings.json` that Ottto's own patch writes does not count.
pub(in crate::control) fn source_binary_present(source: &SourceKind) -> bool {
    crate::agent_configs::detection::source_present_locally(source)
}

/// A clean, non-blocking verification result for a source that is not installed
/// on this machine. Uses a dedicated `source_not_installed` code so the health
/// projection renders it as informational `not_found` (finish setup) rather than
/// a blocking `verify_failed`/`repair_required` telemetry problem.
pub(in crate::control) fn not_installed_verification_result(
    source: SourceKind,
    config: SourceConfigState,
) -> SourceVerificationResult {
    let text = format!(
        "{} is not installed on this Mac, so there is nothing to verify. Install {} on this Mac to start sending telemetry, or leave it off here.",
        source_display_name(&source),
        source_display_name(&source),
    );
    verification_result_with_config(
        source,
        config,
        SourceVerificationStatus::Warning,
        SOURCE_NOT_INSTALLED_CODE,
        &text,
    )
}
