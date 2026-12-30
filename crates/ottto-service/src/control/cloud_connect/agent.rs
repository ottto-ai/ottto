//! CLI requests use the setup-run token, but only the app can sign a write.
use super::queue::{unix_now, ConfirmState, SignQueue, CONFIRM_OFFER_SECONDS};
use super::server::{
    approval_audience, claim_origin_pair, paired_connect_url, set_connect_url, BoundRun,
    DeviceChallenge, ServerError, SetupRunServer,
};
use super::wire::{
    checked_challenge, decode_base64url, encode_base64url, proof_header, request_sha256,
    ChallengeRequest,
};
use super::{
    queue_sign_request, sign_queue, signer_available, SignKind, SignOutcome, SignQueueError,
};
use crate::control::backend_http::{
    backend_error_from_ureq, backend_response_unexpected, backend_send_raw, backend_success,
};
use crate::{LocalApiError, LocalDaemon};
use ottto_protocol::{
    cloud_account_id, cloud_stack_name_from_id, cloud_uuid, gcp_export_table, CloudConnectEnsure,
    CloudConnectFailure as Failure, CloudConnectSubmit, Expect, GcpExpect,
    LocalControlCommand as Command, CLOUD_CONNECT_ATTEMPT_SCHEMA, CLOUD_CONNECT_MAX_TIMEOUT_MS,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::time::{Duration, Instant};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const ENSURE_TEMPLATE: &str =
    "/api/v1/setup-runs/{setup_run_id}/local-client/cloud/connect-attempts";
const ATTEMPT_TEMPLATE: &str =
    "/api/v1/setup-runs/{setup_run_id}/local-client/cloud/connect-attempts/{attempt_id}";
const SIGN_WAIT: Duration = Duration::from_secs(20);
/// One server call's longest wait inside the command deadline.
const CALL_TIMEOUT: Duration = Duration::from_secs(20);

pub(in crate::control) fn dispatch(daemon: &LocalDaemon, command: Command) -> Value {
    let reply = dispatch_inner(daemon, command);
    // A web link only on the origin compiled for this Mac's API, never the server's own.
    let web = SetupRunServer { daemon }
        .bound_run()
        .ok()
        .and_then(|run| paired_connect_url(&run.api_base_url));
    with_connect_url(reply, web)
}

pub(super) fn with_connect_url(reply: Result<Value, Failure>, web: Option<String>) -> Value {
    match reply {
        Ok(mut value) => {
            set_connect_url(&mut value, web);
            value
        }
        Err(mut error) => {
            error.connect_url = web.map(Into::into);
            json!({"cloud_error": error})
        }
    }
}

fn dispatch_inner(daemon: &LocalDaemon, command: Command) -> Result<Value, Failure> {
    let server = SetupRunServer { daemon };
    match command {
        Command::CloudConnectStatus {
            attempt_id,
            timeout_ms,
        } => {
            // Feature status is the existing `cloud_status` command; this reads one attempt.
            let id = attempt_id.ok_or_else(invalid_argument)?;
            let mut attempt = server.read_attempt(None, &id, deadline(timeout_ms))?;
            remove_approval(&mut attempt);
            Ok(attempt)
        }
        Command::CloudConnectEnsure { body, timeout_ms } => {
            // The device proof wakes an idle signer. Its hello may arrive only now.
            ensure(&body, |wire| {
                let deadline = deadline(timeout_ms);
                let run = server.bound_run().map_err(server_failure)?;
                server.signed_attempt(&run, "POST", "ensure", None, Some(wire), deadline)
            })
        }
        Command::CloudConnectSubmit {
            attempt_id,
            body,
            timeout_ms,
        } => {
            let (source, wire) = match &body {
                CloudConnectSubmit::Aws {
                    input_revision,
                    account_id,
                    stack_id,
                    request_id,
                } if request_id_valid(request_id)
                    && *input_revision <= i32::MAX as u32
                    && cloud_stack_name_from_id(stack_id, account_id).is_some() =>
                {
                    ("bedrock", bytes(&body))
                }
                CloudConnectSubmit::Gcp {
                    input_revision,
                    request_id,
                    gcp_result,
                    expect,
                } if request_id_valid(request_id)
                    && *input_revision <= i32::MAX as u32
                    && gcp_result.check(expect) =>
                {
                    (
                        "vertex",
                        bytes(
                            &json!({"input_revision":input_revision, "request_id":request_id, "gcp_result":gcp_result}),
                        ),
                    )
                }
                _ => return Err(invalid_argument()),
            };
            let run = server.bound_run().map_err(server_failure)?;
            let mut attempt = server.signed_attempt(
                &run,
                "PATCH",
                "submit",
                Some(&attempt_id),
                Some(&wire),
                deadline(timeout_ms),
            )?;
            require_source(&attempt, source)?;
            remove_approval(&mut attempt);
            Ok(attempt)
        }
        Command::CloudConnectPoll {
            attempt_id,
            observed_aws_account_id,
            gcp_expect,
            timeout_ms,
        } => {
            let expect = match (observed_aws_account_id, gcp_expect) {
                (Some(account), None) => Expect::AwsAccount(account),
                (None, Some(expect)) => Expect::Gcp(expect),
                _ => return Err(invalid_argument()),
            };
            if !expect.valid() {
                return Err(invalid_argument());
            }
            let reply = server.poll(&attempt_id, &expect, deadline(timeout_ms))?;
            require_source(&reply, expect.source())?;
            Ok(reply)
        }
        Command::CloudConnectCancel {
            attempt_id,
            timeout_ms,
        } => {
            let run = server.bound_run().map_err(server_failure)?;
            server.cancel(&run, &attempt_id, deadline(timeout_ms))
        }
        Command::CloudConnectConfirmMac { confirm_id } => {
            let run = server.bound_run().map_err(server_failure)?;
            let scope = confirm_scope(&run.organization_id);
            let id = match confirm_id {
                Some(id) => id,
                None => {
                    let until = unix_now() + CONFIRM_OFFER_SECONDS;
                    let id = queue_sign_request(SignKind::ConfirmMac, Vec::new(), until)
                        .map_err(queue_failure)?;
                    format!("{id}@{scope}")
                }
            };
            confirm_reply(sign_queue(), &id, &scope)
        }
        _ => unreachable!("only cloud connect control commands are dispatched here"),
    }
}

/// What a waiting command's id holds for: this workspace and this run of the service, whose queue
/// counts its requests from one again after a restart.
fn confirm_scope(organization_id: &str) -> String {
    static RUN: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    let run = RUN.get_or_init(|| getrandom::u64().unwrap_or_else(|_| std::process::id().into()));
    format!("{organization_id}/{run:016x}")
}

/// What the command waiting for a person learns. It never carries a code, a link or a key. An id
/// from another workspace or an earlier run of the service is over: it never reads another
/// request's answer.
pub(super) fn confirm_reply(
    queue: &SignQueue,
    confirm_id: &str,
    scope: &str,
) -> Result<Value, Failure> {
    let state = match confirm_id.split_once('@') {
        Some((id, asked_in)) if asked_in == scope => queue.confirm_state(id),
        _ => ConfirmState::Stopped,
    };
    if state == ConfirmState::AppUnavailable {
        let mut failure = app_unavailable();
        // An app from before this request is open and never takes it.
        failure.message =
            "Open the Ottto app, or update it if it is open, and run the command again.".into();
        return Err(failure);
    }
    Ok(json!({"confirm_id": confirm_id, "state": state}))
}

fn app_unavailable() -> Failure {
    Failure::new(
        "mac_app_unavailable",
        "Open the Ottto app and run the command again.",
        "open_app",
    )
}

fn app_key_missing() -> Failure {
    let mut error = Failure::new(
        "keys_not_enrolled",
        "The Ottto app has no key for this Mac.",
        "set_up_on_mac",
    );
    error.reason = Some("app_key_missing".into());
    error
}

fn deadline(ms: u64) -> Instant {
    Instant::now() + Duration::from_millis(ms.min(CLOUD_CONNECT_MAX_TIMEOUT_MS))
}

fn remaining(deadline: Instant) -> Result<Duration, Failure> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(timeout());
    }
    Ok(remaining)
}

fn timeout() -> Failure {
    Failure::new(
        "timed_out",
        "Cloud setup reached its deadline.",
        "run_again",
    )
}

fn invalid_argument() -> Failure {
    Failure::new(
        "invalid_argument",
        "Invalid cloud setup arguments.",
        "fix_flags",
    )
}

fn invalid_server() -> Failure {
    Failure::new(
        "invalid_server_field",
        "Ottto returned an invalid cloud setup response.",
        "none",
    )
}

fn request_id_valid(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn bytes(value: &impl Serialize) -> Vec<u8> {
    serde_json::to_vec(value).expect("cloud requests contain only serializable fields")
}

fn remove_approval(attempt: &mut Value) {
    if let Some(object) = attempt.as_object_mut() {
        object.remove("approval");
    }
}

fn require_source(attempt: &Value, source: &str) -> Result<(), Failure> {
    if attempt["source"] != source {
        return Err(invalid_server());
    }
    Ok(())
}

pub(super) fn ensure(
    body: &CloudConnectEnsure,
    signed_post: impl FnOnce(&[u8]) -> Result<Value, Failure>,
) -> Result<Value, Failure> {
    let valid = match (
        body.source.as_str(),
        body.observed_aws_account_id.as_deref(),
        &body.gcp_target,
    ) {
        ("bedrock", Some(id), None) => cloud_account_id(id),
        ("vertex", None, Some(target)) => !body.metrics && target.valid(),
        _ => false,
    };
    if !valid || !request_id_valid(&body.client_request_id) {
        return Err(invalid_argument());
    }
    let mut attempt = signed_post(&bytes(body))?;
    require_source(&attempt, &body.source)?;
    remove_approval(&mut attempt);
    Ok(attempt)
}

fn verify_attempt(attempt: Value, id: Option<&str>) -> Result<Value, Failure> {
    if attempt["schema_version"] != CLOUD_CONNECT_ATTEMPT_SCHEMA
        || !matches!(attempt["source"].as_str(), Some("bedrock" | "vertex"))
        || id.is_some_and(|id| attempt["attempt_id"] != id)
    {
        return Err(invalid_server());
    }
    Ok(attempt)
}

fn queue_failure(error: SignQueueError) -> Failure {
    match error {
        SignQueueError::SignerUnavailable => Failure::new(
            "signer_unavailable",
            "Use the release Ottto app to connect from this Mac.",
            "use_web",
        ),
        SignQueueError::AlreadyExpired => Failure::new(
            "expired",
            "The signing request expired. Run the command again.",
            "run_again",
        ),
    }
}

fn server_failure(error: ServerError) -> Failure {
    match error.code.as_str() {
        "not_paired" => Failure::new("not_paired", "Pair this Mac with Ottto first.", "pair_mac"),
        "server_unreachable" => {
            Failure::new("server_unreachable", "Could not reach Ottto.", "none")
        }
        "server_unavailable" => Failure::new(
            "server_unavailable",
            "Ottto is temporarily unavailable.",
            "none",
        ),
        "server_timeout" => timeout(),
        "local_error" => Failure::new(
            "internal",
            "The Ottto service could not run cloud setup.",
            "none",
        ),
        _ if error.status == Some(404) => Failure::new(
            "server_unsupported",
            "This Ottto server does not support command-line setup.",
            "use_web",
        ),
        _ => invalid_server(),
    }
}

impl SetupRunServer<'_> {
    fn agent_call(
        &self,
        run: Option<&BoundRun>,
        method: &str,
        resource: &str,
        body: Option<&[u8]>,
        proof: Option<&str>,
        deadline: Instant,
    ) -> Result<Value, Failure> {
        self.call_bound(run, |prefix, token| {
            let Ok(timeout) = remaining(deadline) else {
                return Ok(Err(timeout()));
            };
            let url = format!("{prefix}/{resource}");
            let mut headers = vec![("X-Ottto-Setup-Run-Token", token)];
            headers.extend(proof.map(|proof| ("X-Ottto-Device-Proof", proof)));
            let response =
                match backend_send_raw(method, &url, body, &headers, timeout.min(CALL_TIMEOUT))
                    .map_err(|error| *error)
                {
                    Ok(response) => backend_success(&url, response)?,
                    Err(ureq::Error::Status(status, response)) => {
                        let value: Value = response.into_json().unwrap_or(Value::Null);
                        if value["code"] == "setup_run_token_invalid" && status == 401 {
                            return Err(LocalApiError::Backend(crate::BackendErrorDetails {
                                kind: crate::BackendErrorKind::Rejected,
                                endpoint: resource.to_string(),
                                status: Some(status),
                                body_excerpt: None,
                                reason_code: Some("setup_run_token_invalid".into()),
                            }));
                        }
                        if let Ok(error) = serde_json::from_value::<Failure>(value) {
                            return Ok(Err(error));
                        }
                        return Ok(Err(server_failure(ServerError {
                            code: if status >= 500 {
                                "server_unavailable"
                            } else {
                                "server_rejected"
                            }
                            .into(),
                            status: Some(status),
                            outcome_unknown: status >= 500,
                        })));
                    }
                    Err(error) => return Err(backend_error_from_ureq(&url, error)),
                };
            response
                .into_json()
                .map(Ok)
                .map_err(|error| backend_response_unexpected(&url, error.to_string()))
        })
        .map_err(server_failure)?
    }

    fn signed_attempt(
        &self,
        run: &BoundRun,
        method: &str,
        operation: &str,
        attempt_id: Option<&str>,
        body: Option<&[u8]>,
        deadline: Instant,
    ) -> Result<Value, Failure> {
        if attempt_id.is_some_and(|id| !cloud_uuid(id)) {
            return Err(invalid_argument());
        }
        if !signer_available() {
            return Err(queue_failure(SignQueueError::SignerUnavailable));
        }
        let template = if attempt_id.is_some() {
            ATTEMPT_TEMPLATE
        } else {
            ENSURE_TEMPLATE
        };
        let digest = request_sha256(method, template, body.unwrap_or_default());
        let request = ChallengeRequest {
            operation,
            attempt_id,
            request_sha256: &digest,
        };
        let challenge_body = bytes(&request);
        let resource = attempt_id.map_or_else(
            || "connect-attempts".into(),
            |id| format!("connect-attempts/{id}"),
        );
        for retry in [false, true] {
            let challenge: DeviceChallenge = serde_json::from_value(self.agent_call(
                Some(run),
                "POST",
                "device-challenges",
                Some(&challenge_body),
                None,
                deadline,
            )?)
            .map_err(|_| invalid_server())?;
            let checked = checked_challenge(
                &challenge.challenge_id,
                &challenge.payload_bytes,
                &request,
                &run.id,
                &run.organization_id,
                unix_now(),
            )
            .ok_or_else(invalid_server)?;
            let payload = decode_base64url(&checked.payload_b64).ok_or_else(invalid_server)?;
            let wait = remaining(deadline)?.min(SIGN_WAIT);
            let queued = queue_sign_request(SignKind::DeviceProof, payload, checked.expires_at)
                .map_err(queue_failure)?;
            let answer = sign_queue().wait(
                &queued,
                wait.min(deadline.saturating_duration_since(Instant::now())),
            );
            let signature = match answer {
                Some(SignOutcome::Signed(signature)) => signature,
                Some(SignOutcome::NoKey) => return Err(app_key_missing()),
                _ => {
                    sign_queue().cancel(&queued);
                    remaining(deadline)?;
                    return Err(app_unavailable());
                }
            };
            let result = self.agent_call(
                Some(run),
                method,
                &resource,
                body,
                Some(&proof_header(&checked.challenge_id, &signature)),
                deadline,
            );
            match result {
                Ok(value) => return verify_attempt(value, attempt_id),
                Err(error)
                    if !retry
                        && matches!(
                            error.code.as_str(),
                            "device_proof_invalid"
                                | "server_unreachable"
                                | "server_unavailable"
                                | "timed_out"
                        ) =>
                {
                    remaining(deadline)?;
                }
                Err(error) => return Err(error),
            }
        }
        unreachable!("the second send settles the request")
    }

    fn read_attempt(
        &self,
        run: Option<&BoundRun>,
        id: &str,
        deadline: Instant,
    ) -> Result<Value, Failure> {
        if !cloud_uuid(id) {
            return Err(invalid_argument());
        }
        let value = self.agent_call(
            run,
            "GET",
            &format!("connect-attempts/{id}"),
            None,
            None,
            deadline,
        )?;
        verify_attempt(value, Some(id))
    }

    fn cancel(&self, run: &BoundRun, id: &str, deadline: Instant) -> Result<Value, Failure> {
        let mut attempt = self.signed_attempt(run, "DELETE", "cancel", Some(id), None, deadline)?;
        sign_queue().cancel_attempt(id);
        remove_approval(&mut attempt);
        Ok(attempt)
    }

    fn poll(&self, id: &str, expect: &Expect, deadline: Instant) -> Result<Value, Failure> {
        let run = self.bound_run().map_err(server_failure)?;
        let mut attempt = self.read_attempt(Some(&run), id, deadline)?;
        let approval = attempt
            .as_object_mut()
            .and_then(|value| value.remove("approval"));
        require_source(&attempt, expect.source())?;
        if let Expect::AwsAccount(account) = expect {
            if attempt["account_id"]
                .as_str()
                .is_some_and(|bound| bound != account)
            {
                return Err(account_mismatch());
            }
        }
        if attempt["state"] != "cli_approval" {
            sign_queue().cancel_attempt(id);
            return Ok(attempt);
        }
        let Some(approval) = approval.filter(|approval| !approval.is_null()) else {
            return Ok(attempt);
        };
        let device = if matches!(expect, Expect::Gcp(_)) {
            let binding = ottto_core::FileDeviceStore::default()
                .load_with_credential_generation()
                .ok()
                .flatten()
                .ok_or_else(invalid_server)?;
            Some((binding.device.device_id, binding.credential_generation))
        } else {
            None
        };
        let CheckedApproval {
            approval_id,
            payload,
            sign_by,
        } = checked_approval(
            &approval,
            &attempt,
            &ApprovalScope {
                audience: approval_audience(&run.api_base_url),
                organization_id: &run.organization_id,
                attempt_id: id,
                expect,
                device,
            },
        )?;
        let approval_id = approval_id.as_str();
        if sign_by <= unix_now() {
            return Ok(attempt);
        }
        let actions = approval["next_actions"]
            .as_array()
            .ok_or_else(invalid_server)?;
        let browser_url = actions
            .iter()
            .any(|action| matches!(expect, Expect::AwsAccount(_)) && action == "approve_in_browser")
            .then(|| approval["browser_url"].as_str())
            .flatten()
            .and_then(|offered| approval_browser_url(&run.api_base_url, id, offered));
        let native = actions.iter().any(|action| action == "approve_on_mac");
        if native && signer_available() {
            let queued = queue_sign_request(
                SignKind::Approval {
                    attempt_id: id.into(),
                    approval_id: approval_id.into(),
                },
                payload,
                sign_by,
            );
            if let Ok(request) = queued {
                match sign_queue().approval_outcome(&request) {
                    Some(SignOutcome::Signed(signature)) => {
                        let body = approval_body(approval_id, &signature);
                        let response = self.agent_call(
                            Some(&run),
                            "POST",
                            &format!("connect-attempts/{id}/approval"),
                            Some(&body),
                            None,
                            deadline,
                        );
                        match response {
                            Ok(value) => {
                                let mut value = match verify_attempt(value, Some(id)) {
                                    Ok(attempt) => attempt,
                                    Err(_) => self.read_attempt(Some(&run), id, deadline)?,
                                };
                                remove_approval(&mut value);
                                value["approval_accepted"] = json!(true);
                                return Ok(value);
                            }
                            Err(error)
                                if matches!(
                                    error.code.as_str(),
                                    "approval_superseded"
                                        | "approval_conflict"
                                        | "timed_out"
                                        | "server_unreachable"
                                        | "server_unavailable"
                                ) =>
                            {
                                let mut value = self.read_attempt(Some(&run), id, deadline)?;
                                remove_approval(&mut value);
                                return Ok(value);
                            }
                            Err(error) => return Err(error),
                        }
                    }
                    Some(SignOutcome::Declined) => {
                        let mut value = self.cancel(&run, id, deadline)?;
                        // The CLI reads this marked cancel reply as settled, like its own cancel.
                        if value["state"] == "cancelled" {
                            value["code"] = json!("approval_declined");
                        }
                        return Ok(value);
                    }
                    Some(SignOutcome::BiometricUnavailable | SignOutcome::AppUnavailable) => {
                        // Vertex has no browser fallback. Retry the same approval with a fresh prompt.
                        if matches!(expect, Expect::Gcp(_)) {
                            sign_queue().cancel(&request);
                        }
                    }
                    Some(SignOutcome::Superseded | SignOutcome::Expired) => return Ok(attempt),
                    // The queue takes none of these for an approval.
                    Some(SignOutcome::NoKey | SignOutcome::Confirmed | SignOutcome::Stopped) => {}
                    None => {
                        attempt["local_approval"] = json!({"where": "mac", "browser_url": browser_url, "approval_id": approval_id});
                        return Ok(attempt);
                    }
                }
            }
        }
        if let Some(url) = browser_url {
            attempt["local_approval"] =
                json!({"where": "browser", "browser_url": url, "approval_id": approval_id});
            return Ok(attempt);
        }
        if matches!(expect, Expect::Gcp(_)) {
            return Err(Failure::new(
                "mac_app_required",
                "Open Ottto and set up Touch ID if needed. If Touch ID is unavailable right now, open your MacBook lid or try Touch ID again. Then run the same command.",
                "set_up_on_mac",
            ));
        }
        Err(Failure::new(
            "mac_app_required",
            "Approve cloud setup in the Ottto web app.",
            "use_web",
        ))
    }
}

/// A queued approval whose signed facts name this attempt, account and organization.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct CheckedApproval {
    pub(super) approval_id: String,
    /// The server's exact payload bytes, which the app signs unchanged.
    pub(super) payload: Vec<u8>,
    pub(super) sign_by: i64,
}

/// What an approval's signed facts must name.
pub(super) struct ApprovalScope<'a> {
    /// The paired web host of the run's API (`app.ottto.net` for production).
    pub(super) audience: &'a str,
    pub(super) organization_id: &'a str,
    pub(super) attempt_id: &'a str,
    pub(super) expect: &'a Expect,
    pub(super) device: Option<(String, u64)>,
}

/// Checks the R2 `approval` object for the scope's attempt before anything is queued for signing.
pub(super) fn checked_approval(
    approval: &Value,
    attempt: &Value,
    scope: &ApprovalScope<'_>,
) -> Result<CheckedApproval, Failure> {
    let ApprovalScope {
        audience,
        organization_id,
        attempt_id: id,
        expect,
        ref device,
    } = *scope;
    let approval_id = approval["approval_id"]
        .as_str()
        .filter(|id| cloud_uuid(id))
        .ok_or_else(invalid_server)?;
    let payload = approval["payload_b64"]
        .as_str()
        .and_then(decode_base64url)
        .ok_or_else(invalid_server)?;
    let facts: Value = serde_json::from_slice(&payload).map_err(|_| invalid_server())?;
    let target = &facts["target"];
    match expect {
        Expect::AwsAccount(account) => {
            if target["id"] != account.as_str() || attempt["account_id"] != account.as_str() {
                return Err(account_mismatch());
            }
            if target["kind"] != "aws_account" || facts["grant"]["variant"] == "gcp_v3" {
                return Err(invalid_server());
            }
        }
        Expect::Gcp(GcpExpect {
            target: bound,
            setup_code,
        }) => {
            let (device_id, generation) = device.as_ref().ok_or_else(invalid_server)?;
            let (project, account) =
                gcp_export_table(&bound.export_table).ok_or_else(invalid_server)?;
            let metrics: Vec<String> = serde_json::from_value(facts["grant"]["metrics"].clone())
                .map_err(|_| invalid_server())?;
            // The server signs sorted compact JSON. Round-tripping also rejects duplicate keys.
            if bytes(&facts) != payload
                || target["kind"] != "gcp_billing_export"
                || facts["grant"]["variant"] != "gcp_v3"
                || facts["operation"] == "reconnect"
                || facts["device_id"] != device_id.as_str()
                || *generation == 0
                || facts["device_generation"] != *generation
                || attempt["input_revision"].as_u64().is_none()
                || target["export_table"] != bound.export_table
                || target["project_id"] != project
                || target["billing_account_id"] != account
                || target["location"] != bound.location
                || !bound.matches_resources(
                    setup_code,
                    target["pool"].as_str().unwrap_or_default(),
                    target["provider"].as_str().unwrap_or_default(),
                    target["view"].as_str().unwrap_or_default(),
                )
                || !bound.permits_metrics(&metrics)
            {
                return Err(invalid_server());
            }
        }
    }
    let sign_by = approval["sign_by"]
        .as_str()
        .and_then(|date| OffsetDateTime::parse(date, &Rfc3339).ok())
        .map(OffsetDateTime::unix_timestamp)
        .ok_or_else(invalid_server)?;
    let operation = facts["operation"].as_str().ok_or_else(invalid_server)?;
    if facts["v"] != "ottto.cloud_connect.approval.v4"
        || facts["aud"] != audience
        || facts["source"] != expect.source()
        || facts["org_id"] != organization_id
        || facts["attempt_id"] != id
        || facts["approval_id"] != approval_id
        || facts["input_revision"] != attempt["input_revision"]
        || facts["sign_by"] != sign_by
        || !matches!(operation, "connect" | "reconnect" | "replace")
        || !facts.get("replaces").is_some_and(|replaces| {
            if operation == "replace" {
                replaces.is_object()
            } else {
                replaces.is_null()
            }
        })
    {
        return Err(invalid_server());
    }
    Ok(CheckedApproval {
        approval_id: approval_id.into(),
        payload,
        sign_by,
    })
}

/// The R5 body: the approval ID and the app's signature over the payload bytes, unpadded
/// base64url.
pub(super) fn approval_body(approval_id: &str, signature: &[u8]) -> Vec<u8> {
    bytes(&json!({"approval_id": approval_id, "signature": encode_base64url(signature)}))
}

/// The browser approval link for attempt `id`: the server's link only when it is the approval
/// page on the web origin paired with this run's API (or that page's path), rebuilt from the
/// compiled origin.
pub(super) fn approval_browser_url(api_base_url: &str, id: &str, offered: &str) -> Option<String> {
    let (_, web) = claim_origin_pair(api_base_url)?;
    let path = format!("/connections/cloud-approve?attempt={id}");
    (offered == path || offered.strip_prefix(web) == Some(path.as_str()))
        .then(|| format!("{web}{path}"))
}

fn account_mismatch() -> Failure {
    Failure::new(
        "account_mismatch",
        "The approval is for a different AWS account.",
        "restart",
    )
}
