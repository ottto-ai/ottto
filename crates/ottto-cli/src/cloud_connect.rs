//! Cloud setup orchestration and CLI output.

mod aws;
mod confirm;
mod gcp;
mod stack;

use self::aws::Aws;
use self::stack::{CleanupReference, Plan, Reconcile};
use crate::{
    compact_json, final_payload_event, pretty_json, sanitize_for_terminal, CloudCommand,
    CloudConnectArgs, CloudStatusArgs, Invocation, OutputMode,
};
use ottto_protocol::{
    cloud_uuid, expected_local_control_protocol_version, CliError, CliErrorCode,
    CloudConnectEnsure, CloudConnectFailure as Failure, CloudConnectSubmit, Expect,
    LocalControlCommand as Command, LocalControlRequest, RedactedValue,
    CLOUD_CONNECT_MAX_TIMEOUT_MS,
};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

const SCHEMA: &str = "ottto.cloud_connect.cli.v1";
const POLL_INTERVAL: Duration = Duration::from_secs(3);
const CANCEL_TIMEOUT: Duration = Duration::from_secs(120);

pub(super) fn run(invocation: Invocation, command: CloudCommand) -> i32 {
    match command {
        CloudCommand::Status(CloudStatusArgs { attempt: None, .. }) => crate::run(invocation),
        CloudCommand::Status(CloudStatusArgs {
            attempt: Some(id), ..
        }) => {
            let deadline = Instant::now() + Duration::from_secs(30);
            let reply = call(&invocation, deadline, |timeout_ms| {
                Command::CloudConnectStatus {
                    attempt_id: Some(id.clone()),
                    timeout_ms,
                }
            });
            let mut result = ResultState {
                attempt_id: Some(id),
                ..ResultState::default()
            };
            match reply {
                Ok(value) => {
                    result.account_id = string(&value, "account_id").map(str::to_owned);
                    result.record_state(&value);
                    result.web_url = web_url(&value);
                    result.cleanup =
                        ended_cleanup(&value, None, Reply::Read, invocation.output_mode);
                    result.finish(
                        &invocation,
                        None,
                        None,
                        Some("Cloud setup status."),
                        Some(&value),
                    )
                }
                Err(error) => result.finish(&invocation, Some(error), None, None, None),
            }
        }
        CloudCommand::Connect(mut args) => {
            let deadline = Instant::now() + Duration::from_secs(args.timeout);
            let mut result = ResultState {
                source: Some(args.source.slug()),
                ..ResultState::default()
            };
            let mut error = connect(&invocation, &mut args, deadline, &mut result).err();
            let resume = error
                .as_mut()
                .and_then(|error| resume_after(&args, invocation.output_mode, error, &result));
            result.finish(
                &invocation,
                error,
                resume,
                Some(if args.source.slug() == "vertex" {
                    "Google Vertex AI billing is connected."
                } else {
                    "Amazon Bedrock billing is connected."
                }),
                None,
            )
        }
        CloudCommand::Cancel(args) => {
            if args
                .profile
                .as_deref()
                .is_some_and(|profile| !aws::profile_valid(profile))
            {
                return ResultState::default().finish(
                    &invocation,
                    Some(invalid_profile()),
                    None,
                    None,
                    None,
                );
            }
            let deadline = Instant::now() + CANCEL_TIMEOUT;
            let mut result = ResultState {
                source: args.undo.then_some("vertex"),
                attempt_id: Some(args.attempt.clone()),
                ..ResultState::default()
            };
            let reply = call(&invocation, deadline, |timeout_ms| {
                Command::CloudConnectCancel {
                    attempt_id: args.attempt.clone(),
                    timeout_ms,
                }
            });
            let settled = reply.and_then(|value| {
                result.account_id = string(&value, "account_id").map(str::to_owned);
                result.record_state(&value);
                result.web_url = web_url(&value);
                result.cleanup = ended_cleanup(
                    &value,
                    args.profile.as_deref(),
                    Reply::Settled,
                    invocation.output_mode,
                );
                if args.undo {
                    gcp::undo(&value, &args.attempt, invocation.output_mode)?;
                    result.cleanup = None;
                }
                Ok(())
            });
            match settled {
                Ok(()) => {
                    let message = match result.state.as_deref() {
                        _ if args.undo => "Vertex setup removed.",
                        Some("cancelled") => "Cloud setup cancelled.",
                        Some("expired") => "This cloud setup has already expired.",
                        Some("saved") => "This setup has already saved the connection.",
                        _ => "Cloud setup finished.",
                    };
                    result.finish(&invocation, None, None, Some(message), None)
                }
                Err(error) if args.undo && error.code == "gcp_setup_refused" => {
                    result.cleanup = None;
                    result.finish(&invocation, Some(error), None, None, None)
                }
                Err(error) => {
                    let mut argv = vec!["ottto", "cloud", "cancel", "--attempt"]
                        .into_iter()
                        .map(str::to_owned)
                        .collect::<Vec<_>>();
                    argv.push(args.attempt);
                    // An unsuccessful cancel cannot authorize deletion. Retry settlement
                    // only, even if the original command requested undo.
                    add_profile_flag(&mut argv, args.profile.as_deref());
                    add_output_flags(&mut argv, invocation.output_mode);
                    result.finish(&invocation, Some(error), Some(argv), None, None)
                }
            }
        }
    }
}

#[derive(Default)]
struct ResultState {
    source: Option<&'static str>,
    target: Option<Value>,
    older_access_instructions: Option<String>,
    monitoring: Option<Value>,
    choices: Vec<String>,
    attempt_id: Option<String>,
    account_id: Option<String>,
    state: Option<String>,
    /// This attempt's own stack, once a settling write or a read says it ended.
    cleanup: Option<Value>,
    /// The predecessor this request ended on restart: a different stack, kept apart so this
    /// attempt ending in the same run never hides it.
    predecessor_cleanup: Option<Value>,
    browser_url: Option<String>,
    known_stack: Option<String>,
    profile: Option<String>,
    /// The R1 `client_request_id` once sent: a rerun with it reads the same attempt back.
    request_id: Option<String>,
    /// The connections page on the web origin the service paired with this Mac's Ottto API.
    web_url: Option<String>,
    /// A read of this run's attempt failed: the resumed run's first read (`--attempt`), or a
    /// poll the server answered `attempt_not_found`.
    read_failed: bool,
}

impl ResultState {
    fn record_state(&mut self, attempt: &Value) {
        // The attempt's own source wins over what the command implied.
        self.source = match string(attempt, "source") {
            Some("bedrock") => Some("bedrock"),
            Some("vertex") => Some("vertex"),
            _ => self.source,
        };
        self.state = string(attempt, "state").map(str::to_owned);
        if attempt["source"] == "vertex" && attempt["state"] == "saved" {
            self.older_access_instructions =
                string(attempt, "older_access_instructions").map(str::to_owned);
        }
    }

    /// Only a page on the web origin the service paired with this Mac's API; with no such origin
    /// known (an old or unreachable service) the user gets the message alone.
    fn connect_url<'a>(&'a self, action: &str, error: Option<&'a Failure>) -> Option<&'a str> {
        match action {
            "approve_in_browser" => self.browser_url.as_deref(),
            "use_web" => error
                .and_then(|error| error.connect_url.as_deref())
                .or(self.web_url.as_deref()),
            _ => None,
        }
    }

    fn finish(
        self,
        invocation: &Invocation,
        error: Option<Failure>,
        resume: Option<Vec<String>>,
        message: Option<&str>,
        status_payload: Option<&Value>,
    ) -> i32 {
        let exit_code = error.as_ref().map_or(0, exit_code);
        let payload = self.payload(
            invocation.output_mode,
            error.as_ref(),
            resume,
            message,
            status_payload,
        );
        match invocation.output_mode {
            OutputMode::Json => println!("{}", pretty_json(&payload)),
            OutputMode::Ndjson => println!(
                "{}",
                compact_json(&final_payload_event(
                    &invocation.request.request_id,
                    exit_code,
                    payload,
                ))
            ),
            OutputMode::Human => {
                let message = payload["message"].as_str().unwrap_or_default();
                println!("{}", sanitize_for_terminal(message));
                if let Some(instructions) = &self.older_access_instructions {
                    println!("{}", sanitize_for_terminal(instructions));
                }
                if let Some(state) = payload["status"]
                    .as_str()
                    .filter(|_| status_payload.is_some())
                {
                    println!("Status       {}", sanitize_for_terminal(state));
                }
                if let Some(id) = &self.attempt_id {
                    println!("Attempt      {}", sanitize_for_terminal(id));
                }
                if let Some(url) = payload["connect_url"].as_str() {
                    println!("{url}");
                }
                if let Some(command) = argv_line(&payload["resume"]["argv"]) {
                    println!("Resume       {command}");
                }
                if let Some(command) = argv_line(&payload["status_argv"]) {
                    println!("Check        {command}");
                }
                print_cleanup(&payload["cleanup"], "Cleanup      ");
                // Printed once when `cleanup` already carries it (see `payload`).
                if payload["predecessor_cleanup"] != payload["cleanup"] {
                    print_cleanup(&payload["predecessor_cleanup"], "Old setup    ");
                }
            }
        }
        exit_code
    }

    /// The final result object every output mode is built from.
    fn payload(
        &self,
        mode: OutputMode,
        error: Option<&Failure>,
        resume: Option<Vec<String>>,
        message: Option<&str>,
        status_payload: Option<&Value>,
    ) -> Value {
        // An unsettled attempt may still save its stack: point at its status, never at a delete.
        let status_argv = error.and(self.attempt_id.as_deref()).map(|id| {
            let mut argv: Vec<String> = ["ottto", "cloud", "status", "--attempt", id]
                .into_iter()
                .map(str::to_owned)
                .collect();
            add_output_flags(&mut argv, mode);
            argv
        });
        let action = error.map_or("none", |error| error.next_action.as_str());
        let message = error.map_or_else(
            || message.unwrap_or_default(),
            |error| error.message.as_ref(),
        );
        let connect_url = self.connect_url(action, error);
        let mut output = json!({
            "schema_version": SCHEMA,
            "status": self.state.as_deref().unwrap_or(if error.is_some() { "failed" } else { "connected" }),
            "source": self.source,
            "attempt_id": self.attempt_id,
            "account_id": self.account_id,
            "code": error.map(|error| &error.code),
            "reason": error.and_then(|error| error.reason.as_ref()),
            "retryable": error.is_some_and(|error| error.retryable),
            "retry_after_seconds": error.and_then(|error| error.retry_after_seconds),
            "next_action": action,
            "message": message,
            "connect_url": connect_url,
            "resume": resume.map(|argv| json!({"argv": argv})),
            "status_argv": status_argv,
            "stack_id": self.known_stack,
            // v1 compatibility: a reader that knows only `cleanup` still gets the predecessor's
            // stack when this attempt has no cleanup of its own, as before `predecessor_cleanup`.
            "cleanup": self.cleanup.as_ref().or(self.predecessor_cleanup.as_ref()),
            "predecessor_cleanup": self.predecessor_cleanup,
            "attempt": status_payload,
        });
        // Status already includes the original attempt and its instructions.
        if let (None, Some(text)) = (status_payload, &self.older_access_instructions) {
            output["older_access_instructions"] = json!(text);
        }
        if let Some(monitoring) = &self.monitoring {
            output["monitoring"] = monitoring.clone();
        }
        if let Some(target) = &self.target {
            output["target"] = target.clone();
        }
        if !self.choices.is_empty() || error.is_some_and(|e| e.code == "table_choice_needed") {
            output["choices"] = json!(self.choices);
        }
        output
    }
}

fn print_cleanup(cleanup: &Value, label: &str) {
    if let Some(command) = argv_line(&cleanup["argv"]) {
        println!("{label}{command}");
    }
    if let Some(message) = cleanup["message"].as_str() {
        println!("{}", sanitize_for_terminal(message));
    }
    if let Some(command) = argv_line(&cleanup["settle_argv"]) {
        println!("Settle       {command}");
    }
}

fn argv_line(value: &Value) -> Option<String> {
    let argv = value.as_array()?;
    let argv: Option<Vec<_>> = argv.iter().map(Value::as_str).collect();
    Some(argv?.join(" "))
}

fn string<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value[key].as_str()
}

fn call(
    invocation: &Invocation,
    deadline: Instant,
    command: impl Fn(u64) -> Command,
) -> Result<Value, Failure> {
    let (request, until) = budgeted(invocation, deadline, &command).ok_or_else(timed_out)?;
    // A send after a cold auto-start rebuilds the request from what is left of the deadline.
    let retry = || {
        budgeted(invocation, deadline, &command)
            .map(|(request, until)| (request, crate::ExchangeBound::Until(until)))
    };
    let bound = crate::ExchangeBound::Until(until);
    let response =
        crate::request_with_autostart_budget(invocation, &request, bound, Some(deadline), &retry)
            .map_err(|error| request_failure(error, deadline))?;
    if !response.ok {
        return Err(response.error.map_or_else(invalid_server, daemon_failure));
    }
    let mut value = response.payload.ok_or_else(invalid_server)?;
    if let Some(error) = value
        .as_object_mut()
        .and_then(|value| value.remove("cloud_error"))
    {
        let error = serde_json::from_value(error).map_err(|_| invalid_server())?;
        return Err(normalize_error(error));
    }
    Ok(value)
}

/// A failed exchange after the deadline reads as a timeout, except a socket
/// path refusal: that is final and keeps its own code and exit status.
fn request_failure(error: CliError, deadline: Instant) -> Failure {
    if error.code != CliErrorCode::UnsafeSocketPath && Instant::now() >= deadline {
        timed_out()
    } else {
        daemon_failure(error)
    }
}

/// The service's own cap on a cloud command's `timeout_ms`.
const COMMAND_BUDGET: Duration = Duration::from_millis(CLOUD_CONNECT_MAX_TIMEOUT_MS);

/// How long an exchange may outlast its command's budget: the service starts that budget only
/// once it has read the request (after any wait for its state), and answers a timeout itself at
/// the end of it. The CLI keeps reading long enough for that answer to arrive.
const REPLY_GRACE: Duration = Duration::from_secs(15);

/// The request for one send and the instant its exchange must end, from one clock reading.
///
/// - The command's own `timeout_ms` is the time left before `deadline`, at most 90 s.
/// - The exchange ends at the earlier of `deadline` and that budget plus [`REPLY_GRACE`], but is
///   never shorter than the legacy client's per-read timeout for the same command when the
///   deadline allows it. The feature-status read (`cloud_status`, which waits on the service's
///   state and on the Ottto server) so gets the full 180 s that `ottto cloud status` gets.
///
/// `None` once the deadline passed.
fn budgeted(
    invocation: &Invocation,
    deadline: Instant,
    command: &impl Fn(u64) -> Command,
) -> Option<(LocalControlRequest, Instant)> {
    let now = Instant::now();
    let left = deadline.checked_duration_since(now)?;
    if left.is_zero() {
        return None;
    }
    let budget = left.min(COMMAND_BUDGET);
    let mut request = invocation.request.clone();
    request.command = command(budget.as_millis() as u64);
    request.protocol_version = expected_local_control_protocol_version(&request.command);
    let exchange = (budget + REPLY_GRACE)
        .max(crate::control_socket_timeout(&request.command))
        .min(left);
    Some((request, now + exchange))
}

fn invalid_profile() -> Failure {
    Failure::new(
        "invalid_argument",
        "Use a valid AWS CLI profile name.",
        "fix_flags",
    )
}

fn daemon_unavailable() -> Failure {
    Failure::new(
        "daemon_unavailable",
        "Start the Ottto app and run this command again.",
        "open_app",
    )
}

/// [`daemon_unavailable`] with what went wrong: `reason` is the failed step and how (for
/// example `connect: connection refused (ECONNREFUSED)` or `read: timed out (deadline
/// passed)`), and the message repeats it with any autostart failure. All of these are path-free
/// summaries (`add_cause_details`); the raw error text, which can name the socket or LaunchAgent
/// path, is never copied here. A service that accepted the connection is running, so the user is
/// asked to run the command again (retryable), not to start the app.
fn daemon_unavailable_because(error: &CliError) -> Failure {
    let detail = |key: &str| match error.details.get(key) {
        Some(RedactedValue::String(value)) => Some(value.as_str()),
        _ => None,
    };
    let mut failure = if detail("stage").is_some_and(|stage| stage != "connect") {
        let mut failure = Failure::new(
            "daemon_unavailable",
            "The Ottto service is running but did not answer. Run this command again.",
            "run_again",
        );
        failure.retryable = true;
        failure
    } else {
        daemon_unavailable()
    };
    let Some(cause) = detail("cause") else {
        return failure;
    };
    let mut message = format!("{} Cause: {cause}.", failure.message);
    if let Some(autostart) = detail("autostart") {
        message.push_str(&format!(" Starting the service: {autostart}."));
    }
    failure.reason = Some(cause.into());
    failure.message = message.into();
    failure
}

fn service_outdated() -> Failure {
    Failure::new(
        "service_outdated",
        "Update the Ottto app or connect on the web.",
        "use_web",
    )
}

/// The server refuses even the status read to anyone but an admin, there without a reason code.
fn refused_for_role(error: &CliError) -> bool {
    match error.details.get("reason_code") {
        Some(RedactedValue::String(reason)) => reason == "not_org_admin",
        Some(_) => false,
        None => {
            matches!(
                error.details.get("status"),
                Some(RedactedValue::Number(403))
            ) && matches!(
                error.details.get("endpoint"),
                Some(RedactedValue::String(endpoint)) if endpoint.contains("/local-client/cloud/status")
            )
        }
    }
}

fn daemon_failure(error: CliError) -> Failure {
    let code = match error.code {
        CliErrorCode::InvalidRequest
            if error
                .message
                .contains("unsupported local control protocol_version")
                || error.message.contains("unknown variant `cloud_connect_") =>
        {
            return service_outdated();
        }
        CliErrorCode::InvalidRequest if error.message.contains("connected to Ottto") => {
            return Failure::new("not_paired", "Pair this Mac with Ottto first.", "pair_mac");
        }
        CliErrorCode::DaemonUnavailable => return daemon_unavailable_because(&error),
        CliErrorCode::BackendRejected if refused_for_role(&error) => {
            return Failure::new(
                "not_org_admin",
                "Only a workspace admin can connect a cloud account.",
                "ask_admin",
            );
        }
        CliErrorCode::UnsafeSocketPath => {
            let mut failure = Failure::new(
                "unsafe_socket_path",
                "Ottto refused the local service socket path.",
                "none",
            );
            if let Some(RedactedValue::String(cause)) = error.details.get("cause") {
                failure.reason = Some(cause.as_str().into());
            }
            return failure;
        }
        CliErrorCode::LocalAuthFailed => "local_auth_failed",
        CliErrorCode::LocalClientNotTrusted => "local_client_not_trusted",
        CliErrorCode::PermissionDenied => "permission_denied",
        CliErrorCode::TimedOut => return timed_out(),
        _ => return invalid_server(),
    };
    Failure::new(code, &error.message, "none")
}

fn connect(
    invocation: &Invocation,
    args: &mut CloudConnectArgs,
    deadline: Instant,
    result: &mut ResultState,
) -> Result<(), Failure> {
    if args.source.slug() == "vertex" {
        return gcp::connect(invocation, &mut args.0, deadline, result);
    }
    if args
        .profile
        .as_deref()
        .is_some_and(|profile| !aws::profile_valid(profile))
    {
        return Err(invalid_profile());
    }
    // A rerun with the same request ID and flags reads the same attempt back, whatever happened
    // to the first reply, so a retry never starts a second stack.
    let client_request_id = match &args.request_id {
        Some(id) => id.clone(),
        None => new_request_id()?,
    };
    result.request_id = Some(client_request_id.clone());
    progress(invocation, "checking_ottto", json!({}));
    let features = call(invocation, deadline, |_| Command::CloudStatus {
        source: Some("bedrock".into()),
    })?;
    result.web_url = web_url(&features);
    check_workspace(&features)?;
    let confirmed = check_mac(&features).is_ok();
    // The server says this again for every request. Say it before a person is asked for anything.
    if !confirmed && args.attempt.is_none() && args.request_id.is_none() && !args.reconnect {
        already_connected(&features)?;
    }

    let verbose = args.verbose
        && invocation.output_mode == OutputMode::Human
        && std::io::IsTerminal::is_terminal(&std::io::stderr());
    let aws = Aws::resolve(args.profile.clone(), verbose, deadline)?;
    result.profile = args.profile.clone();
    let mut session = aws.export(deadline)?;
    let account = aws.identity(&session, deadline)?;
    result.account_id = Some(account.clone());
    let expect = Expect::AwsAccount(account.clone());
    progress(invocation, "aws_identity", json!({"account_id": account}));

    // A resumed request first reads the attempt it reached. Once that attempt saved or ended, the
    // rerun reports it and never sends the request again: a server that did not record this
    // request against the attempt it resumed would otherwise read it as new.
    let mut resumed = None;
    if let Some(id) = &args.attempt {
        result.attempt_id = Some(id.clone());
        let attempt = call(invocation, deadline, |timeout_ms| {
            Command::CloudConnectStatus {
                attempt_id: Some(id.clone()),
                timeout_ms,
            }
        })
        .inspect_err(|_| result.read_failed = true)?;
        if matches!(
            attempt["state"].as_str(),
            Some("saved" | "expired" | "cancelled")
        ) {
            return poll(invocation, deadline, result, attempt, id, &expect);
        }
        resumed = Some(attempt);
    }

    // Everything that needs no person is settled first, so a person is asked last and once.
    let confirm = || {
        if let Some(attempt) = &resumed {
            require_account(attempt, &account)?;
        }
        confirm_this_mac(invocation, deadline)
    };
    if !confirmed {
        confirm()?;
    }
    let body = CloudConnectEnsure {
        source: args.source.slug().into(),
        reconnect: args.reconnect,
        restart: args.restart,
        metrics: args.reads_metrics(),
        client_request_id,
        observed_aws_account_id: Some(account.clone()),
        gcp_target: None,
    };
    let ensure = || {
        call(invocation, deadline, |timeout_ms| {
            Command::CloudConnectEnsure {
                body: body.clone(),
                timeout_ms,
            }
        })
    };
    let mut attempt = match ensure() {
        // The server has a key for this Mac but the app does not, for example on a new Mac set up
        // from an old one: keys are never copied. Nothing was sent, so confirm and send it once.
        Err(error) if confirmed && app_key_missing(&error) => {
            confirm()?;
            ensure()?
        }
        reply => reply?,
    };
    result.state = string(&attempt, "state").map(str::to_owned);
    result.web_url = web_url(&attempt).or(result.web_url.take());
    if let Some(id) = string(&attempt, "attempt_id").filter(|id| cloud_uuid(id)) {
        result.attempt_id = Some(id.to_owned());
    }
    // The predecessor this request ended on restart is over and never saved, whatever became of
    // the attempt it opened: report it on every reply, a saved readback included, in its own slot
    // so this attempt's own cleanup later in the run never replaces it.
    if let Some(cleanup) = predecessor_cleanup(
        &attempt,
        args.profile.as_deref(),
        &account,
        invocation.output_mode,
    ) {
        result.predecessor_cleanup = Some(cleanup);
    }
    if let Some(outcome) = ensure_settled(&attempt, result) {
        return outcome;
    }
    let id = string(&attempt, "attempt_id")
        .filter(|id| cloud_uuid(id))
        .ok_or_else(invalid_server)?
        .to_owned();
    result.attempt_id = Some(id.clone());
    require_account(&attempt, &account)?;
    progress(
        invocation,
        "attempt_ready",
        json!({"attempt_id": id, "account_id": account}),
    );
    // A failure only a restart fixes is reported before any AWS work.
    if matches!(
        attempt["state"].as_str(),
        Some("cli_pending" | "cli_failed")
    ) && attempt["next_action"] != "restart"
    {
        let methods = attempt["approval_methods"]
            .as_array()
            .filter(|methods| !methods.is_empty())
            .ok_or_else(|| {
                Failure::new(
                    "no_approval_method",
                    "Set up Touch ID or a passkey to approve cloud setup.",
                    "use_web",
                )
            })?;
        if !methods
            .iter()
            .all(|method| method == "mac" || method == "browser")
        {
            return Err(invalid_server());
        }
        let native = methods.iter().any(|method| method == "mac");
        let mut plan: Plan =
            serde_json::from_value(attempt["aws"].take()).map_err(|_| invalid_server())?;
        plan.check(args.reads_metrics())?;
        let plan_lines = plan_lines(&attempt, args.reads_metrics());
        let revision = attempt["input_revision"]
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .filter(|value| *value <= i32::MAX as u32)
            .ok_or_else(invalid_server)?;
        progress(
            invocation,
            "plan",
            json!({
                "stack_name": plan.stack_name, "account_id": account, "metrics": args.reads_metrics(),
                "where": if native { "mac" } else { "browser" }, "plan": plan_lines,
            }),
        );
        if invocation.output_mode == OutputMode::Human {
            println!("Connect Amazon Bedrock billing to Ottto");
            println!("Workspace    {}", plan.workspace());
            println!("AWS account  {}", display_account(&account));
            if let Some(profile) = &args.profile {
                println!("AWS profile  {profile}");
            }
            println!(
                "In AWS       Creates stack {} in us-east-1 with one read-only role.",
                plan.stack_name
            );
            for line in &plan_lines {
                println!("{}", sanitize_for_terminal(line));
            }
            println!(
                "{}",
                if native {
                    "Next, approve saving with Touch ID."
                } else {
                    "Next, approve saving with your browser passkey."
                }
            );
        }
        let stack = Reconcile {
            aws: &aws,
            session: &mut session,
            plan: &plan,
            account: &account,
            deadline,
            known_stack: &mut result.known_stack,
        }
        .run(|| {
            progress(
                invocation,
                "stack_creating",
                json!({"stack_name": plan.stack_name}),
            )
        })?;
        progress(invocation, "stack_ready", json!({"attempt_id": id}));
        let body = CloudConnectSubmit::Aws {
            input_revision: revision,
            account_id: account.clone(),
            stack_id: stack,
            request_id: new_request_id()?,
        };
        attempt = call(invocation, deadline, |timeout_ms| {
            Command::CloudConnectSubmit {
                attempt_id: id.clone(),
                body: body.clone(),
                timeout_ms,
            }
        })?;
        progress(invocation, "submitted", json!({"attempt_id": id}));
    }
    poll(invocation, deadline, result, attempt, &id, &expect)
}

/// Describe the selected grant before creating the stack, including with older servers.
fn plan_lines(attempt: &Value, metrics: bool) -> Vec<String> {
    let mut lines: Vec<String> = attempt["plan"]
        .as_array()
        .map(|lines| {
            lines
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if lines.is_empty() {
        lines = vec![
            "Ottto reads Bedrock cost. AWS billing access cannot be limited to one service.".into(),
            format!(
                "CloudWatch usage numbers are {}.",
                if metrics { "included" } else { "off" }
            ),
        ];
    }
    if metrics {
        lines.push("The default role can read all CloudWatch metrics in your account, including metrics CloudWatch shares from linked accounts, so use --billing-only for cost only.".into());
    }
    lines
}

fn check_features(status: &Value) -> Result<(), Failure> {
    check_workspace(status)?;
    check_mac(status)
}

/// Whether this workspace, app and Mac can connect at all, confirmed or not.
fn check_workspace(status: &Value) -> Result<(), Failure> {
    let agent = status["agent_connect"].as_object().ok_or_else(|| {
        Failure::new(
            "server_unsupported",
            "This Ottto server does not support command-line setup.",
            "use_web",
        )
    })?;
    if agent.get("enabled").and_then(Value::as_bool) != Some(true) {
        return Err(Failure::new(
            "cli_connect_disabled",
            "Command-line setup is unavailable for this workspace.",
            "use_web",
        ));
    }
    if status["signer"] != "available" {
        return Err(Failure::new(
            "signer_unavailable",
            "The release Ottto app is required to connect from this Mac.",
            "use_web",
        ));
    }
    Ok(())
}

/// Whether the server has a key a person confirmed for this Mac.
fn check_mac(status: &Value) -> Result<(), Failure> {
    if status["agent_connect"]["keys"]["device"] != true {
        let mut error = Failure::new(
            "keys_not_enrolled",
            "This Mac is not confirmed for cloud connect.",
            "set_up_on_mac",
        );
        error.reason = string(&status["agent_connect"]["keys"], "reason").map(Into::into);
        return Err(error);
    }
    Ok(())
}

/// The setup is for the AWS account this command is signed in to.
fn require_account(attempt: &Value, account: &str) -> Result<(), Failure> {
    if attempt["account_id"] != account {
        return Err(Failure::new(
            "account_mismatch",
            "Sign in to the AWS account for this setup.",
            "restart",
        ));
    }
    Ok(())
}

fn already_connected(status: &Value) -> Result<(), Failure> {
    let connected = status["accounts"].as_array().is_some_and(|accounts| {
        accounts.iter().any(|account| {
            account["source"] == "bedrock"
                && account["scope"] == "organization"
                && account["is_active"] == true
        })
    });
    if connected {
        return Err(reconnect_required());
    }
    Ok(())
}

fn reconnect_required() -> Failure {
    Failure::new(
        "reconnect_required",
        "Bedrock is already connected. Add --reconnect to replace it.",
        "fix_flags",
    )
}

/// Has a person confirm this Mac. The app's word alone is not enough: go on only when the server
/// has the key.
fn confirm_this_mac(invocation: &Invocation, deadline: Instant) -> Result<(), Failure> {
    confirm::confirm_mac(invocation, deadline)?;
    let features = call(invocation, deadline, |_| Command::CloudStatus {
        source: Some("bedrock".into()),
    })?;
    confirmed_by_server(&features)?;
    progress(invocation, "mac_confirmed", json!({}));
    Ok(())
}

fn confirmed_by_server(status: &Value) -> Result<(), Failure> {
    check_mac(status).map_err(|_| confirm::check_stopped())
}

fn app_key_missing(error: &Failure) -> bool {
    error.code == "keys_not_enrolled" && error.reason.as_deref() == Some("app_key_missing")
}

fn poll_command(id: &str, expect: &Expect, timeout_ms: u64) -> Command {
    let (observed_aws_account_id, gcp_expect) = match expect {
        Expect::AwsAccount(account) => (Some(account.clone()), None),
        Expect::Gcp(gcp) => (None, Some(gcp.clone())),
    };
    Command::CloudConnectPoll {
        attempt_id: id.into(),
        observed_aws_account_id,
        gcp_expect,
        timeout_ms,
    }
}

fn poll(
    invocation: &Invocation,
    deadline: Instant,
    result: &mut ResultState,
    mut attempt: Value,
    id: &str,
    expect: &Expect,
) -> Result<(), Failure> {
    let mut last_stage = String::new();
    let mut last_approval = Value::Null;
    let mut approved = false;
    loop {
        let state = string(&attempt, "state").ok_or_else(invalid_server)?;
        if attempt["source"] != expect.source() {
            return Err(invalid_server());
        }
        result.web_url = web_url(&attempt).or(result.web_url.take());
        if matches!(expect, Expect::AwsAccount(id) if attempt["account_id"] != id.as_str()) {
            return Err(Failure::new(
                "account_mismatch",
                "The setup is for a different AWS account.",
                "restart",
            ));
        }
        result.record_state(&attempt);
        let stage = match state {
            "saved" | "connected" => return Ok(()),
            "cli_failed" | "cancelled" | "expired" => {
                // The service's own cancel after a declined approval is a settling write; any
                // other reply here is a read, which may race a save.
                let reply = if state == "cancelled" && attempt["code"] == "approval_declined" {
                    Reply::Settled
                } else {
                    Reply::Read
                };
                let profile = result.profile.as_deref();
                if let Some(cleanup) =
                    ended_cleanup(&attempt, profile, reply, invocation.output_mode)
                {
                    result.cleanup = Some(cleanup);
                }
                let code = string(&attempt, "code").unwrap_or(state);
                let message = string(&attempt, "message")
                    .unwrap_or("Cloud setup ended. Run the command again.");
                if expect.source() == "vertex" && attempt["next_action"] == "use_web" {
                    return Err(Failure::new(code, message, "use_web"));
                }
                let action = if attempt["next_action"] == "restart" {
                    "restart"
                } else {
                    "run_again"
                };
                return Err(normalize_error(Failure::new(code, message, action)));
            }
            "cli_pending" => {
                return Err(Failure::new(
                    "attempt_changed",
                    "The setup changed. Run the command again.",
                    "run_again",
                ))
            }
            "cli_ready" => {
                if !approved && (attempt["approval_accepted"] == true || last_approval.is_object())
                {
                    approved = true;
                    progress(invocation, "approved", json!({"attempt_id": id}));
                }
                if approved {
                    "saving"
                } else {
                    "checking_access"
                }
            }
            "cli_approval" => {
                if expect.source() == "vertex" && attempt["next_action"] == "set_up_on_mac" {
                    return Err(gcp::app_required());
                }
                if attempt["next_action"] == "use_web" {
                    return Err(Failure::new(
                        "no_approval_method",
                        "Approve cloud setup on the Ottto website.",
                        "use_web",
                    ));
                }
                let local = &attempt["local_approval"];
                if local.is_object() && *local != last_approval {
                    last_approval = local.clone();
                    result.browser_url = string(local, "browser_url").map(str::to_owned);
                    progress(invocation, "approval_required", local.clone());
                    if invocation.output_mode == OutputMode::Human {
                        if local["where"] == "mac" {
                            println!(
                                "Approve saving this connection in the Ottto app with Touch ID."
                            );
                        }
                        if let Some(url) = &result.browser_url {
                            println!("Approve with a passkey at {url}");
                        }
                    }
                }
                "approval_required"
            }
            _ => return Err(invalid_server()),
        };
        if stage != last_stage && stage != "approval_required" {
            progress(invocation, stage, json!({"attempt_id": id}));
        }
        last_stage = stage.into();
        let mut delay = POLL_INTERVAL;
        loop {
            if let Err(error) = sleep_until(deadline, delay) {
                return Err(approval_timeout(result, error));
            }
            match call(invocation, deadline, |timeout_ms| {
                poll_command(id, expect, timeout_ms)
            }) {
                Ok(value) => {
                    attempt = value;
                    break;
                }
                Err(error) if error.retry_after_seconds.is_some() => {
                    delay =
                        Duration::from_secs(error.retry_after_seconds.unwrap_or(3).clamp(1, 1200));
                }
                Err(error) => {
                    result.read_failed |= error.code == "attempt_not_found";
                    return Err(approval_timeout(result, error));
                }
            }
        }
    }
}

fn approval_timeout(result: &ResultState, error: Failure) -> Failure {
    if error.code == "timed_out"
        && result.state.as_deref() == Some("cli_approval")
        && result.browser_url.is_some()
    {
        return Failure::new(
            "approval_required",
            "Approve saving your connection in the browser.",
            "approve_in_browser",
        );
    }
    error
}

/// How a reply was produced, which decides whether its cleanup material is final.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reply {
    /// R1: may name the predecessor this request ended on restart.
    Ensure,
    /// A cancel write, which settles the attempt under the server's lock first.
    Settled,
    /// A plain read. It can report a lapsed attempt as `expired` while a save is still
    /// committing, so it never yields a delete command.
    Read,
}

/// A delete command or note for a stack only when a settling write says its attempt ended without
/// saving: in an ensure reply, the predecessor it ended on restart (another attempt); in a cancel
/// reply, the attempt itself once `expired` or `cancelled`. A read of an ended attempt points at
/// `ottto cloud cancel`, which settles it and then names the stack if it never saved.
fn ended_cleanup(
    value: &Value,
    profile: Option<&str>,
    reply: Reply,
    mode: OutputMode,
) -> Option<Value> {
    if value["source"] == "vertex" {
        return gcp::cleanup(value, reply, mode);
    }
    let reference: CleanupReference =
        serde_json::from_value(value["ended_attempt_cleanup"].clone()).ok()?;
    let own = value["attempt_id"].as_str() == Some(reference.attempt_id.as_str());
    let ended = matches!(value["state"].as_str(), Some("expired" | "cancelled"));
    match reply {
        Reply::Ensure if !own => reference.output(profile),
        Reply::Settled if own && ended => reference.output(profile),
        Reply::Read if own && ended && cloud_uuid(&reference.attempt_id) => {
            let mut argv: Vec<String> = ["ottto", "cloud", "cancel", "--attempt"]
                .into_iter()
                .map(str::to_owned)
                .collect();
            argv.push(reference.attempt_id);
            // The cancel reply's delete command then names the profile this setup used.
            add_profile_flag(&mut argv, profile);
            add_output_flags(&mut argv, mode);
            Some(json!({
                "verified": false,
                "message": "To delete this setup's AWS stack, first confirm it ended without saving.",
                "settle_argv": argv,
            }))
        }
        _ => None,
    }
}

/// An ensure reply that ends the run before any AWS work.
fn ensure_settled(attempt: &Value, result: &mut ResultState) -> Option<Result<(), Failure>> {
    match attempt["state"].as_str() {
        // Without --reconnect the server reports the saved connection and opens nothing. That
        // connection may be another AWS account than this sign-in, so name no account.
        Some("connected") => {
            result.account_id = None;
            let known = reconnect_required();
            Some(Err(normalize_error(Failure::new(
                string(attempt, "code").unwrap_or(&known.code),
                string(attempt, "message").unwrap_or(&known.message),
                &known.next_action,
            ))))
        }
        Some("saved") => Some(Ok(())),
        Some("web_open") => Some(Err(Failure::new(
            "continue_on_web",
            "Continue the open setup in the Ottto web app.",
            "use_web",
        ))),
        _ => None,
    }
}

/// The connections page the service built from the web origin paired with its Ottto API.
fn web_url(value: &Value) -> Option<String> {
    string(value, "connect_url")
        .filter(|url| url.starts_with("https://"))
        .map(str::to_owned)
}

/// The cleanup for the predecessor an ensure reply says this request ended. That stack may be in
/// another AWS account than the one this run signed in to (`observed_account`): the chosen
/// profile is named only when the accounts match, and otherwise the result names the account
/// whose credentials the delete command needs.
fn predecessor_cleanup(
    attempt: &Value,
    profile: Option<&str>,
    observed_account: &str,
    mode: OutputMode,
) -> Option<Value> {
    let account = attempt["ended_attempt_cleanup"]["account_id"].as_str();
    let same_account = account == Some(observed_account);
    let mut cleanup = ended_cleanup(
        attempt,
        profile.filter(|_| same_account),
        Reply::Ensure,
        mode,
    )?;
    if let Some(account) = account.filter(|_| !same_account && cleanup.get("argv").is_some()) {
        cleanup["message"] = json!(format!(
            "That stack is in AWS account {}. Run the command with credentials for that account.",
            display_account(account)
        ));
    }
    Some(cleanup)
}

/// A failed read of the attempt: a read that may succeed later keeps the same resume command
/// (`repeat`), since the attempt may still be open and saving. Say so, and that `--restart` is
/// not a targeted way out.
fn explain_failed_read(error: &mut Failure, repeat: bool, source: &str) {
    let reason = error.message.trim_end().to_owned();
    let resume = if repeat {
        "Could not read the setup this command resumes, so the resume command is unchanged: run \
         it again once the problem above is fixed."
    } else {
        "The setup this command was following can no longer be read, so there is no resume \
         command."
    };
    error.message = format!(
        "{reason} {resume} --restart does not target that setup: it ends whatever cloud setup is \
         current for this workspace on this Mac and starts a new one. Check `ottto cloud status \
         --source {source}` first, and restart only after confirming that setup is the one to \
         replace."
    )
    .trim_start()
    .into();
}

/// The resume command for a failed connect, if any. After a failed read of the attempt (see
/// `ResultState::read_failed`) it is never an untargeted `--restart`: a read that may succeed
/// later repeats the same targeted resume, and a read that ended the attempt (`attempt_not_found`
/// asks for a restart) gets none. Either way the message says how to restart safely.
fn resume_after(
    args: &CloudConnectArgs,
    mode: OutputMode,
    error: &mut Failure,
    result: &ResultState,
) -> Option<Vec<String>> {
    if args.source.slug() == "vertex"
        && (error.next_action == "use_web"
            || (error.code == "table_choice_needed" && args.table.is_none())
            || matches!(
                error.code.as_str(),
                "reconnect_required" | "vertex_timeout_too_short"
            )
            || (result.attempt_id.is_some()
                && args.setup_code.is_none()
                && error.next_action != "restart"))
    {
        return None;
    }
    // The person said no to connecting from this Mac: offer no command to repeat it.
    if error.reason.as_deref() == Some(confirm::TURNED_OFF) {
        return None;
    }
    let request_id = result
        .request_id
        .as_deref()
        .filter(|_| !ends_attempt(error, result.state.as_deref()));
    let attempt_id = request_id.and(result.attempt_id.as_deref());
    if result.read_failed {
        explain_failed_read(error, request_id.is_some(), args.source.slug());
        // A read that ended the attempt gets no resume command.
        request_id?;
    }
    Some(resume(args, mode, error, request_id, attempt_id))
}

/// Whether the outcome closed the attempt this request read, so a rerun must ask for a new one.
fn ends_attempt(error: &Failure, state: Option<&str>) -> bool {
    error.next_action == "restart"
        || matches!(state, Some("expired" | "cancelled" | "saved" | "connected"))
        || matches!(
            error.code.as_str(),
            "expired" | "cancelled" | "approval_declined"
        )
}

fn new_request_id() -> Result<String, Failure> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|_| Failure::new("internal", "Could not create a request ID.", "none"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn normalize_error(mut error: Failure) -> Failure {
    if error.code == "use_web" {
        if let Some(reason) = &error.reason {
            error.code = reason.to_string();
        }
    }
    let action = match error.code.as_str() {
        "invalid_input" | "invalid_argument" | "aws_profile_invalid" | "reconnect_required" => {
            "fix_flags"
        }
        "not_org_admin" | "support_mode_blocked" => "ask_admin",
        "keys_not_enrolled" => "set_up_on_mac",
        "attempt_bound_elsewhere" | "account_changes_exhausted" => "none",
        "expired" | "cancelled" | "approval_declined" | "attempt_changed" => "run_again",
        "stack_mismatch"
        | "stack_failed"
        | "account_mismatch"
        | "aws_account_changed"
        | "attempt_replaced"
        | "use_restart"
        | "approval_limit_reached"
        | "request_id_reused" => "restart",
        "aws_template_unverified" | "continue_on_web" => "use_web",
        "rate_limited" | "timed_out" | "connect_busy" | "connect_unavailable" => "run_again",
        code if code.ends_with("_limit_reached") => "run_again",
        _ => match error.next_action.as_str() {
            "wait" | "fix_and_resubmit" | "resubmit" => "run_again",
            other => other,
        },
    };
    error.next_action = action.into();
    error
}

fn exit_code(error: &Failure) -> i32 {
    // Codes shared with the local control errors keep their exit codes.
    if let Ok(code) = serde_json::from_value::<CliErrorCode>(json!(error.code)) {
        return code.exit_code();
    }
    match error.code.as_str() {
        "server_unreachable" => 14,
        "server_unavailable" => 16,
        "invalid_server_field" | "device_proof_invalid" | "setup_run_token_invalid" => 17,
        "stack_timeout" | "rate_limited" | "connect_busy" | "connect_unavailable" => 61,
        // Approval attempts end with the attempt: restart instead of waiting.
        "approval_limit_reached" => 60,
        code if code.ends_with("_limit_reached") => 61,
        _ => match error.next_action.as_str() {
            "fix_flags" => 2,
            "ask_admin" | "fix_aws_permissions" => 50,
            _ => 60,
        },
    }
}

pub(super) fn valid_attempt(value: &str) -> Result<String, String> {
    cloud_uuid(value)
        .then(|| value.into())
        .ok_or_else(|| "use the attempt UUID from cloud status".into())
}

pub(super) fn valid_request_id(value: &str) -> Result<String, String> {
    ((1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)))
    .then(|| value.into())
    .ok_or_else(|| "use the request ID from the resume command".into())
}

/// The rerun command. With `request_id` it repeats the original request exactly (including
/// `--restart`) and names the attempt it reached, so the rerun settles on that attempt. Without
/// it, it asks for a new attempt, restarting when `next_action` says so.
fn resume(
    args: &CloudConnectArgs,
    mode: OutputMode,
    error: &Failure,
    request_id: Option<&str>,
    attempt_id: Option<&str>,
) -> Vec<String> {
    let restart = error.next_action == "restart";
    let mut argv: Vec<String> = ["ottto", "cloud", "connect", "--source", args.source.slug()]
        .into_iter()
        .map(str::to_owned)
        .collect();
    if args.source.slug() == "vertex" {
        gcp::resume_flags(args, &mut argv, request_id.is_some() && !restart);
    } else {
        // Always named, so the rerun sends the same request whatever a later default is.
        argv.push(
            if args.reads_metrics() {
                "--metrics"
            } else {
                "--billing-only"
            }
            .into(),
        );
    }
    if args.reconnect {
        argv.push("--reconnect".into());
    }
    if restart || (args.restart && request_id.is_some()) {
        argv.push("--restart".into());
    }
    add_profile_flag(&mut argv, args.profile.as_deref());
    if args.timeout != 1200 {
        argv.extend(["--timeout".into(), args.timeout.to_string()]);
    }
    if args.verbose {
        argv.push("--verbose".into());
    }
    if let Some(id) = request_id.filter(|_| !restart) {
        argv.push(format!("--request-id={id}"));
        // The rerun reads this attempt first and stops if it already saved or ended.
        if let Some(attempt) = attempt_id.or(args.attempt.as_deref()) {
            argv.push(format!("--attempt={attempt}"));
        }
    }
    add_output_flags(&mut argv, mode);
    argv
}

fn add_profile_flag(argv: &mut Vec<String>, profile: Option<&str>) {
    if let Some(profile) = profile.filter(|name| aws::profile_valid(name)) {
        argv.push(format!("--profile={profile}"));
    }
}

fn add_output_flags(argv: &mut Vec<String>, mode: OutputMode) {
    if mode != OutputMode::Human {
        argv.push("--json".into());
    }
    if mode == OutputMode::Ndjson {
        argv.push("--watch".into());
    }
}

fn progress(invocation: &Invocation, stage: &str, detail: Value) {
    if invocation.output_mode == OutputMode::Ndjson {
        println!(
            "{}",
            compact_json(&json!({
                "event": "progress", "request_id": invocation.request.request_id,
                "schema_version": SCHEMA, "stage": stage, "detail": detail,
            }))
        );
    }
}

fn remaining(deadline: Instant) -> Result<Duration, Failure> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(timed_out());
    }
    Ok(left)
}

fn sleep_until(deadline: Instant, interval: Duration) -> Result<(), Failure> {
    std::thread::sleep(remaining(deadline)?.min(interval));
    remaining(deadline).map(|_| ())
}

fn timed_out() -> Failure {
    Failure::new(
        "timed_out",
        "Cloud setup is still in progress. Run the same command again to resume.",
        "run_again",
    )
}

fn invalid_server() -> Failure {
    Failure::new(
        "invalid_server_field",
        "A cloud setup response contained an invalid field.",
        "none",
    )
}

fn display_account(account: &str) -> String {
    if !ottto_protocol::cloud_account_id(account) {
        return account.to_owned();
    }
    format!("{} {} {}", &account[..4], &account[4..8], &account[8..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Cli;
    use clap::Parser;

    pub(super) fn connect_args(extra: &[&str]) -> CloudConnectArgs {
        let mut argv = vec!["ottto", "cloud", "connect", "--source", "bedrock"];
        argv.extend_from_slice(extra);
        let cli = Cli::try_parse_from(argv).unwrap();
        let crate::Command::Cloud(cloud) = cli.command else {
            panic!("cloud command");
        };
        let CloudCommand::Connect(args) = cloud.command else {
            panic!("connect command");
        };
        args
    }

    const ATTEMPT: &str = "123e4567-e89b-12d3-a456-426614174000";

    #[test]
    fn an_older_cost_only_resume_stays_cost_only() {
        // Before usage numbers were the default, a cost-only connect's resume command named
        // neither flag. Rerun now, it must send the same request, not one with usage numbers.
        let attempt = format!("--attempt={ATTEMPT}");
        let old = connect_args(&["--request-id=abc", &attempt]);
        assert!(!old.reads_metrics());
        // A changed request ID asks for a restart, which must not widen the grant either.
        let reused = normalize_error(Failure::new("request_id_reused", "Changed.", "none"));
        let argv = resume(&old, OutputMode::Json, &reused, None, None);
        assert!(argv.iter().any(|arg| arg == "--billing-only"), "{argv:?}");
        assert!(argv.iter().any(|arg| arg == "--restart"), "{argv:?}");
        // A resume command made now always names the choice, so it reads the same later.
        let argv = resume(
            &connect_args(&[]),
            OutputMode::Json,
            &timed_out(),
            Some("abc"),
            None,
        );
        assert!(argv.iter().any(|arg| arg == "--metrics"), "{argv:?}");
        assert!(connect_args(&["--metrics", "--request-id=abc"]).reads_metrics());
    }

    #[test]
    fn an_existing_connection_never_reports_the_signed_in_account() {
        // Without --reconnect the server answers that Bedrock is already connected. That
        // connection may be another AWS account than this sign-in.
        // As `connect` records them before reading the reply.
        let mut result = ResultState {
            account_id: Some("111111111111".into()),
            state: Some("connected".into()),
            ..Default::default()
        };
        let reply = json!({
            "source": "bedrock", "state": "connected", "next_action": "reconnect_required",
            "code": "reconnect_required", "message": "Bedrock is already connected.",
        });
        let outcome = ensure_settled(&reply, &mut result).expect("settled");
        let error = outcome.expect_err("already connected is not a new connection");
        assert_eq!(error.code, "reconnect_required");
        assert_eq!(result.account_id, None);
        let payload = result.payload(OutputMode::Json, Some(&error), None, None, None);
        assert_eq!(payload["account_id"], Value::Null);
        assert_eq!(payload["status"], "connected");
    }

    #[test]
    fn cloud_connect_reads_usage_numbers_unless_billing_only() {
        // A Mac connect reads CloudWatch usage numbers, like the browser.
        assert!(connect_args(&[]).reads_metrics());
        // Older resume commands and agent instructions still pass --metrics.
        assert!(connect_args(&["--metrics"]).reads_metrics());
        assert!(!connect_args(&["--billing-only"]).reads_metrics());
        let both = [
            "ottto",
            "cloud",
            "connect",
            "--source",
            "bedrock",
            "--metrics",
            "--billing-only",
        ];
        assert!(Cli::try_parse_from(both).is_err());
    }

    #[test]
    fn cloud_resume_repeats_a_sent_request_until_the_attempt_ends() {
        let args = connect_args(&[
            "--billing-only",
            "--reconnect",
            "--restart",
            "--profile",
            "work",
        ]);
        // A lost reply or a wait: the same request and flags read the same attempt back.
        let waiting = timed_out();
        assert!(!ends_attempt(&waiting, Some("cli_approval")));
        let attempt = "00000000-0000-4000-8000-000000000001";
        assert_eq!(
            resume(
                &args,
                OutputMode::Ndjson,
                &waiting,
                Some("req.1"),
                Some(attempt)
            ),
            [
                "ottto",
                "cloud",
                "connect",
                "--source",
                "bedrock",
                "--billing-only",
                "--reconnect",
                "--restart",
                "--profile=work",
                "--request-id=req.1",
                "--attempt=00000000-0000-4000-8000-000000000001",
                "--json",
                "--watch",
            ]
        );
        // The rerun parses, and names the attempt again even before its reply arrives.
        let flag = format!("--attempt={attempt}");
        let rerun = connect_args(&["--request-id=req.1", flag.as_str()]);
        assert_eq!(rerun.attempt.as_deref(), Some(attempt));
        assert!(resume(&rerun, OutputMode::Human, &waiting, Some("req.1"), None).contains(&flag));
        // An attempt without its request is refused.
        let argv = [
            "ottto",
            "cloud",
            "connect",
            "--source",
            "bedrock",
            flag.as_str(),
        ];
        assert!(Cli::try_parse_from(argv).is_err());
        // Before any request was sent the flags stay as given.
        assert!(resume(&args, OutputMode::Human, &waiting, None, None)
            .iter()
            .all(|arg| !arg.starts_with("--request-id") && !arg.starts_with("--attempt")));

        // A restart asks for a new attempt.
        let restart = normalize_error(Failure::new("stack_failed", "Failed.", "restart"));
        assert!(ends_attempt(&restart, Some("cli_failed")));
        let argv = resume(&args, OutputMode::Json, &restart, None, Some(attempt));
        assert!(argv.iter().any(|arg| arg == "--restart"));
        assert!(argv.iter().all(|arg| !arg.starts_with("--attempt")));
        assert!(argv.iter().all(|arg| !arg.starts_with("--request-id")));

        // An ended attempt runs again as a new request without --restart.
        let ended = normalize_error(Failure::new("expired", "Expired.", "restart"));
        assert_eq!(ended.next_action, "run_again");
        assert!(ends_attempt(&ended, Some("expired")));
        let argv = resume(&args, OutputMode::Json, &ended, None, None);
        assert!(argv.iter().all(|arg| arg != "--restart"));

        // A resumable failure keeps the request so the stack is reused.
        let failed = normalize_error(Failure::new("access_check_failed", "Failed.", "run_again"));
        assert!(!ends_attempt(&failed, Some("cli_failed")));
    }

    #[test]
    fn exhausted_approvals_restart_instead_of_resuming() {
        let error = normalize_error(Failure::new(
            "approval_limit_reached",
            "Too many approvals.",
            "run_again",
        ));
        assert_eq!(error.next_action, "restart");
        assert_eq!(exit_code(&error), 60);
        let reused = normalize_error(Failure::new("request_id_reused", "Reused.", "none"));
        assert_eq!(reused.next_action, "restart");
        let other = normalize_error(Failure::new("cli_limit_reached", "Later.", "wait"));
        assert_eq!(other.next_action, "run_again");
        assert_eq!(exit_code(&other), 61);
    }

    #[test]
    fn delete_commands_only_name_stacks_a_settling_write_ended_unsaved() {
        let id = "00000000-0000-4000-8000-000000000001";
        let arn = "arn:aws:cloudformation:us-east-1:000000000001:stack/ottto-read-b-abcde234/00000000-0000-0000-0000-000000000001";
        let reply = |state: &str, owner: &str, stack_id: Value| {
            json!({
                "attempt_id": id,
                "state": state,
                "ended_attempt_cleanup": {
                    "attempt_id": owner, "stack_name": "ottto-read-b-abcde234",
                    "account_id": "000000000001", "stack_id": stack_id,
                },
            })
        };
        let cleanup = |value: &Value, kind| ended_cleanup(value, None, kind, OutputMode::Json);
        // A cancel reply settles the attempt first: only then does an ended state name the stack.
        for state in ["cancelled", "expired"] {
            let settled = cleanup(&reply(state, id, json!(arn)), Reply::Settled).unwrap();
            assert_eq!(settled["argv"][4], arn);
        }
        // A failed attempt can still be resumed and saved with this stack.
        assert!(cleanup(&reply("cli_failed", id, json!(arn)), Reply::Settled).is_none());
        assert!(cleanup(&reply("saved", id, json!(arn)), Reply::Settled).is_none());
        // Without an ARN the user gets the stack, account and region only.
        let unknown = cleanup(&reply("expired", id, Value::Null), Reply::Settled).unwrap();
        assert!(unknown.get("argv").is_none());
        // An ensure reply names a predecessor it ended; its own attempt is still open.
        let other = "00000000-0000-4000-8000-000000000002";
        assert!(cleanup(&reply("cli_pending", other, json!(arn)), Reply::Ensure).is_some());
        assert!(cleanup(&reply("saved", other, json!(arn)), Reply::Ensure).is_some());
        assert!(cleanup(&reply("expired", id, json!(arn)), Reply::Ensure).is_none());
        // A read never names a predecessor either.
        assert!(cleanup(&reply("cli_pending", other, json!(arn)), Reply::Read).is_none());
    }

    /// [behaviour] The save that commits just after the attempt lapsed: a read in between reports
    /// `expired` with the stack ARN. It points at the settling cancel, whose reply then reads
    /// `saved`, so no delete command ever names the connected stack.
    #[test]
    fn a_save_racing_expiry_never_gets_a_delete_command() {
        let id = "00000000-0000-4000-8000-000000000001";
        let arn = "arn:aws:cloudformation:us-east-1:000000000001:stack/ottto-read-b-abcde234/00000000-0000-0000-0000-000000000001";
        let material = json!({
            "attempt_id": id, "stack_name": "ottto-read-b-abcde234",
            "account_id": "000000000001", "stack_id": arn,
        });
        let lapsed = json!({"attempt_id": id, "state": "expired", "code": "expired",
            "next_action": "restart", "ended_attempt_cleanup": material});
        for mode in [OutputMode::Human, OutputMode::Ndjson] {
            let read = ended_cleanup(&lapsed, Some("work"), Reply::Read, mode).unwrap();
            assert!(read.get("argv").is_none(), "{read}");
            assert_eq!(read["verified"], false);
            let settle = argv_line(&read["settle_argv"]).unwrap();
            assert!(settle.starts_with(&format!("ottto cloud cancel --attempt {id}")));
            assert_eq!(
                settle.ends_with("--json --watch"),
                mode == OutputMode::Ndjson
            );
        }
        // The worker's save committed before the cancel took the row: no cleanup.
        let saved = json!({"attempt_id": id, "state": "saved", "ended_attempt_cleanup": null});
        assert!(ended_cleanup(&saved, None, Reply::Settled, OutputMode::Human).is_none());
        // Or the cancel persisted the expiry first, and the stack is safe to delete.
        let ended =
            ended_cleanup(&lapsed, Some("work"), Reply::Settled, OutputMode::Human).unwrap();
        assert_eq!(ended["argv"][4], arn);
        // A lapsed attempt asks for a fresh request, never a restart that would end another.
        let error = normalize_error(Failure::new("expired", "Expired.", "restart"));
        assert_eq!(error.next_action, "run_again");
    }

    /// [behaviour] A restart that ended a predecessor, then this attempt ending in the same run:
    /// both stacks are reported, each in its own slot.
    #[test]
    fn predecessor_cleanup_survives_this_attempt_ending_in_the_same_run() {
        let id = "00000000-0000-4000-8000-000000000001";
        let old = "00000000-0000-4000-8000-000000000002";
        let arn = |account: &str| {
            format!("arn:aws:cloudformation:us-east-1:{account}:stack/ottto-read-b-abcde234/00000000-0000-0000-0000-000000000001")
        };
        let material = |owner: &str, account: &str| {
            json!({"attempt_id": owner, "stack_name": "ottto-read-b-abcde234",
                "account_id": account, "stack_id": arn(account)})
        };
        let ensure = json!({"attempt_id": id, "state": "cli_pending",
            "ended_attempt_cleanup": material(old, "000000000002")});
        let declined = json!({"attempt_id": id, "state": "cancelled", "code": "approval_declined",
            "ended_attempt_cleanup": material(id, "000000000001")});
        let result = ResultState {
            attempt_id: Some(id.into()),
            predecessor_cleanup: ended_cleanup(&ensure, None, Reply::Ensure, OutputMode::Json),
            cleanup: ended_cleanup(&declined, None, Reply::Settled, OutputMode::Json),
            ..ResultState::default()
        };
        let error = normalize_error(Failure::new("approval_declined", "Declined.", "none"));
        let payload = result.payload(OutputMode::Json, Some(&error), None, None, None);
        assert_eq!(
            payload["predecessor_cleanup"]["argv"][4],
            arn("000000000002")
        );
        assert_eq!(payload["cleanup"]["argv"][4], arn("000000000001"));

        // A predecessor-only result also keeps it in `cleanup`, where v1 readers look.
        let only = ResultState {
            cleanup: None,
            ..result
        };
        let payload = only.payload(OutputMode::Json, None, None, Some("Connected."), None);
        assert_eq!(payload["cleanup"], payload["predecessor_cleanup"]);
        assert_eq!(payload["cleanup"]["argv"][4], arn("000000000002"));
    }

    /// [behaviour] A restart that ended a setup in another AWS account: its delete command names no
    /// profile of this run and says which account it needs. In the same account it keeps the
    /// chosen profile.
    #[test]
    fn predecessor_cleanup_names_the_profile_only_for_the_same_account() {
        let reply = |account: &str| {
            json!({"attempt_id": "00000000-0000-4000-8000-000000000001", "state": "cli_pending",
            "ended_attempt_cleanup": {
                "attempt_id": "00000000-0000-4000-8000-000000000002",
                "stack_name": "ottto-read-b-abcde234", "account_id": account,
                "stack_id": format!("arn:aws:cloudformation:us-east-1:{account}:stack/ottto-read-b-abcde234/00000000-0000-0000-0000-000000000001"),
            }})
        };
        let same = predecessor_cleanup(
            &reply("000000000001"),
            Some("work"),
            "000000000001",
            OutputMode::Json,
        )
        .unwrap();
        assert_eq!(same["argv"][7], "--profile=work");
        assert!(same.get("message").is_none());

        let other = predecessor_cleanup(
            &reply("000000000002"),
            Some("work"),
            "000000000001",
            OutputMode::Json,
        )
        .unwrap();
        let argv = argv_line(&other["argv"]).unwrap();
        assert!(!argv.contains("--profile"), "{argv}");
        assert!(argv.contains(":000000000002:stack/"), "{argv}");
        assert!(other["message"]
            .as_str()
            .unwrap()
            .contains("AWS account 0000 0000 0002"));
    }

    /// [behaviour] The settle step after a read keeps the AWS profile the user chose, so the delete
    /// command the cancel reply prints runs under that profile too.
    #[test]
    fn settle_and_its_delete_command_keep_the_chosen_profile() {
        let id = "00000000-0000-4000-8000-000000000001";
        let arn = "arn:aws:cloudformation:us-east-1:000000000001:stack/ottto-read-b-abcde234/00000000-0000-0000-0000-000000000001";
        let lapsed = json!({"attempt_id": id, "state": "expired", "ended_attempt_cleanup": {
            "attempt_id": id, "stack_name": "ottto-read-b-abcde234",
            "account_id": "000000000001", "stack_id": arn}});
        let read = ended_cleanup(&lapsed, Some("work"), Reply::Read, OutputMode::Json).unwrap();
        let settle: Vec<String> = serde_json::from_value(read["settle_argv"].clone()).unwrap();
        assert_eq!(
            settle,
            [
                "ottto",
                "cloud",
                "cancel",
                "--attempt",
                id,
                "--profile=work",
                "--json"
            ]
        );
        // Without a chosen profile nothing is added.
        let plain = ended_cleanup(&lapsed, None, Reply::Read, OutputMode::Human).unwrap();
        assert!(argv_line(&plain["settle_argv"]).is_some_and(|line| !line.contains("--profile")));
        // The settle command parses, and its cancel reply names the same profile.
        let cli = Cli::try_parse_from(&settle).unwrap();
        let crate::Command::Cloud(cloud) = cli.command else {
            panic!("cloud command");
        };
        let CloudCommand::Cancel(cancel) = cloud.command else {
            panic!("cancel command");
        };
        assert_eq!(cancel.profile.as_deref(), Some("work"));
        let delete = ended_cleanup(
            &lapsed,
            cancel.profile.as_deref(),
            Reply::Settled,
            OutputMode::Json,
        )
        .unwrap();
        assert_eq!(delete["argv"][4], arn);
        assert_eq!(delete["argv"][7], "--profile=work");
    }

    /// [behaviour] A resume whose first read of its attempt failed repeats the same command, says
    /// why, and says `--restart` ends whatever setup is current, so check status first.
    #[test]
    fn a_failed_resume_read_explains_the_repeat_and_the_restart() {
        let attempt = "00000000-0000-4000-8000-000000000001";
        let flag = format!("--attempt={attempt}");
        let args = connect_args(&["--profile", "work", "--request-id=req.1", flag.as_str()]);
        let read_failed = || ResultState {
            request_id: Some("req.1".into()),
            attempt_id: Some(attempt.into()),
            read_failed: true,
            ..ResultState::default()
        };
        let restart_warning =
            "--restart does not target that setup: it ends whatever cloud setup is current";

        // A transient failure: the same targeted resume, and the restart warning.
        let mut error =
            normalize_error(Failure::new("server_unavailable", "Ottto is down.", "none"));
        let again = resume_after(&args, OutputMode::Json, &mut error, &read_failed()).unwrap();
        assert!(again.contains(&"--request-id=req.1".to_owned()) && again.contains(&flag));
        assert!(again.iter().all(|arg| arg != "--restart"), "{again:?}");
        assert!(error
            .message
            .starts_with("Ottto is down. Could not read the setup"));
        assert!(error.message.contains(restart_warning));
        assert!(error
            .message
            .contains("`ottto cloud status --source bedrock` first"));
        assert_eq!(error.next_action, "none");

        // The server no longer has the attempt and asks for a restart: no resume command at all,
        // never an untargeted --restart, and the same check-status-and-confirm guidance.
        let mut error = normalize_error(Failure::new(
            "attempt_not_found",
            "This setup was not found.",
            "restart",
        ));
        assert_eq!(error.next_action, "restart");
        assert!(resume_after(&args, OutputMode::Json, &mut error, &read_failed()).is_none());
        assert!(error.message.contains("there is no resume command"));
        assert!(error.message.contains(restart_warning));
        assert!(error
            .message
            .contains("`ottto cloud status --source bedrock` first"));

        // A restart the server asks for after a successful read is unchanged.
        let mut error = normalize_error(Failure::new("stack_failed", "Failed.", "restart"));
        let state = ResultState {
            read_failed: false,
            ..read_failed()
        };
        let restart = resume_after(&args, OutputMode::Json, &mut error, &state).unwrap();
        assert!(restart.iter().any(|arg| arg == "--restart"));
        assert_eq!(error.message.as_ref(), "Failed.");
    }

    #[test]
    fn cloud_connect_keeps_unsafe_socket_refusal_non_retryable_and_path_free() {
        let error = ottto_core::LocalRequestError::UnsafeSocketPath(
            anyhow::anyhow!("unsafe socket directory").context("/fixture/private/path"),
        );
        let failure = daemon_failure(crate::unsafe_socket_path_error(&error, true));
        assert_eq!(failure.code, "unsafe_socket_path");
        assert_eq!(exit_code(&failure), 18);
        assert!(!failure.retryable);
        assert!(!failure.message.contains("/fixture/private/path"));
        assert_eq!(
            failure.reason.as_deref(),
            Some("socket_path: unsafe socket directory")
        );
    }

    /// The refusal can arrive as the outer deadline expires, including on the
    /// first probe after a kickstart. It must not turn into a retryable timeout.
    #[test]
    fn an_expired_deadline_keeps_the_unsafe_socket_refusal() {
        let expired = Instant::now();
        let error = ottto_core::LocalRequestError::UnsafeSocketPath(anyhow::anyhow!("unsafe"));
        for attempted in [false, true] {
            let failure =
                request_failure(crate::unsafe_socket_path_error(&error, attempted), expired);
            assert_eq!(failure.code, "unsafe_socket_path");
            assert_eq!(exit_code(&failure), 18);
            assert!(!failure.retryable);
        }
        let unavailable = ottto_core::LocalRequestError::Connect(anyhow::anyhow!("refused"));
        let error = crate::daemon_unavailable_error(
            unavailable.to_string(),
            std::path::Path::new("/fixture/socket"),
            true,
            None,
        );
        assert_eq!(request_failure(error, expired).code, "timed_out");
    }

    pub(super) fn cloud_invocation(socket: std::path::PathBuf) -> Invocation {
        Invocation {
            socket: socket.into(),
            request: LocalControlRequest {
                request_id: "req_cloud_budget".into(),
                protocol_version: 0,
                token: None,
                client_kind: None,
                client_install_owner: None,
                command: Command::CloudStatus { source: None },
            },
            output_mode: OutputMode::Json,
            auto_start: false,
        }
    }

    /// A Bedrock CLI can still be polling when the local service updates.
    /// Freeze both directions, including the command-specific version and field order.
    #[test]
    fn bedrock_requests_match_version_29() {
        let mut invocation = cloud_invocation(absent_socket("wire"));
        invocation.request.token = Some("fixture".into());
        invocation.request.client_kind = Some(ottto_protocol::LocalClientKind::Cli);
        let timeout_ms = 90_000;
        let account = "123456789012";
        for (command, frozen) in [
            (
                Command::CloudConnectEnsure {
                    body: CloudConnectEnsure {
                        source: "bedrock".into(),
                        reconnect: false,
                        restart: false,
                        metrics: true,
                        client_request_id: "start".into(),
                        observed_aws_account_id: Some(account.into()),
                        gcp_target: None,
                    },
                    timeout_ms,
                },
                r#""command":"cloud_connect_ensure","body":{"source":"bedrock","reconnect":false,"restart":false,"metrics":true,"client_request_id":"start","observed_aws_account_id":"123456789012"},"timeout_ms":90000"#,
            ),
            (
                Command::CloudConnectSubmit {
                    attempt_id: ATTEMPT.into(),
                    body: CloudConnectSubmit::Aws {
                        input_revision: 1,
                        account_id: account.into(),
                        stack_id: format!("arn:aws:cloudformation:us-east-1:{account}:stack/ottto-read-m-abcdefgh/{ATTEMPT}"),
                        request_id: "submit".into(),
                    },
                    timeout_ms,
                },
                r#""command":"cloud_connect_submit","attempt_id":"123e4567-e89b-12d3-a456-426614174000","body":{"input_revision":1,"account_id":"123456789012","stack_id":"arn:aws:cloudformation:us-east-1:123456789012:stack/ottto-read-m-abcdefgh/123e4567-e89b-12d3-a456-426614174000","request_id":"submit"},"timeout_ms":90000"#,
            ),
            (
                poll_command(ATTEMPT, &Expect::AwsAccount(account.into()), timeout_ms),
                r#""command":"cloud_connect_poll","attempt_id":"123e4567-e89b-12d3-a456-426614174000","observed_aws_account_id":"123456789012","timeout_ms":90000"#,
            ),
            (
                Command::CloudConnectStatus { attempt_id: Some(ATTEMPT.into()), timeout_ms },
                r#""command":"cloud_connect_status","attempt_id":"123e4567-e89b-12d3-a456-426614174000","timeout_ms":90000"#,
            ),
            (
                Command::CloudConnectCancel { attempt_id: ATTEMPT.into(), timeout_ms },
                r#""command":"cloud_connect_cancel","attempt_id":"123e4567-e89b-12d3-a456-426614174000","timeout_ms":90000"#,
            ),
        ] {
            let wire = format!(r#"{{"request_id":"req_cloud_budget","protocol_version":29,"token":"fixture","client_kind":"cli",{frozen}}}"#);
            let received: LocalControlRequest = serde_json::from_str(&wire).unwrap();
            assert_eq!(received.command, command);
            let deadline = Instant::now() + Duration::from_secs(120);
            let (sent, _) = budgeted(&invocation, deadline, &|_| command.clone()).unwrap();
            assert_eq!(serde_json::to_vec(&sent).unwrap(), wire.as_bytes());
        }
    }

    /// Feature status must cross an update in either direction.
    #[test]
    fn cloud_status_matches_version_15() {
        let invocation = cloud_invocation(absent_socket("status-wire"));
        for source in ["bedrock", "vertex"] {
            let wire = format!(
                r#"{{"request_id":"req_cloud_budget","protocol_version":15,"command":"cloud_status","source":"{source}"}}"#
            );
            let received: LocalControlRequest = serde_json::from_str(&wire).unwrap();
            ottto_protocol::validate_local_control_protocol_version(
                received.protocol_version,
                &received.command,
            )
            .unwrap();
            let (sent, _) = budgeted(&invocation, Instant::now() + COMMAND_BUDGET, &|_| {
                Command::CloudStatus {
                    source: Some(source.into()),
                }
            })
            .unwrap();
            assert_eq!(serde_json::to_vec(&sent).unwrap(), wire.as_bytes());
        }
    }

    fn status(timeout_ms: u64) -> Command {
        Command::CloudConnectStatus {
            attempt_id: None,
            timeout_ms,
        }
    }

    fn budget(request: &LocalControlRequest) -> u64 {
        match request.command {
            Command::CloudConnectStatus { timeout_ms, .. } => timeout_ms,
            _ => panic!("status command"),
        }
    }

    fn absent_socket(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("ottto-cc-{tag}-{}.sock", std::process::id()))
    }

    /// [behaviour] A cold auto-start can spend most of a minute in launchd and boot polling. The
    /// send after it carries only what is left of the deadline, as both the command budget and
    /// the exchange bound, and the wait stops at the deadline instead of polling on.
    #[test]
    fn a_send_after_a_cold_start_carries_only_the_time_left() {
        let invocation = cloud_invocation(absent_socket("cold"));
        let before = Instant::now();
        let far = before + Duration::from_secs(600);
        let (request, until) = budgeted(&invocation, far, &status).unwrap();
        assert_eq!(budget(&request), 90_000);
        // An absolute end, the 90 s budget plus the reply grace from the one clock reading
        // behind the budget.
        let after = Instant::now();
        assert!(until >= before + COMMAND_BUDGET + REPLY_GRACE);
        assert!(until <= after + COMMAND_BUDGET + REPLY_GRACE);
        assert!(budgeted(&invocation, Instant::now(), &status).is_none());

        let deadline = Instant::now() + Duration::from_millis(2_000);
        let sends = std::cell::RefCell::new(Vec::new());
        let retry = || {
            let next = budgeted(&invocation, deadline, &status);
            if let Some((request, until)) = &next {
                // The exchange ends no later than the command's own deadline.
                assert!(*until <= deadline);
                sends.borrow_mut().push(budget(request));
            }
            next.map(|(request, until)| (request, crate::ExchangeBound::Until(until)))
        };
        let started = Instant::now();
        // launchd takes a second before the first boot poll, and is told the command's deadline.
        let kickstart = |given: Option<Instant>| {
            assert_eq!(given, Some(deadline));
            std::thread::sleep(Duration::from_millis(1_000));
            anyhow::Ok(())
        };
        let error =
            crate::autostart_and_retry(&invocation.socket, kickstart, Some(deadline), &retry)
                .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{:?}",
            started.elapsed()
        );
        assert!(error.to_string().contains("deadline passed"), "{error:#}");
        let sends = sends.into_inner();
        assert!(!sends.is_empty());
        assert!(sends.iter().all(|ms| *ms <= 1_000), "{sends:?}");
    }

    fn features(_: u64) -> Command {
        Command::CloudStatus {
            source: Some("bedrock".into()),
        }
    }

    /// [behaviour] The feature-status read waits on the service's state and on the Ottto server.
    /// It gets at least the 180 s per read that `ottto cloud status` gets: with 90 s for the whole
    /// exchange, a service busy with a scan read as `daemon_unavailable`. Neither it nor a
    /// cloud-connect command outlasts the deadline.
    #[test]
    fn the_feature_status_read_gets_at_least_the_legacy_status_budget() {
        let invocation = cloud_invocation(absent_socket("budget"));
        let legacy = crate::control_socket_timeout(&features(0));
        assert_eq!(legacy, ottto_core::LOCAL_CONTROL_REFRESH_TIMEOUT);
        let before = Instant::now();
        let (_, until) = budgeted(&invocation, before + Duration::from_secs(1200), &features)
            .expect("time left");
        assert!(until >= before + legacy);
        assert!(until <= Instant::now() + legacy);

        // A short deadline still bounds every exchange.
        let soon = Instant::now() + Duration::from_secs(60);
        let (_, until) = budgeted(&invocation, soon, &features).expect("time left");
        assert!(until <= soon);
        let (request, until) = budgeted(&invocation, soon, &status).expect("time left");
        assert!(until <= soon);
        assert!(budget(&request) <= 60_000);
    }

    /// [behaviour] A service busy with a scan accepts the connection late and answers the
    /// feature-status read late, within the legacy budget. Cloud connect reports the server's
    /// answer (here `cli_connect_disabled`), not `daemon_unavailable`.
    #[cfg(unix)]
    #[test]
    fn a_busy_service_still_answers_the_feature_status_read() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;

        let path = absent_socket("busy");
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind busy test socket");
        let server = std::thread::spawn(move || {
            // The accept loop is behind, then the read itself is slow.
            std::thread::sleep(Duration::from_millis(700));
            let (mut stream, _) = listener.accept().expect("accept busy client");
            let mut request = Vec::new();
            stream.read_to_end(&mut request).expect("read request");
            std::thread::sleep(Duration::from_millis(700));
            let response = ottto_protocol::LocalControlResponse {
                request_id: "req_cloud_budget".into(),
                ok: true,
                payload: Some(json!({"agent_connect": {"enabled": false}})),
                error: None,
            };
            stream
                .write_all(&serde_json::to_vec(&response).expect("response serializes"))
                .expect("write response");
            String::from_utf8(request).expect("request is text")
        });
        let invocation = cloud_invocation(path.clone());
        let deadline = Instant::now() + Duration::from_secs(1200);
        let reply = call(&invocation, deadline, features);
        let request = server.join().expect("busy test server joins");
        let _ = std::fs::remove_file(&path);
        assert!(request.contains("bedrock"), "{request}");
        let features = reply.expect("a busy service still answers");
        assert_eq!(
            check_features(&features).unwrap_err().code,
            "cli_connect_disabled"
        );
    }

    /// [behaviour] A failed local request keeps its cause. `reason` and the message name the
    /// failed step and the errno, with no path, and a service that took the request is not
    /// reported as stopped.
    #[cfg(unix)]
    #[test]
    fn daemon_unavailable_keeps_its_cause_in_the_json() {
        use std::io::Read;
        use std::os::unix::net::UnixListener;

        // No socket file: the connect fails.
        let invocation = cloud_invocation(absent_socket("cause"));
        let _ = std::fs::remove_file(&invocation.socket);
        let error = call(
            &invocation,
            Instant::now() + Duration::from_secs(30),
            status,
        )
        .unwrap_err();
        assert_eq!(error.code, "daemon_unavailable");
        assert_eq!(error.next_action, "open_app");
        let reason = error.reason.clone().expect("a cause");
        assert!(reason.starts_with("connect: "), "{reason}");
        assert!(reason.contains("(ENOENT)"), "{reason}");
        assert!(!reason.contains(".sock"), "{reason}");
        assert!(error.message.contains(&*reason), "{}", error.message);
        let payload =
            ResultState::default().payload(OutputMode::Json, Some(&error), None, None, None);
        assert_eq!(payload["code"], "daemon_unavailable");
        assert_eq!(payload["reason"], &*reason);
        assert!(payload["message"]
            .as_str()
            .is_some_and(|message| message.contains("ENOENT")));
        assert_eq!(exit_code(&error), 10);

        // A service that reads the request and closes without answering.
        let path = absent_socket("closes");
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind closing test socket");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept closing client");
            let mut request = Vec::new();
            let _ = stream.read_to_end(&mut request);
        });
        let invocation = cloud_invocation(path.clone());
        let error = call(
            &invocation,
            Instant::now() + Duration::from_secs(30),
            status,
        )
        .unwrap_err();
        server.join().expect("closing test server joins");
        let _ = std::fs::remove_file(&path);
        assert_eq!(error.code, "daemon_unavailable");
        assert_eq!(error.next_action, "run_again");
        assert_eq!(
            error.reason.as_deref(),
            Some("parse: connection closed before a full response")
        );
        assert!(
            error.message.contains("did not answer"),
            "{}",
            error.message
        );
    }

    /// [behaviour] An autostart that fails names absolute paths (the LaunchAgent plist, the
    /// socket). Cloud connect's `reason` and `message` keep only path-free summaries. When the
    /// retry after autostart reached the service and it then stalled, the later `read` failure
    /// is reported (retryable, run again), not the first connect failure.
    #[test]
    fn autostart_failures_reach_the_json_without_paths() {
        let socket =
            std::path::Path::new("/Users/someone/Library/Application Support/Ottto/s.sock");
        let refused = ottto_core::LocalRequestError::Connect(
            anyhow::Error::from(std::io::Error::from_raw_os_error(libc_econnrefused()))
                .context(format!("connect socket {}", socket.display())),
        );
        let launchd = anyhow::anyhow!(
            "cannot load /Users/someone/Library/LaunchAgents/com.example.service.plist"
        )
        .context("bootstrap LaunchAgent /Users/someone/Library/LaunchAgents/x.plist into gui/501");
        let mut error = crate::daemon_unavailable_error(
            refused.to_string(),
            socket,
            true,
            Some(format!("{launchd:#}")),
        );
        crate::add_cause_details(&mut error, &refused, Some(&launchd));
        let failure = daemon_failure(error);
        let payload =
            ResultState::default().payload(OutputMode::Json, Some(&failure), None, None, None);
        let reason = payload["reason"].as_str().expect("a reason");
        let message = payload["message"].as_str().expect("a message");
        assert!(
            reason.starts_with("connect: connection refused"),
            "{reason}"
        );
        assert!(
            message.contains("Starting the service: failed."),
            "{message}"
        );
        for text in [reason, message] {
            assert!(!text.contains('/'), "{text}");
        }
        assert_eq!(payload["next_action"], "open_app");

        // The retry reached the service, which then stalled.
        let stalled = ottto_core::LocalRequestError::Transport(
            ottto_core::LocalRequestStage::Read,
            anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::TimedOut))
                .context(format!("read socket response {}", socket.display())),
        );
        let autostart = anyhow::Error::new(stalled);
        let mut error = crate::daemon_unavailable_error(refused.to_string(), socket, true, None);
        crate::add_cause_details(&mut error, &refused, Some(&autostart));
        let failure = daemon_failure(error);
        assert_eq!(failure.next_action, "run_again");
        assert!(failure.retryable);
        assert!(failure
            .reason
            .as_deref()
            .is_some_and(|reason| reason.starts_with("read: ")));
        assert!(!failure.message.contains('/'), "{}", failure.message);
    }

    /// `ECONNREFUSED` on the platforms CI runs (no `libc` in this crate).
    fn libc_econnrefused() -> i32 {
        if cfg!(target_vendor = "apple") {
            61
        } else {
            111
        }
    }

    /// [behaviour] A kickstart that uses up the whole budget: boot polling does not sleep past the
    /// deadline and no send starts after it.
    #[test]
    fn an_over_budget_kickstart_ends_the_wait_at_the_deadline() {
        let invocation = cloud_invocation(absent_socket("over"));
        let deadline = Instant::now() + Duration::from_millis(300);
        let sends = std::cell::Cell::new(0);
        let retry = || {
            let next = budgeted(&invocation, deadline, &status);
            sends.set(sends.get() + usize::from(next.is_some()));
            next.map(|(request, until)| (request, crate::ExchangeBound::Until(until)))
        };
        let kickstart = |given: Option<Instant>| {
            // launchd outlasts the command's budget.
            std::thread::sleep(
                given.unwrap().saturating_duration_since(Instant::now())
                    + Duration::from_millis(100),
            );
            anyhow::Ok(())
        };
        let error =
            crate::autostart_and_retry(&invocation.socket, kickstart, Some(deadline), &retry)
                .unwrap_err();
        let late = Instant::now().saturating_duration_since(deadline);
        // The kickstart's own 100 ms overrun, and no 500 ms boot sleep after it.
        assert!(late < Duration::from_millis(350), "{late:?}");
        assert_eq!(sends.get(), 0);
        assert!(error.to_string().contains("deadline passed"), "{error:#}");
    }

    /// [behaviour] A daemon that accepts the connection, then trickles its reply. Each byte would
    /// reset a per-read timeout; the cloud call still ends at its deadline, as `timed_out`.
    #[cfg(unix)]
    #[test]
    fn a_connected_exchange_that_stalls_ends_at_the_deadline() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;

        let path = absent_socket("stall");
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind stall test socket");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept stall client");
            let mut request = Vec::new();
            let _ = stream.read_to_end(&mut request);
            for _ in 0..100 {
                if stream.write_all(b" ").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let invocation = cloud_invocation(path.clone());
        let deadline = Instant::now() + Duration::from_millis(500);
        let error = call(&invocation, deadline, status).unwrap_err();
        let late = Instant::now().saturating_duration_since(deadline);
        assert!(late < Duration::from_millis(500), "{late:?}");
        assert_eq!(error.code, "timed_out");
        let _ = std::fs::remove_file(&path);
        server.join().expect("stall test server joins");
    }

    #[test]
    fn web_links_use_only_the_paired_origin_the_service_sent() {
        let staging = "https://staging.example.invalid/connections";
        let mut result = ResultState {
            web_url: web_url(&json!({"connect_url": staging})),
            ..ResultState::default()
        };
        let fallback = Failure::new("signer_unavailable", "Use the web.", "use_web");
        assert_eq!(
            result.connect_url("use_web", Some(&fallback)),
            Some(staging)
        );
        let mut sent = fallback.clone();
        sent.connect_url = Some(staging.into());
        result.web_url = None;
        assert_eq!(result.connect_url("use_web", Some(&sent)), Some(staging));
        // No paired origin known: the message alone, never a production link.
        assert_eq!(result.connect_url("use_web", Some(&fallback)), None);
        assert_eq!(
            web_url(&json!({"connect_url": "http://app.ottto.net"})),
            None
        );
        assert_eq!(result.connect_url("run_again", Some(&sent)), None);
    }

    #[test]
    fn plan_text_comes_from_the_server_with_a_fixed_fallback() {
        let server = json!({"plan": ["Access note.", "Covers all linked accounts.", "Usage."]});
        assert_eq!(
            plan_lines(&server, false),
            ["Access note.", "Covers all linked accounts.", "Usage."]
        );
        let disclosure = "The default role can read all CloudWatch metrics in your account, including metrics CloudWatch shares from linked accounts, so use --billing-only for cost only.";
        let mut with_usage = plan_lines(&server, true);
        assert_eq!(with_usage.pop().as_deref(), Some(disclosure));
        assert_eq!(with_usage, plan_lines(&server, false));
        let fallback = plan_lines(&json!({"plan": null}), true);
        assert_eq!(fallback.len(), 3);
        assert!(fallback[1].contains("included"));
        assert_eq!(fallback[2], disclosure);
        assert_eq!(plan_lines(&json!({"plan": []}), false).len(), 2);
    }

    #[test]
    fn cloud_feature_refusals_keep_the_exit_contract() {
        let unsupported = check_features(&json!({})).unwrap_err();
        assert_eq!(unsupported.code, "server_unsupported");
        assert_eq!(exit_code(&unsupported), 60);
        let missing_key = check_features(&json!({
            "signer": "available",
            "agent_connect": {"enabled": true, "keys": {"device": false, "reason": "revoked"}},
        }))
        .unwrap_err();
        assert_eq!(missing_key.next_action, "set_up_on_mac");
        assert!(check_workspace(&json!({
            "signer": "available",
            "agent_connect": {"enabled": true, "keys": {"device": false, "reason": "no_keys"}},
        }))
        .is_ok());
        assert_eq!(missing_key.reason.as_deref(), Some("revoked"));
        assert_eq!(exit_code(&timed_out()), 61);
        assert_eq!(exit_code(&invalid_server()), 17);
    }

    /// [regress] A member's refusal used to read as an invalid server response.
    #[test]
    fn a_refused_status_read_says_who_can_connect() {
        let mut details = std::collections::BTreeMap::new();
        details.insert(
            "reason_code".to_string(),
            RedactedValue::String("not_org_admin".into()),
        );
        let mut error = CliError {
            code: CliErrorCode::BackendRejected,
            message: "Ottto rejected the request.".into(),
            retryable: false,
            details,
        };
        let refused = daemon_failure(error.clone());
        assert_eq!(refused.code, "not_org_admin");
        assert_eq!(refused.next_action, "ask_admin");
        // The status read's own refusal of a member carries no reason code.
        error.details.clear();
        let mut refused = |endpoint: &str, status: i64| {
            error
                .details
                .insert("status".into(), RedactedValue::Number(status));
            error
                .details
                .insert("endpoint".into(), RedactedValue::String(endpoint.into()));
            daemon_failure(error.clone()).code
        };
        let status_read = "/api/v1/setup-runs/run/local-client/cloud/status?source=bedrock";
        assert_eq!(refused(status_read, 403), "not_org_admin");
        assert_eq!(refused(status_read, 404), "invalid_server_field");
        assert_eq!(refused("/api/v1/other", 403), "invalid_server_field");
    }

    /// [behaviour] The app's word opens nothing: without the server's key the command stops.
    #[test]
    fn a_confirmation_counts_only_with_the_servers_key() {
        let status = |device: bool| json!({"agent_connect": {"enabled": true, "keys": {"device": device, "reason": null}}});
        assert!(confirmed_by_server(&status(true)).is_ok());
        for open in [status(false), json!({})] {
            let error = confirmed_by_server(&open).unwrap_err();
            assert_eq!(error.code, "keys_not_enrolled");
            assert_eq!(error.reason.as_deref(), Some("check_stopped"));
        }
    }

    /// [behaviour] Only an active workspace connection of this source stops a new connect.
    #[test]
    fn an_active_workspace_connection_is_named_before_a_person_is_asked() {
        let accounts = |source: &str, scope: &str, active: bool| json!({"accounts": [{"source": source, "scope": scope, "is_active": active}]});
        let error = already_connected(&accounts("bedrock", "organization", true)).unwrap_err();
        assert_eq!(error.code, "reconnect_required");
        assert_eq!(error.next_action, "fix_flags");
        for open in [
            accounts("vertex", "organization", true),
            accounts("bedrock", "user", true),
            accounts("bedrock", "organization", false),
            json!({}),
        ] {
            assert!(already_connected(&open).is_ok(), "{open}");
        }
    }

    /// [behaviour] What the server still refuses after the check keeps its own words, so the
    /// person learns what is missing.
    #[test]
    fn refusals_after_the_check_say_what_is_missing() {
        let email = normalize_error(Failure::new(
            "email_not_verified",
            "Verify your email address before connecting a cloud account.",
            "verify_email",
        ));
        assert_eq!(email.next_action, "verify_email");
        assert!(email.message.contains("email address"));
        let mut method = Failure::new(
            "use_web",
            "Set up Touch ID or a passkey to approve cloud connect",
            "use_web",
        );
        method.reason = Some("no_approval_method".into());
        let method = normalize_error(method);
        assert_eq!(method.code, "no_approval_method");
        assert_eq!(method.next_action, "use_web");
        assert!(method.message.contains("Touch ID or a passkey"));
    }
}
