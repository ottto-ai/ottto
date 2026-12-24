//! Vertex setup binds discovery to a signed attempt before the first Google write.
mod runner;
use self::runner::{Runner, Work};
use super::{
    call, check_features, invalid_server, new_request_id, poll, progress, string, web_url, Command,
    Failure, Invocation, OutputMode, Reply, ResultState,
};
use crate::{sanitize_for_terminal, CloudConnectFlags};
use ottto_protocol::{
    cloud_uuid, gcp_export_table, CloudConnectEnsure, CloudConnectSubmit, Expect, GcpExpect,
    GcpSetupResult, GcpTarget, GCP_SCRIPT_PIN,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

const APPLY_BUDGET: Duration = Duration::from_secs(300);

fn internal(_: std::io::Error) -> Failure {
    Failure::new(
        "internal",
        "Could not run Google Cloud setup on this Mac.",
        "none",
    )
}

pub(super) fn app_required() -> Failure {
    Failure::new(
        "mac_app_required",
        "Update the Ottto app and open it on a Mac with Touch ID.",
        "set_up_on_mac",
    )
}

fn status(
    invocation: &Invocation,
    deadline: Instant,
    result: &mut ResultState,
) -> Result<Value, Failure> {
    let status = call(invocation, deadline, |_| Command::CloudStatus {
        source: Some("vertex".into()),
    })?;
    result.web_url = web_url(&status);
    if status["agent_connect"]["enabled"] == false {
        return Err(Failure::new(
            "source_web_only",
            "Connect Google Vertex AI on the Ottto website.",
            "use_web",
        ));
    }
    check_features(&status)?;
    Ok(status)
}

fn require_mac(features: &Value) -> Result<(), Failure> {
    if !features["approval_methods"]
        .as_array()
        .is_some_and(|methods| methods.iter().any(|m| m == "mac"))
    {
        return Err(app_required());
    }
    Ok(())
}

fn capable(status: &Value) -> Result<(), Failure> {
    require_mac(&status["agent_connect"])?;
    if !status["approval_kinds"]
        .as_array()
        .is_some_and(|kinds| kinds.iter().any(|k| k == "gcp_billing_export"))
    {
        return Err(app_required());
    }
    Ok(())
}

fn target_flags(argv: &mut Vec<String>, table: Option<&str>, metrics: &[String]) {
    if let Some(table) = table {
        argv.extend(["--table".into(), table.into()]);
    }
    for project in metrics {
        argv.extend(["--metrics-project".into(), project.clone()]);
    }
}

fn resume_expect(args: &CloudConnectFlags) -> Option<GcpExpect> {
    let expect = GcpExpect {
        target: GcpTarget {
            export_table: args.table.clone()?,
            location: args.location.clone()?,
            metrics_projects: args.metrics_project.clone(),
        },
        setup_code: args.setup_code.clone()?,
    };
    expect.target.view(&expect.setup_code).map(|_| expect)
}

pub(super) fn resume_flags(args: &CloudConnectFlags, argv: &mut Vec<String>, same: bool) {
    target_flags(
        argv,
        args.table
            .as_deref()
            .filter(|t| gcp_export_table(t).is_some()),
        &args.metrics_project,
    );
    if same {
        if let Some(GcpExpect { target, setup_code }) = resume_expect(args) {
            argv.extend([
                format!("--setup-code={setup_code}"),
                format!("--location={}", target.location),
            ]);
        }
    }
}

fn summary(target: &GcpTarget) -> Result<Value, Failure> {
    let (project, account) = gcp_export_table(&target.export_table).ok_or_else(invalid_server)?;
    Ok(
        json!({"project_id":project,"export_table":target.export_table,"billing_account_id":account}),
    )
}

fn account_valid(account: &str) -> bool {
    account
        .split_once('@')
        .is_some_and(|(a, b)| !a.is_empty() && !b.is_empty())
        && !account.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn discover(
    runner: &Runner,
    args: &CloudConnectFlags,
    deadline: Instant,
    result: &mut ResultState,
) -> Result<(GcpTarget, String), Failure> {
    if args
        .table
        .as_deref()
        .is_some_and(|t| gcp_export_table(t).is_none())
    {
        return Err(Failure::new(
            "gcp_setup_refused",
            "Use a standard Google Cloud billing export table.",
            "use_web",
        ));
    }
    let mut random = [0u8; 26];
    getrandom::fill(&mut random)
        .map_err(|_| Failure::new("internal", "Could not prepare discovery.", "none"))?;
    let pin: String = random
        .iter()
        .map(|b| b"abcdefghijklmnopqrstuvwxyz234567"[(b & 31) as usize] as char)
        .collect();
    let mut argv = vec![
        format!("OTTTO-SETUP-{pin}"),
        "--plan-only".into(),
        "--json".into(),
        "--yes".into(),
    ];
    target_flags(&mut argv, args.table.as_deref(), &args.metrics_project);
    let out = runner.run(&Work::new()?, &argv, deadline, &mut result.choices)?;
    let plan: Value = serde_json::from_str(&out).map_err(|_| invalid_server())?;
    let table = string(&plan["target"], "billing_export_table").ok_or_else(invalid_server)?;
    let account = string(&plan, "gcloud_account")
        .filter(|a| account_valid(a))
        .ok_or_else(invalid_server)?;
    let target = GcpTarget {
        export_table: table.into(),
        location: string(&plan["target"], "location")
            .ok_or_else(invalid_server)?
            .into(),
        metrics_projects: args.metrics_project.clone(),
    };
    if !target.valid()
        || args.table.as_deref().is_some_and(|t| t != table)
        || plan["target"]["project_id"] != summary(&target)?["project_id"]
    {
        return Err(invalid_server());
    }
    Ok((target, account.into()))
}

fn unverified_script() -> Failure {
    Failure::new(
        "gcp_script_unverified",
        "Update Ottto or connect on the web.",
        "use_web",
    )
}

fn checked_code(attempt: &Value, target: &GcpTarget) -> Result<String, Failure> {
    let gcp = &attempt["gcp"];
    if gcp["script"]["version"] != GCP_SCRIPT_PIN.0 || gcp["script"]["sha256"] != GCP_SCRIPT_PIN.1 {
        return Err(unverified_script());
    }
    string(gcp, "setup_code")
        .filter(|code| target.view(code).is_some())
        .map(str::to_owned)
        .ok_or_else(invalid_server)
}

fn terminal(value: &Value) -> bool {
    matches!(string(value, "state"), Some("expired" | "cancelled"))
        || (value["state"] == "cli_failed"
            && matches!(string(value, "next_action"), Some("restart" | "use_web")))
}

fn already_connected() -> Failure {
    Failure::new(
        "reconnect_required",
        "Vertex AI is already connected. Use --reconnect to replace the connection.",
        "fix_flags",
    )
}

fn check_setup(
    output: &GcpSetupResult,
    expect: &GcpExpect,
    result: &mut ResultState,
) -> Result<(), Failure> {
    if !output.check(expect) {
        return Err(Failure::new(
            "target_mismatch",
            "The setup result does not match the Google Cloud target.",
            "restart",
        ));
    }
    result.monitoring =
        Some(json!({"requested":output.metrics_requested,"granted":output.metrics_effective}));
    Ok(())
}

// Allow time for discovery and signed ensure before reserving the apply budget.
fn check_setup_timeout(seconds: u64) -> Result<(), Failure> {
    if seconds < 600 {
        return Err(Failure::new(
            "vertex_timeout_too_short",
            "Vertex setup needs at least 600 seconds. Increase --timeout or omit it to use the default.",
            "fix_flags",
        ));
    }
    Ok(())
}

/// Once Google resources may exist, every failure names the command that settles
/// the attempt. Only a settled cancel can authorize undo.
pub(super) fn connect(
    invocation: &Invocation,
    args: &mut CloudConnectFlags,
    deadline: Instant,
    result: &mut ResultState,
) -> Result<(), Failure> {
    let mut may_exist = false;
    set_up(invocation, args, deadline, result, &mut may_exist).map_err(|mut error| {
        if may_exist {
            if result.cleanup.is_none() {
                result.cleanup = result
                    .attempt_id
                    .as_deref()
                    .map(|id| unverified_cleanup(id, invocation.output_mode));
            }
            error.message = format!("{} Google access may already exist.", error.message).into();
        }
        error
    })
}

fn set_up(
    invocation: &Invocation,
    args: &mut CloudConnectFlags,
    deadline: Instant,
    result: &mut ResultState,
    may_exist: &mut bool,
) -> Result<(), Failure> {
    // Even a failed preflight must preserve a targeted resume.
    result.request_id = args.request_id.clone();
    result.attempt_id = args.attempt.clone();
    if args.attempt.is_none() {
        check_setup_timeout(args.timeout)?;
    }
    progress(invocation, "checking_ottto", json!({}));
    let features = status(invocation, deadline, result)?;
    let human = invocation.output_mode == OutputMode::Human;
    let runner = Runner::new(human)?;
    // The signed ensure wakes the app. Check its live hello only before apply.
    require_mac(&features["agent_connect"])?;
    let request_id = match &args.request_id {
        Some(id) => id.clone(),
        None => new_request_id()?,
    };
    result.request_id = Some(request_id.clone());
    if let Some(id) = &args.attempt {
        let expect = resume_expect(args).ok_or_else(|| {
            Failure::new(
                "invalid_argument",
                "Use the complete Vertex resume command.",
                "fix_flags",
            )
        })?;
        result.target = Some(summary(&expect.target)?);
        *may_exist = true;
        let current = call(invocation, deadline, |timeout_ms| {
            Command::CloudConnectStatus {
                attempt_id: Some(id.clone()),
                timeout_ms,
            }
        })
        .inspect_err(|_| result.read_failed = true)?;
        if current["source"] != "vertex" {
            return Err(invalid_server());
        }
        if terminal(&current)
            || matches!(
                string(&current, "state"),
                Some("saved" | "cli_ready" | "cli_approval")
            )
        {
            return poll(
                invocation,
                deadline,
                result,
                current,
                id,
                &Expect::Gcp(expect),
            );
        }
        check_setup_timeout(args.timeout)?;
    }

    let (target, account) = discover(&runner, args, deadline, result)?;
    args.table = Some(target.export_table.clone());
    result.target = Some(summary(&target)?);
    let body = CloudConnectEnsure {
        source: "vertex".into(),
        reconnect: args.reconnect,
        restart: args.restart,
        metrics: false,
        client_request_id: request_id,
        observed_aws_account_id: None,
        gcp_target: Some(target.clone()),
    };
    let mut attempt = call(invocation, deadline, |timeout_ms| {
        Command::CloudConnectEnsure {
            body: body.clone(),
            timeout_ms,
        }
    })?;
    result.record_state(&attempt);
    result.web_url = web_url(&attempt).or(result.web_url.take());
    result.predecessor_cleanup = cleanup(&attempt, Reply::Ensure, invocation.output_mode);
    match string(&attempt, "state") {
        Some("web_open") => {
            return Err(Failure::new(
                "continue_on_web",
                "Continue the open setup in the Ottto web app.",
                "use_web",
            ))
        }
        Some("connected") => {
            result.target = None;
            return Err(already_connected());
        }
        _ => {}
    }
    let id = string(&attempt, "attempt_id")
        .filter(|id| cloud_uuid(id))
        .ok_or_else(invalid_server)?
        .to_owned();
    if args.attempt.as_ref().is_some_and(|old| old != &id) {
        return Err(invalid_server());
    }
    result.attempt_id = Some(id.clone());
    if attempt["state"] == "saved" {
        return Ok(());
    }
    if terminal(&attempt) {
        result.cleanup = cleanup(&attempt, Reply::Read, invocation.output_mode);
        return Err(Failure::new(
            string(&attempt, "code").unwrap_or("attempt_changed"),
            string(&attempt, "message").unwrap_or("This setup ended."),
            if attempt["next_action"] == "use_web" {
                "use_web"
            } else {
                "restart"
            },
        ));
    }
    let code = checked_code(&attempt, &target)?;
    args.setup_code = Some(code.clone());
    args.location = Some(target.location.clone());
    let expect = GcpExpect {
        target: target.clone(),
        setup_code: code.clone(),
    };
    progress(
        invocation,
        "attempt_ready",
        json!({"attempt_id":id,"target":result.target}),
    );
    if matches!(
        string(&attempt, "state"),
        Some("cli_pending" | "cli_failed")
    ) {
        require_mac(&attempt)?;
        let revision = attempt["input_revision"]
            .as_u64()
            .filter(|n| *n <= i32::MAX as u64)
            .ok_or_else(invalid_server)? as u32;
        let lines: Vec<String> =
            serde_json::from_value(attempt["plan"].clone()).map_err(|_| invalid_server())?;
        let view = target.view(&code).ok_or_else(invalid_server)?;
        progress(
            invocation,
            "plan",
            json!({"where":"mac","target":result.target,"view":view,"plan":lines}),
        );
        if human {
            println!("Google account  {}", sanitize_for_terminal(&account));
            println!(
                "Export table    {}\nView            {view}",
                target.export_table
            );
            for line in lines {
                println!("{}", sanitize_for_terminal(&line));
            }
            println!("Next, approve saving with Touch ID.");
        }
        let lock = runner.lock()?;
        capable(&status(invocation, deadline, result)?)?;
        let current = call(invocation, deadline, |timeout_ms| {
            Command::CloudConnectStatus {
                attempt_id: Some(id.clone()),
                timeout_ms,
            }
        })?;
        if current["source"] != "vertex" {
            return Err(invalid_server());
        }
        if current["state"] != attempt["state"]
            || current["input_revision"] != revision
            || terminal(&current)
        {
            drop(lock);
            *may_exist = true;
            return poll(
                invocation,
                deadline,
                result,
                current,
                &id,
                &Expect::Gcp(expect),
            );
        }
        if deadline.saturating_duration_since(Instant::now()) < APPLY_BUDGET {
            return Err(Failure::new(
                "timed_out",
                "Too little time remains to start Google setup. Run the same command again.",
                "run_again",
            ));
        }
        let work = Work::new()?;
        let mut argv = vec![
            code,
            "--yes".into(),
            "--expect-account".into(),
            account,
            "--expect-location".into(),
            target.location,
            "--result-file".into(),
            "result.json".into(),
        ];
        target_flags(&mut argv, args.table.as_deref(), &args.metrics_project);
        progress(invocation, "setup_running", json!({"attempt_id":id}));
        *may_exist = true;
        runner.run(&work, &argv, deadline, &mut result.choices)?;
        let output = work.result()?;
        check_setup(&output, &expect, result)?;
        let body = CloudConnectSubmit::Gcp {
            input_revision: revision,
            request_id: new_request_id()?,
            gcp_result: Box::new(output),
            expect: expect.clone(),
        };
        attempt = call(invocation, deadline, |timeout_ms| {
            Command::CloudConnectSubmit {
                attempt_id: id.clone(),
                body: body.clone(),
                timeout_ms,
            }
        })?;
        progress(invocation, "submitted", json!({"attempt_id":id}));
    }
    // An attempt past setup already has Google resources, also when another run made them.
    *may_exist = true;
    poll(
        invocation,
        deadline,
        result,
        attempt,
        &id,
        &Expect::Gcp(expect),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cleanup {
    attempt_id: String,
    setup_code: String,
    table: String,
    location: String,
    view: String,
    metrics_projects: Vec<String>,
}

fn settled(value: &Value, id: &str) -> Option<Cleanup> {
    if value["source"] != "vertex"
        || value["attempt_id"] != id
        || !terminal(value)
        || !cloud_uuid(id)
    {
        return None;
    }
    let data: Cleanup = serde_json::from_value(value["ended_attempt_cleanup"].clone()).ok()?;
    let target = GcpTarget {
        export_table: data.table.clone(),
        location: data.location.clone(),
        metrics_projects: data.metrics_projects.clone(),
    };
    (data.attempt_id == id && target.view(&data.setup_code)? == data.view).then_some(data)
}

pub(super) fn cleanup(value: &Value, reply: Reply, mode: OutputMode) -> Option<Value> {
    let id = if reply == Reply::Ensure {
        string(value, "predecessor_attempt_id").filter(|id| value["attempt_id"] != *id)?
    } else {
        string(value, "attempt_id")?
    };
    if !cloud_uuid(id) {
        return None;
    }
    match reply {
        Reply::Settled => {
            let data = settled(value, id)?;
            let mut argv = cancel_argv(id);
            argv.push("--undo".into());
            super::add_output_flags(&mut argv, mode);
            Some(json!({"verified":true,"view":data.view,"argv":argv}))
        }
        Reply::Read if !terminal(value) => None,
        _ => Some(unverified_cleanup(id, mode)),
    }
}

fn cancel_argv(id: &str) -> Vec<String> {
    ["ottto", "cloud", "cancel", "--attempt", id]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

fn unverified_cleanup(id: &str, mode: OutputMode) -> Value {
    let mut argv = cancel_argv(id);
    super::add_output_flags(&mut argv, mode);
    json!({"verified":false,"message":"Confirm this setup ended without saving before removing Google Cloud access.","settle_argv":argv})
}

pub(super) fn undo(value: &Value, id: &str, mode: OutputMode) -> Result<(), Failure> {
    let data = settled(value, id).ok_or_else(|| {
        Failure::new(
            "undo_unavailable",
            "Ottto could not confirm this setup is safe to remove.",
            "none",
        )
    })?;
    let runner = Runner::new(mode == OutputMode::Human)?;
    let _lock = runner.lock()?;
    let deadline = Instant::now() + Duration::from_secs(1200);
    let account = runner.account(deadline)?;
    if !account_valid(&account) {
        return Err(Failure::new(
            "gcp_preflight_failed",
            "Sign in to Google Cloud and run again.",
            "run_again",
        ));
    }
    let mut argv = vec![
        data.setup_code,
        "--undo".into(),
        "--yes".into(),
        "--location".into(),
        data.location,
        "--view".into(),
        data.view,
        "--expect-account".into(),
        account,
    ];
    target_flags(&mut argv, Some(&data.table), &data.metrics_projects);
    runner.run(&Work::new()?, &argv, deadline, &mut Vec::new())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    /// [behaviour] No provider can silently ignore a grant flag for the other.
    #[test]
    fn flags() {
        for (source, flag) in [
            ("vertex", "--metrics"),
            ("vertex", "--billing-only"),
            ("vertex", "--profile=work"),
            ("bedrock", "--table=p.d.t"),
            ("bedrock", "--metrics-project=my-test"),
        ] {
            assert!(crate::Cli::try_parse_from([
                "ottto", "cloud", "connect", "--source", source, flag
            ])
            .is_err());
        }
        assert!(crate::Cli::try_parse_from([
            "ottto",
            "cloud",
            "connect",
            "--source",
            "vertex",
            "--metrics-project=my-test",
            "--metrics-project=another"
        ])
        .is_ok());
    }

    /// [behaviour] The app must offer Touch ID and the server must pin the shipped bytes.
    #[test]
    fn preflight_and_resume() {
        let mut features = json!({"agent_connect":{"approval_methods":["browser"]},"approval_kinds":["gcp_billing_export"]});
        assert_eq!(capable(&features).unwrap_err().next_action, "set_up_on_mac");
        features["agent_connect"]["approval_methods"] = json!(["mac"]);
        assert!(capable(&features).is_ok());
        features["approval_kinds"] = json!([]);
        assert!(require_mac(&features["agent_connect"]).is_ok());
        assert_eq!(capable(&features).unwrap_err().next_action, "set_up_on_mac");

        let target = GcpTarget {
            export_table: "my-test.ds.gcp_billing_export_v1_AAAAAA_BBBBBB_CCCCCC".into(),
            location: "EU".into(),
            metrics_projects: vec!["my-test".into(), "second".into()],
        };
        let code = "OTTTO-SETUP-abcdefghijklmnopqrstuvwxyz";
        let attempt = json!({"gcp":{"script":{"version":GCP_SCRIPT_PIN.0,"sha256":GCP_SCRIPT_PIN.1},"setup_code":code}});
        assert_eq!(checked_code(&attempt, &target).unwrap(), code);
        for field in ["version", "sha256"] {
            let mut bad = attempt.clone();
            bad["gcp"]["script"][field] = json!("other");
            assert_eq!(
                checked_code(&bad, &target).unwrap_err().next_action,
                "use_web"
            );
        }
        let parse = |argv: Vec<String>| {
            let crate::Command::Cloud(cloud) = crate::Cli::try_parse_from(argv).unwrap().command
            else {
                panic!()
            };
            let crate::CloudCommand::Connect(args) = cloud.command else {
                panic!()
            };
            args
        };
        let mut args = parse(
            ["ottto", "cloud", "connect", "--source", "vertex"]
                .into_iter()
                .map(str::to_string)
                .collect(),
        );
        args.0.table = Some(target.export_table.clone());
        args.0.metrics_project = target.metrics_projects.clone();
        args.0.setup_code = Some(code.into());
        args.0.location = Some(target.location.clone());
        let argv = super::super::resume(
            &args,
            OutputMode::Json,
            &super::super::timed_out(),
            Some("retry"),
            Some("44444444-4444-4444-8444-444444444444"),
        );
        assert_eq!(
            resume_expect(&parse(argv)),
            Some(GcpExpect {
                target,
                setup_code: code.into()
            })
        );
    }

    /// [regress] Neither an impossible budget nor a required replacement can
    /// be resolved by repeating the same invocation.
    #[test]
    fn flag_corrections_have_no_resume() {
        let cli = crate::Cli::try_parse_from([
            "ottto",
            "cloud",
            "connect",
            "--source",
            "vertex",
            "--timeout",
            "300",
        ])
        .unwrap();
        let crate::Command::Cloud(cloud) = cli.command else {
            panic!()
        };
        let crate::CloudCommand::Connect(mut args) = cloud.command else {
            panic!()
        };
        let mut result = ResultState::default();
        let invocation = super::super::tests::cloud_invocation("unused".into());
        let mut error = connect(
            &invocation,
            &mut args.0,
            Instant::now() + APPLY_BUDGET,
            &mut result,
        )
        .unwrap_err();
        assert_eq!(error.next_action, "fix_flags");
        assert!(error.message.contains("--timeout"));
        assert!(super::super::resume_after(&args, OutputMode::Json, &mut error, &result).is_none());

        args.0.timeout = 1200;
        result.request_id = Some("retry".into());
        let mut error = already_connected();
        assert!(error.message.contains("--reconnect"));
        assert!(super::super::resume_after(&args, OutputMode::Json, &mut error, &result).is_none());
    }

    /// [regress] The final saved reply keeps both the server warning and the
    /// checked local grants, even when one project was skipped.
    #[test]
    fn saved_replacement_with_partial_monitoring() {
        let table = "my-test.ds.gcp_billing_export_v1_AAAAAA_BBBBBB_CCCCCC";
        let expect = GcpExpect {
            target: GcpTarget {
                export_table: table.into(),
                location: "EU".into(),
                metrics_projects: vec!["my-test".into(), "second".into()],
            },
            setup_code: "OTTTO-SETUP-abcdefghijklmnopqrstuvwxyz".into(),
        };
        let output = serde_json::from_value(json!({
            "project_id":"my-test","project_number":"123","pool_id":"ottto-abcdefgh",
            "provider_id":"ottto-aws-abcdefgh","billing_export_table":table,
            "location":"EU","script_version":"v4",
            "billing_view":"my-test.ottto_ai_billing_eu.vertex_rows_abcdefgh",
            "metrics_requested":["my-test","second"],"metrics_effective":["second"]
        }))
        .unwrap();
        let mut result = ResultState {
            source: Some("vertex"),
            ..ResultState::default()
        };
        check_setup(&output, &expect, &mut result).unwrap();
        let warning = "Remove older access. Keep the new provider.";
        let saved = json!({"state":"saved","source":"vertex","older_access_instructions":warning});
        let invocation = super::super::tests::cloud_invocation("unused".into());
        poll(
            &invocation,
            Instant::now(),
            &mut result,
            saved,
            "attempt",
            &Expect::Gcp(expect),
        )
        .unwrap();
        let payload = result.payload(OutputMode::Json, None, None, None, None);
        assert_eq!(payload["older_access_instructions"], warning);
        assert_eq!(
            payload["monitoring"],
            json!({"requested":["my-test","second"],"granted":["second"]})
        );
    }

    /// [behaviour] Expiry can race a save. Only a matching cancel reply offers undo.
    #[test]
    fn settlement() {
        let id = "44444444-4444-4444-8444-444444444444";
        let mut attempt = json!({"source":"vertex","state":"expired","attempt_id":id,"ended_attempt_cleanup":{
            "attempt_id":id,"setup_code":"OTTTO-SETUP-abcdefghijklmnopqrstuvwxyz","table":"my-test.ds.gcp_billing_export_v1_AAAAAA_BBBBBB_CCCCCC","location":"EU","metrics_projects":[],"view":"my-test.ottto_ai_billing_eu.vertex_rows_abcdefgh"}});
        let read = cleanup(&attempt, Reply::Read, OutputMode::Json).unwrap();
        assert!(read["argv"].is_null() && read["settle_argv"].is_array());
        assert_eq!(
            cleanup(&attempt, Reply::Settled, OutputMode::Json).unwrap()["argv"],
            json!([
                "ottto",
                "cloud",
                "cancel",
                "--attempt",
                id,
                "--undo",
                "--json"
            ])
        );
        for (mode, flags) in [
            (OutputMode::Human, vec![]),
            (OutputMode::Json, vec!["--json"]),
            (OutputMode::Ndjson, vec!["--json", "--watch"]),
        ] {
            let read = cleanup(&attempt, Reply::Read, mode).unwrap();
            let undo = cleanup(&attempt, Reply::Settled, mode).unwrap();
            assert_eq!(
                json!(&read["settle_argv"].as_array().unwrap()[5..]),
                json!(flags)
            );
            assert_eq!(json!(&undo["argv"].as_array().unwrap()[6..]), json!(flags));
        }
        attempt["state"] = json!("saved");
        assert!(cleanup(&attempt, Reply::Settled, OutputMode::Json).is_none());
        attempt["state"] = json!("cancelled");
        attempt["ended_attempt_cleanup"]["attempt_id"] =
            json!("55555555-5555-4555-8555-555555555555");
        assert!(cleanup(&attempt, Reply::Settled, OutputMode::Json).is_none());
    }

    /// [behaviour] Old services fail the preflight before any Google work.
    #[test]
    fn old_service() {
        let command = Command::CloudStatus {
            source: Some("vertex".into()),
        };
        assert_eq!(
            ottto_protocol::expected_local_control_protocol_version(&command),
            30
        );
        let message =
            ottto_protocol::validate_local_control_protocol_version(29, &command).unwrap_err();
        let error = super::super::daemon_failure(ottto_protocol::CliError {
            code: ottto_protocol::CliErrorCode::InvalidRequest,
            message,
            retryable: false,
            details: Default::default(),
        });
        assert_eq!(
            (error.code.as_str(), error.next_action.as_str()),
            ("service_outdated", "use_web")
        );
    }
}
