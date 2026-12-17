//! Vertex setup binds discovery to a signed attempt before the first Google write.
mod runner;
use self::runner::{Runner, Work};
use super::{
    call, check_features, invalid_server, new_request_id, poll, progress, remaining, string,
    timed_out, web_url, Command, Failure, Invocation, OutputMode, Reply, ResultState,
};
use crate::{sanitize_for_terminal, CloudConnectFlags};
use ottto_protocol::{
    cloud_uuid, gcp_export_table, CloudConnectEnsure, CloudConnectSubmit, Expect, GcpTarget,
    GCP_SCRIPT_PIN,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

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

fn capable(status: &Value) -> Result<(), Failure> {
    if !status["approval_kinds"]
        .as_array()
        .is_some_and(|kinds| kinds.iter().any(|k| k == "gcp_billing_export"))
        || !status["agent_connect"]["approval_methods"]
            .as_array()
            .is_some_and(|m| m.iter().any(|v| v == "mac"))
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

fn resume_expect(args: &CloudConnectFlags) -> Option<Expect> {
    let expect = Expect::Gcp {
        target: GcpTarget {
            export_table: args.table.clone()?,
            location: args.location.clone()?,
            metrics_projects: args.metrics_project.clone(),
        },
        setup_code: args.setup_code.clone()?,
    };
    expect.valid().then_some(expect)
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
        if let Some(Expect::Gcp { target, setup_code }) = resume_expect(args) {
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

fn checked_code(attempt: &Value, target: &GcpTarget) -> Result<String, Failure> {
    let gcp = &attempt["gcp"];
    if gcp["script"]["version"] != GCP_SCRIPT_PIN.0 || gcp["script"]["sha256"] != GCP_SCRIPT_PIN.1 {
        return Err(Failure::new(
            "gcp_script_unverified",
            "Update Ottto or connect on the web.",
            "use_web",
        ));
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

pub(super) fn connect(
    invocation: &Invocation,
    args: &mut CloudConnectFlags,
    deadline: Instant,
    result: &mut ResultState,
) -> Result<(), Failure> {
    // Even a failed preflight must preserve a targeted resume.
    result.request_id = args.request_id.clone();
    result.attempt_id = args.attempt.clone();
    progress(invocation, "checking_ottto", json!({}));
    let features = status(invocation, deadline, result)?;
    let human = invocation.output_mode == OutputMode::Human;
    let runner = Runner::new(human)?;
    capable(&features)?;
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
        if let Expect::Gcp { target, .. } = &expect {
            result.target = Some(summary(target)?);
        }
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
            return poll(invocation, deadline, result, current, id, &expect);
        }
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
    result.state = string(&attempt, "state").map(str::to_owned);
    result.web_url = web_url(&attempt).or(result.web_url.take());
    result.predecessor_cleanup = cleanup(&attempt, Reply::Ensure);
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
            return Err(Failure::new(
                "reconnect_required",
                "Vertex AI is already connected.",
                "fix_flags",
            ));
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
        result.cleanup = cleanup(&attempt, Reply::Read);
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
    let expect = Expect::Gcp {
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
        if !attempt["approval_methods"]
            .as_array()
            .is_some_and(|m| m.iter().any(|v| v == "mac"))
        {
            return Err(app_required());
        }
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
        let lock = runner.lock(&code)?;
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
            return poll(invocation, deadline, result, current, &id, &expect);
        }
        if remaining(deadline)? < Duration::from_secs(300) {
            return Err(timed_out());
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
        runner.run(&work, &argv, deadline, &mut result.choices)?;
        let output = work.result()?;
        if !output.check(&expect) {
            return Err(Failure::new(
                "target_mismatch",
                "The setup result does not match the Google Cloud target.",
                "restart",
            ));
        }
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
    poll(invocation, deadline, result, attempt, &id, &expect)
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

pub(super) fn cleanup(value: &Value, reply: Reply) -> Option<Value> {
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
            Some(
                json!({"verified":true,"view":data.view,"argv":["ottto","cloud","cancel","--attempt",id,"--undo","--json"]}),
            )
        }
        Reply::Read if !terminal(value) => None,
        _ => Some(
            json!({"verified":false,"message":"Confirm this setup ended without saving before removing Google Cloud access.","settle_argv":["ottto","cloud","cancel","--attempt",id,"--json"]}),
        ),
    }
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
    let _lock = runner.lock(&data.setup_code)?;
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
        assert!(capable(&features).is_err());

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
            &timed_out(),
            Some("retry"),
            Some("44444444-4444-4444-8444-444444444444"),
        );
        assert_eq!(
            resume_expect(&parse(argv)),
            Some(Expect::Gcp {
                target,
                setup_code: code.into()
            })
        );
    }

    /// [behaviour] Expiry can race a save. Only a matching cancel reply offers undo.
    #[test]
    fn settlement() {
        let id = "44444444-4444-4444-8444-444444444444";
        let mut attempt = json!({"source":"vertex","state":"expired","attempt_id":id,"ended_attempt_cleanup":{
            "attempt_id":id,"setup_code":"OTTTO-SETUP-abcdefghijklmnopqrstuvwxyz","table":"my-test.ds.gcp_billing_export_v1_AAAAAA_BBBBBB_CCCCCC","location":"EU","metrics_projects":[],"view":"my-test.ottto_ai_billing_eu.vertex_rows_abcdefgh"}});
        let read = cleanup(&attempt, Reply::Read).unwrap();
        assert!(read["argv"].is_null() && read["settle_argv"].is_array());
        assert_eq!(
            cleanup(&attempt, Reply::Settled).unwrap()["argv"],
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
        attempt["state"] = json!("saved");
        assert!(cleanup(&attempt, Reply::Settled).is_none());
        attempt["state"] = json!("cancelled");
        attempt["ended_attempt_cleanup"]["attempt_id"] =
            json!("55555555-5555-4555-8555-555555555555");
        assert!(cleanup(&attempt, Reply::Settled).is_none());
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
