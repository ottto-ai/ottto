//! Run the command handler in isolation with a scripted service and Google tools.
use super::*;
use crate::cloud_connect::{run, tests::cloud_invocation};
use crate::OutputMode;
use clap::Parser;
use ottto_protocol::{LocalControlResponse, GCP_SCRIPT_PIN};
use serde_json::{json, Value};
use std::io::Read;
use std::os::unix::net::{UnixListener, UnixStream};

pub(in crate::cloud_connect::gcp::runner) const HOME: &str = "OTTTO_VERTEX_FIXTURE_HOME";
const CASE: &str = "OTTTO_VERTEX_FLOW_CASE";
const ID: &str = "44444444-4444-4444-8444-444444444444";
const CODE: &str = "OTTTO-SETUP-abcdefghijklmnopqrstuvwxyz";
const TABLE: &str = "my-test.ds.gcp_billing_export_v1_AAAAAA_BBBBBB_CCCCCC";
const WARNING: &str = "Older access remains. Keep the new provider.";

pub(in crate::cloud_connect::gcp::runner) const STUB: &[u8] = br#"set -eu
case "$2" in
  --plan-only)
    echo discover >> "$HOME/events"
    case "$(cat "$HOME/case")" in
      limited|empty)
        if [ "$(cat "$HOME/case")" = limited ]; then
          echo '  1) my-test.ds.gcp_billing_export_v1_AAAAAA_BBBBBB_CCCCCC' >&2
          echo 'Stopped: Only 50 projects were checked. Run again with --table P.D.T to choose a table.' >&2
        else
          echo 'Stopped: Only 50 projects were checked. Give the export with --table.' >&2
        fi
        exit 4 ;;
    esac
    echo '{"gcloud_account":"test@example.com","target":{"project_id":"my-test","location":"EU","billing_export_table":"my-test.ds.gcp_billing_export_v1_AAAAAA_BBBBBB_CCCCCC"}}'
    ;;
  --undo)
    echo undo >> "$HOME/events"
    echo 'Remove by hand after verifying the resources belong to this setup.
  Delete only the verified view.
Stopped: Could not verify ownership.' >&2
    exit 6
    ;;
  *)
    echo apply >> "$HOME/events"
    case "$(cat "$HOME/case")" in
      fail5|human5)
        echo 'Stopped: Grant failed.
Stopped part way. To undo what was created, run:
  bash forbidden' >&2
        exit 5 ;;
      fail6)
        echo 'Stopped: View differs. Start a new connection. Check access first.
Remove by hand after verifying the resources belong to this setup.
  Delete only the verified view.' >&2
        exit 6 ;;
      bad-result) echo '{}' > result.json; exit 0 ;;
      interrupt) kill -INT "$PPID"; exit 5 ;;
    esac
    echo '{"project_id":"my-test","project_number":"123","pool_id":"ottto-abcdefgh","provider_id":"ottto-aws-abcdefgh","billing_export_table":"my-test.ds.gcp_billing_export_v1_AAAAAA_BBBBBB_CCCCCC","location":"EU","script_version":"v4","billing_view":"my-test.ottto_ai_billing_eu.vertex_rows_abcdefgh","metrics_requested":[],"metrics_effective":[]}' > result.json
    ;;
esac
"#;

pub(in crate::cloud_connect::gcp::runner) fn assert_setup_allowed() {
    assert!(
        std::env::var_os("OTTTO_VERTEX_NO_SETUP").is_none(),
        "unexpected tool lookup or work directory"
    );
}

fn serve(listener: UnixListener, home: PathBuf, case: String) {
    let mut events = OpenOptions::new()
        .append(true)
        .open(home.join("events"))
        .unwrap();
    let mut ensured = false;
    for stream in listener.incoming() {
        let mut stream = stream.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).unwrap();
        if bytes.is_empty() {
            break;
        }
        let request: Value = serde_json::from_slice(&bytes).unwrap();
        let name = request["command"].as_str().unwrap();
        writeln!(events, "{name}").unwrap();
        let version = match name {
            "cloud_status" => {
                assert_eq!(request["source"], "vertex");
                15
            }
            "cloud_connect_status" | "cloud_connect_cancel" => 29,
            _ => 30,
        };
        assert_eq!(request["protocol_version"], version);
        if name == "cloud_connect_poll" {
            assert!(request.get("observed_aws_account_id").is_none());
        }
        if matches!(name, "cloud_connect_poll" | "cloud_connect_submit") {
            let expected = json!({"target":{"export_table":TABLE,"location":"EU","metrics_projects":[]},"setup_code":CODE});
            let field = if name == "cloud_connect_poll" {
                &request["gcp_expect"]
            } else {
                &request["body"]["expect"]
            };
            assert_eq!(field, &expected);
        }
        let payload = match name {
            _ if case.ends_with("-failed") => json!({"cloud_error":{
                "code":"server_unavailable","message":"Try again.","next_action":"run_again"
            }}),
            "cloud_status" if case == "no-answer" => continue,
            "cloud_status" if case == "legacy-server" => {
                json!({"signer":"available","approval_kinds":[]})
            }
            "cloud_status" if case.contains("service29") => json!({"signer":"available",
                "agent_connect":{"enabled":!case.ends_with("off"),"keys":{"device":true},"approval_methods":["mac"]}}),
            "cloud_status" => {
                let kinds = if ensured && case != "old" {
                    vec!["gcp_billing_export"]
                } else {
                    vec![]
                };
                json!({"signer":"available","agent_connect":{"enabled":!case.ends_with("off"),"keys":{"device":true},
                    "approval_methods":["mac"]},"approval_kinds":kinds})
            }
            "cloud_connect_ensure" => {
                ensured = true;
                let state = if case == "repeat-approval" {
                    "cli_approval"
                } else {
                    "cli_pending"
                };
                let hash = if case.starts_with("repeat-") {
                    assert_eq!(request["body"]["client_request_id"], "retry");
                    "changed"
                } else {
                    GCP_SCRIPT_PIN.1
                };
                json!({"source":"vertex","attempt_id":ID,"state":state,"input_revision":1,
                    "approval_methods":["mac"],"plan":[],"gcp":{"setup_code":CODE,
                    "script":{"version":GCP_SCRIPT_PIN.0,"sha256":hash}}})
            }
            "cloud_connect_status" => json!({"source":"vertex","attempt_id":ID,
                "state":if case.starts_with("poll") {"cli_approval"} else {"cli_pending"},"input_revision":1}),
            "cloud_connect_submit" | "cloud_connect_poll" if case.ends_with("refused") => {
                json!({"cloud_error":{
                    "code":"attempt_not_open","message":"The attempt ended.","next_action":"restart"
                }})
            }
            "cloud_connect_submit" | "cloud_connect_poll" => json!({"source":"vertex",
                "attempt_id":ID,"state":"saved","older_access_instructions":WARNING}),
            "cloud_connect_cancel" if case == "undo-bedrock" => json!({"source":"bedrock",
                "state":"cancelled","attempt_id":ID}),
            "cloud_connect_cancel" => json!({"source":"vertex","state":"cancelled","attempt_id":ID,
                "ended_attempt_cleanup":{"attempt_id":ID,"setup_code":CODE,"table":TABLE,
                    "location":"EU","view":"my-test.ottto_ai_billing_eu.vertex_rows_abcdefgh","metrics_projects":[]}}),
            _ => panic!("unexpected command {name}"),
        };
        let error = match case.as_str() {
            "unpaired" => Some((
                ottto_protocol::CliErrorCode::InvalidRequest,
                "ottto cloud requires this Mac to be connected to Ottto",
            )),
            "server-down" => Some((
                ottto_protocol::CliErrorCode::BackendUnavailable,
                "Ottto is unavailable",
            )),
            _ => None,
        }
        .map(|(code, message)| ottto_protocol::CliError {
            code,
            message: message.into(),
            retryable: false,
            details: Default::default(),
        });
        let reply = LocalControlResponse {
            request_id: request["request_id"].as_str().unwrap().into(),
            ok: error.is_none(),
            payload: error.is_none().then_some(payload),
            error,
        };
        stream
            .write_all(&serde_json::to_vec(&reply).unwrap())
            .unwrap();
    }
}

fn invoke(case: &str) {
    let home = PathBuf::from(std::env::var_os(HOME).unwrap());
    let mut invocation = cloud_invocation(home.join("socket"));
    let mut args = vec!["ottto", "cloud"];
    if case.starts_with("undo") {
        args.extend(["cancel", "--attempt", ID, "--undo"]);
    } else if case == "status-failed" {
        args.extend(["status", "--attempt", ID]);
    } else if case == "cancel-failed" {
        args.extend(["cancel", "--attempt", ID]);
    } else {
        let timeout = match case {
            "short" | "pending" => "301",
            "poll" | "poll-refused" => "30",
            _ => "600",
        };
        args.extend(["connect", "--source", "vertex", "--timeout", timeout]);
        if case.starts_with("repeat-") {
            args.extend(["--request-id", "retry"]);
        }
        if case.starts_with("resume-") || matches!(case, "poll" | "poll-refused" | "pending") {
            args.extend([
                "--attempt",
                ID,
                "--request-id",
                "retry",
                "--setup-code",
                CODE,
                "--location",
                "EU",
                "--table",
                TABLE,
            ]);
        }
        if matches!(case, "apply" | "human5") {
            invocation.output_mode = OutputMode::Human;
        }
    }
    let crate::Command::Cloud(cloud) = crate::Cli::try_parse_from(args).unwrap().command else {
        panic!()
    };
    let exit = run(invocation, cloud.command);
    assert_eq!(exit == 0, matches!(case, "apply" | "poll"));
}

fn exercise(case: &str, expected: &[&str]) -> String {
    let home = Work::new().unwrap();
    let passive = !expected.contains(&"discover") && !expected.contains(&"undo");
    let support = home.0.join("Library/Application Support/Ottto");
    fs::create_dir_all(&support).unwrap();
    fs::write(support.join("existing"), b"previous release").unwrap();
    if !passive {
        for tool in ["gcloud", "jq"] {
            let mut file = home.file(tool).unwrap();
            file.write_all(b"#!/bin/sh\necho test@example.com\n")
                .unwrap();
            file.set_permissions(fs::Permissions::from_mode(0o700))
                .unwrap();
        }
    }
    drop(home.file("events").unwrap());
    fs::write(home.0.join("case"), case).unwrap();
    let path = home.0.join("socket");
    let listener = UnixListener::bind(&path).unwrap();
    let dir = home.0.clone();
    let name = case.to_owned();
    let server = std::thread::spawn(move || serve(listener, dir, name));
    let mut child = Command::new(std::env::current_exe().unwrap());
    if passive && case != "resume-missing" {
        child.env("OTTTO_VERTEX_NO_SETUP", "1");
    }
    let output = child
        .args([
            "--exact",
            std::thread::current().name().unwrap(),
            "--nocapture",
        ])
        .env("HOME", &home.0)
        .env(HOME, &home.0)
        .env(CASE, case)
        .output()
        .unwrap();
    drop(UnixStream::connect(path).unwrap());
    server.join().unwrap();
    assert!(output.status.success(), "{case}: {output:?}");
    if passive {
        assert_eq!(fs::read_dir(&support).unwrap().count(), 1, "{case}");
        assert_eq!(
            fs::read(support.join("existing")).unwrap(),
            b"previous release"
        );
        assert_eq!(fs::read_dir(&home.0).unwrap().count(), 4, "{case}");
    }
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("1 passed"), "{stdout}");
    let events = fs::read_to_string(home.0.join("events")).unwrap();
    assert_eq!(
        events.lines().collect::<Vec<_>>(),
        expected,
        "{case}: {stdout}"
    );
    stdout
}

fn payload(output: &str) -> Value {
    serde_json::Deserializer::from_str(&output[output.find('{').unwrap()..])
        .into_iter::<Value>()
        .next()
        .unwrap()
        .unwrap()
}

/// [regress] A refused setup ends with a single passive feature read.
#[test]
fn vertex_off_stops_before_local_setup() {
    if let Ok(case) = std::env::var(CASE) {
        invoke(&case);
        return;
    }
    for (case, code) in [
        ("off", "source_web_only"),
        ("legacy-server", "server_unsupported"),
        ("no-answer", "daemon_unavailable"),
        ("unpaired", "not_paired"),
        ("server-down", "invalid_server_field"),
        ("service29", "service_outdated"),
        ("service29-off", "source_web_only"),
    ] {
        let failed = payload(&exercise(case, &["cloud_status"]));
        assert_eq!(failed["code"], code, "{case}: {failed}");
        assert!(failed["cleanup"].is_null());
    }
}

/// [regress] A targeted resume or a replayed ensure may already have made grants.
#[test]
fn vertex_resume_preserves_settlement() {
    if let Ok(case) = std::env::var(CASE) {
        invoke(&case);
        return;
    }
    let status = &["cloud_status"][..];
    let ensured = &["cloud_status", "discover", "cloud_connect_ensure"][..];
    for (case, code, events) in [
        ("resume-off", "source_web_only", status),
        ("resume-service29", "service_outdated", status),
        (
            "resume-missing",
            "local_tools_missing",
            &["cloud_status", "cloud_connect_status"],
        ),
        ("repeat-pending", "gcp_script_unverified", ensured),
        ("repeat-approval", "gcp_script_unverified", ensured),
    ] {
        let failed = payload(&exercise(case, events));
        assert_eq!(failed["code"], code, "{case}: {failed}");
        assert!(failed["message"]
            .as_str()
            .unwrap()
            .contains("Google access may already exist."));
        assert_eq!(failed["cleanup"]["verified"], false);
        assert_eq!(
            failed["cleanup"]["settle_argv"],
            json!(["ottto", "cloud", "cancel", "--attempt", ID, "--json"])
        );
    }
}

/// [regress] Exercise the actual connect and cancel arms, including human and
/// JSON rendering. The script and socket append to one ordered event log.
#[test]
fn vertex_command_flow() {
    if let Ok(case) = std::env::var(CASE) {
        invoke(&case);
        return;
    }
    for (case, command, source) in [
        ("undo-failed", "cloud_connect_cancel", json!("vertex")),
        ("cancel-failed", "cloud_connect_cancel", Value::Null),
        ("status-failed", "cloud_connect_status", Value::Null),
    ] {
        let failed = payload(&exercise(case, &[command]));
        assert_eq!(failed.get("source"), Some(&source));
    }
    let undo = payload(&exercise("undo-bedrock", &["cloud_connect_cancel"]));
    assert_eq!(undo["source"], "bedrock");
    assert_eq!(undo["code"], "undo_unavailable");
    for (case, choices) in [("limited", json!([TABLE])), ("empty", json!([]))] {
        let limited = payload(&exercise(case, &["cloud_status", "discover"]));
        assert_eq!(limited["code"], "table_choice_needed");
        assert_eq!(limited["choices"], choices);
        assert!(limited["message"].as_str().unwrap().contains("50 projects"));
        assert!(limited["resume"].is_null());
    }
    let short = payload(&exercise("short", &[]));
    assert_eq!(short["next_action"], "fix_flags");
    let pending = payload(&exercise(
        "pending",
        &["cloud_status", "cloud_connect_status"],
    ));
    assert_eq!(pending["next_action"], "fix_flags");
    let poll = payload(&exercise(
        "poll",
        &["cloud_status", "cloud_connect_status", "cloud_connect_poll"],
    ));
    assert_eq!(poll["status"], "saved");
    // A resume that only waits must still say how to settle what setup made.
    let refused = payload(&exercise(
        "poll-refused",
        &["cloud_status", "cloud_connect_status", "cloud_connect_poll"],
    ));
    assert!(refused["message"]
        .as_str()
        .unwrap()
        .contains("Google access may already exist."));
    assert_eq!(refused["cleanup"]["verified"], false);

    let old = payload(&exercise(
        "old",
        &[
            "cloud_status",
            "discover",
            "cloud_connect_ensure",
            "cloud_status",
        ],
    ));
    assert_eq!(old["next_action"], "set_up_on_mac");
    assert!(old["cleanup"].is_null());
    let through_submit = [
        "cloud_status",
        "discover",
        "cloud_connect_ensure",
        "cloud_status",
        "cloud_connect_status",
        "apply",
        "cloud_connect_submit",
    ];
    let through_apply = &through_submit[..6];
    let human = exercise("apply", &through_submit);
    assert!(human.lines().any(|line| line == WARNING), "{human}");
    assert!(!human.contains("ottto cloud cancel"));

    let warning = "Google access may already exist.";
    let human = exercise("human5", through_apply);
    assert!(human.contains(warning));
    assert!(human.contains(&format!("ottto cloud cancel --attempt {ID}")));
    assert!(!human.contains("--undo"));
    for (case, code, action) in [
        ("fail5", "gcp_setup_failed", "run_again"),
        ("fail6", "gcp_setup_refused", "restart"),
        ("bad-result", "gcp_setup_failed", "run_again"),
        ("interrupt", "gcp_setup_interrupted", "run_again"),
        ("refused", "attempt_not_open", "restart"),
    ] {
        let events = if case == "refused" {
            &through_submit[..]
        } else {
            through_apply
        };
        let failed = payload(&exercise(case, events));
        assert_eq!(failed["code"], code, "{failed}");
        assert_eq!(failed["next_action"], action);
        assert!(failed["message"].as_str().unwrap().contains(warning));
        assert_eq!(failed["cleanup"]["verified"], false);
        assert!(failed["cleanup"]["argv"].is_null());
        assert_eq!(
            failed["cleanup"]["settle_argv"],
            json!(["ottto", "cloud", "cancel", "--attempt", ID, "--json"])
        );
        let resume = failed["resume"]["argv"].as_array().unwrap();
        assert_eq!(resume.contains(&json!("--restart")), action == "restart");
        assert_eq!(
            resume.contains(&json!(format!("--attempt={ID}"))),
            action == "run_again"
        );
        if case == "fail6" {
            // Manual removal waits for a settled cancel. Undo shows it below.
            assert!(!failed
                .to_string()
                .contains("Delete only the verified view."));
        }
    }

    let undo = payload(&exercise("undo", &["cloud_connect_cancel", "undo"]));
    assert_eq!(undo["code"], "gcp_setup_refused");
    assert!(undo["reason"]
        .as_str()
        .unwrap()
        .contains("Delete only the verified view."));
    assert_eq!(undo["next_action"], "none");
    assert!(undo["cleanup"].is_null() && undo["resume"].is_null());
}
