pub(super) mod flow;

use super::*;
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};

fn stub() -> Runner {
    Runner {
        user: launch_user().unwrap(),
        path: SYSTEM.into(),
        human: false,
    }
}

/// [format] The embedded bytes match the server's v4 pin.
#[test]
fn embedded_script_digest() {
    verify_script(SCRIPT).unwrap();
    assert_eq!(
        verify_script(&SCRIPT[1..]).unwrap_err().code,
        "gcp_script_unverified"
    );
}

/// The flow stub cannot detect changes to messages and names in the actual script.
/// Proxy and TLS diagnostics from external tools are covered by network_diagnostics.
#[test]
fn embedded_script_matches_runner_contract() {
    let script = std::str::from_utf8(SCRIPT).unwrap();
    for fragment in [
        "Stopped: ",
        "Stopped part way.",
        "Remove by hand ",
        "Start a new connection.",
        "standard Google Cloud billing export",
        "Could not remove the Monitoring binding for ",
        "  $n) $t",
        "HTTP_STATUS=000",
        "HTTP $HTTP_STATUS.",
        "HTTP $HTTP_STATUS ($HTTP_REASON).",
        "OTTTO-SETUP-([a-z2-7]{26})",
        "P8=${PIN26:0:8}",
        "POOL=ottto-$P8",
        "PROVIDER=ottto-aws-$P8",
        "VIEW_ID=vertex_rows_$P8",
        "VIEW_DS=ottto_ai_billing_$loc_slug",
        "tr '[:upper:]-' '[:lower:]_'",
        "VIEW=$PROJECT.$VIEW_DS.$VIEW_ID",
        "gcp_billing_export_(resource_)?v1_",
        "gcloud_account:",
        "target: {project_id:",
        "project_number:",
        "pool_id:",
        "provider_id:",
        "billing_export_table:",
        "location:",
        "script_version:\"v4\"",
        "billing_view:",
        "metrics_requested:",
        "metrics_effective:",
    ] {
        assert!(
            script.contains(fragment),
            "missing script fragment {fragment:?}"
        );
    }
}

#[test]
fn script_runs_from_memory_with_literal_arguments() {
    let work = Work::new().unwrap();
    let output = stub()
        .script(
            &work,
            br#"test ! -e setup.sh && ! read -r line && echo "$0 $1""#,
            &["$HOME".into()],
            Instant::now() + Duration::from_secs(10),
            &mut vec![],
        )
        .unwrap();
    assert_eq!(output.trim(), "ottto-gcp $HOME");
}

/// Use a separate process. A child that a parallel test is starting holds a copy
/// of the open lock file until it executes, so the lock can outlive the drop.
#[test]
fn apply_and_undo_share_one_lock() {
    const MARKER: &str = "OTTTO_TEST_VERTEX_LOCK";
    if std::env::var_os(MARKER).is_none() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "cloud_connect::gcp::runner::tests::apply_and_undo_share_one_lock",
            ])
            .env(MARKER, "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        return;
    }
    let home = Work::new().unwrap();
    let mut runner = stub();
    runner.user.home = home.0.clone();
    let guard = runner.lock().unwrap();
    assert_eq!(runner.lock().unwrap_err().code, "connect_busy");
    drop(guard);
    drop(runner.lock().unwrap());
    let mut entries = fs::read_dir(home.0.join("Library/Application Support/Ottto")).unwrap();
    assert_eq!(entries.next().unwrap().unwrap().file_name(), "vertex.lock");
    assert!(entries.next().is_none());
}

/// [behaviour] No inherited tool or configuration can change the resolved command.
#[test]
fn tools_and_environment() {
    assert_eq!(resolve(SYSTEM, &[]).unwrap_err().next_action, "use_web");
    let work = Work::new().unwrap();
    for tool in ["gcloud", "jq"] {
        let file = work.file(tool).unwrap();
        file.set_permissions(fs::Permissions::from_mode(0o700))
            .unwrap();
    }
    let runner = Runner {
        path: resolve(SYSTEM, std::slice::from_ref(&work.0)).unwrap(),
        ..stub()
    };
    let mut cmd = Command::new("/bin/bash");
    cmd.env("CLOUDSDK_PYTHON", "bad")
        .env("BASH_ENV", "bad")
        .env("HTTPS_PROXY", "bad")
        .env("PATH", "./bad")
        .args(["-c", "echo \"$CLOUDSDK_PYTHON$BASH_ENV$HTTPS_PROXY$PATH\""]);
    let output = runner
        .execute(
            &work,
            &mut cmd,
            Instant::now() + Duration::from_secs(10),
            &mut vec![],
        )
        .unwrap();
    assert_eq!(output.trim(), format!("{SYSTEM}:{}", work.0.display()));
}

/// [regress] An absolute SDK install works from its home directory and from root.
/// Use a separate process so parallel tests keep their working directory.
#[test]
fn sdk_install_and_system_jq() {
    const MARKER: &str = "OTTTO_TEST_VERTEX_HOME";
    if let Some(home) = std::env::var_os(MARKER) {
        let sdk = PathBuf::from(home).join("google-cloud-sdk/bin");
        let system = sdk.parent().unwrap().join("system");
        let system = system.to_str().unwrap();
        let candidates = std::slice::from_ref(&sdk);
        assert_eq!(
            resolve(system, candidates).unwrap(),
            format!("{system}:{}", sdk.display())
        );
        return;
    }
    let home = Work::new().unwrap();
    let root = home.0.join("google-cloud-sdk");
    for tool in ["bin/gcloud", "system/jq", "system/base64", "system/curl"] {
        let file = root.join(tool);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        File::create(file)
            .unwrap()
            .set_permissions(fs::Permissions::from_mode(0o700))
            .unwrap();
    }
    for cwd in [home.0.as_path(), Path::new("/")] {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "cloud_connect::gcp::runner::tests::sdk_install_and_system_jq",
            ])
            .current_dir(cwd)
            .env(MARKER, &home.0)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    }
}

/// [behaviour] An untrusted result cannot escape its directory or extend the schema.
#[test]
fn result_file() {
    let work = Work::new().unwrap();
    let path = work.0.join("result.json");
    let valid = r#"{"project_id":"my-test","project_number":"123","pool_id":"ottto-abcdefgh","provider_id":"ottto-aws-abcdefgh","billing_export_table":"my-test.ds.gcp_billing_export_v1_AAAAAA_BBBBBB_CCCCCC","location":"EU","script_version":"v4","billing_view":"my-test.ottto_ai_billing_eu.vertex_rows_abcdefgh","metrics_requested":[],"metrics_effective":[]}"#;
    fs::write(work.0.join("other"), valid).unwrap();
    symlink("other", &path).unwrap();
    assert!(work.result().is_err());
    fs::remove_file(&path).unwrap();
    for bad in [
        format!("{valid}{}", " ".repeat(3001)),
        valid.replacen('{', "{\"extra\":true,", 1),
    ] {
        fs::write(&path, bad).unwrap();
        assert!(work.result().is_err());
    }
    fs::write(&path, valid).unwrap();
    assert!(work.result().is_ok());
}

/// [behaviour] Choices come from the entire stream. Never offer the script's own undo.
#[test]
fn exit_status_and_choices() {
    let warning = "Could not remove the Monitoring binding for a project.";
    let partial = failure(
        Some(5),
        &[warning.into(), "Stopped: Later failure.".into()],
        &mut vec![],
    );
    assert_eq!(partial.reason.as_deref(), Some(warning));
    let table = "my-test.ds.gcp_billing_export_v1_AAAAAA_BBBBBB_CCCCCC";
    for (n, code, action) in [
        (2, "internal", "none"),
        (3, "gcp_preflight_failed", "run_again"),
        (4, "table_choice_needed", "fix_flags"),
        (5, "gcp_setup_failed", "run_again"),
        (6, "gcp_setup_refused", "run_again"),
    ] {
        let script = format!(
            "echo ' 1) {table}
 2) bad
Stopped: reason
Stopped part way. To undo what was created, run:
  bash forbidden' >&2
exit {n}"
        );
        let mut choices = vec![];
        let err = stub()
            .script(
                &Work::new().unwrap(),
                script.as_bytes(),
                &[],
                Instant::now() + Duration::from_secs(10),
                &mut choices,
            )
            .unwrap_err();
        assert_eq!(
            (err.code.as_str(), err.next_action.as_str()),
            (code, action)
        );
        assert_eq!(&*err.message, "Stopped: reason");
        if n == 4 {
            assert_eq!(choices, [table]);
        }
    }
    assert_eq!(
        failure(Some(3), &["HTTP 000.".into()], &mut vec![]).next_action,
        "use_web"
    );
}

/// [regress] Project names cannot turn an ordinary refusal into a transport failure.
#[test]
fn network_diagnostics() {
    for line in [
        "HTTP 000.",
        "curl: (5) Could not resolve proxy: sample",
        "SSL: CERTIFICATE_VERIFY_FAILED",
        "TLS handshake failed",
    ] {
        assert_eq!(
            failure(Some(3), &[line.into()], &mut vec![]).next_action,
            "use_web"
        );
    }
    for project in ["proxy-prod", "tls-logs", "my-certificate"] {
        assert_eq!(
            failure(
                Some(3),
                &[format!("Stopped: Permission denied in {project}.")],
                &mut vec![]
            )
            .next_action,
            "run_again"
        );
    }
}

/// [regress] Keep manual instructions and omit unrelated tool output on refused undo.
#[test]
fn refused_undo() {
    let err = stub()
        .script(
            &Work::new().unwrap(),
            br#"echo 'noise
Remove by hand after verifying the resources belong to this setup.
  Remove the grant in my-test.
Stopped: Could not verify ownership.' >&2
exit 6"#,
            &["--undo".into()],
            Instant::now() + Duration::from_secs(10),
            &mut vec![],
        )
        .unwrap_err();
    assert_eq!(err.next_action, "none");
    assert_eq!(err.reason.as_deref(), Some("Remove by hand after verifying the resources belong to this setup.\n  Remove the grant in my-test.\nStopped: Could not verify ownership."));
}

/// [regress] Only the real view may appear on a successful human run.
#[test]
fn discovery_plan_is_private() {
    const MARKER: &str = "OTTTO_TEST_VERTEX_PLAN";
    if std::env::var_os(MARKER).is_none() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "cloud_connect::gcp::runner::tests::discovery_plan_is_private",
                "--nocapture",
            ])
            .env(MARKER, "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(err.contains("bound_view"));
        assert!(!err.contains("throwaway_view"));
        return;
    }
    let runner = Runner {
        human: true,
        ..stub()
    };
    for flag in ["--plan-only", "--yes"] {
        let script = br#"if [ "$1" = --plan-only ]; then
  echo throwaway_view >&2
else
  echo bound_view >&2
fi
echo '{}'"#;
        let plan = runner
            .script(
                &Work::new().unwrap(),
                script,
                &[flag.into()],
                Instant::now() + Duration::from_secs(10),
                &mut vec![],
            )
            .unwrap();
        assert_eq!(plan.trim(), "{}");
    }
}

#[test]
fn timeouts_identify_the_stopped_step() {
    for (flag, detail) in [
        ("--plan-only", "has not started"),
        ("--yes", "changes may be incomplete"),
        ("--undo", "undo timed out"),
    ] {
        let error = stub()
            .script(
                &Work::new().unwrap(),
                b"exit 0",
                &[flag.into()],
                Instant::now(),
                &mut vec![],
            )
            .unwrap_err();
        assert_eq!(error.code, "timed_out");
        assert!(error.message.contains(detail));
    }
}

/// [behaviour] Bash can finish its trap, while a descendant ignoring TERM still gets KILL.
#[test]
fn group_timeout() {
    let work = Work::new().unwrap();
    let script = br#"trap 'echo stopped > trapped' EXIT
trap 'exit 5' TERM
( trap '' TERM; sleep 7; echo survived > survivor ) &
wait
"#;
    let err = stub()
        .script(
            &work,
            script,
            &[],
            Instant::now() + Duration::from_secs(1),
            &mut vec![],
        )
        .unwrap_err();
    assert_eq!(err.code, "timed_out");
    assert!(work.0.join("trapped").exists());
    std::thread::sleep(Duration::from_secs(2));
    assert!(!work.0.join("survivor").exists());
}

/// [regress] Exercise real SIGINT and SIGQUIT in a separate test process so the harness and
/// parallel tests never have their signal dispositions changed.
#[test]
fn interrupt_reaps_detached_setup() {
    const MARKER: &str = "OTTTO_TEST_VERTEX_SIGNAL";
    let Ok(signal) = std::env::var(MARKER) else {
        for signal in ["INT", "QUIT"] {
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "cloud_connect::gcp::runner::tests::interrupt_reaps_detached_setup",
                ])
                .env(MARKER, signal)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        }
        return;
    };
    let work = Work::new().unwrap();
    let _signals = Signals::install().unwrap();
    let result = stub().script(
        &work,
        br#"trap 'echo terminated > stopped; exit 5' TERM
kill -"$1" "$PPID"
while :; do sleep 1; done
"#,
        &[signal],
        Instant::now() + Duration::from_secs(15),
        &mut vec![],
    );
    assert_eq!(result.unwrap_err().code, "gcp_setup_interrupted");
    assert!(work.0.join("stopped").exists());
}
