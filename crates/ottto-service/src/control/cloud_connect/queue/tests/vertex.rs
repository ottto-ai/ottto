//! Exercise dispatch with a listening signer but no connected app.
use super::{Instant, APPROVAL_TAKE_TIMEOUT};
use crate::control::cloud_connect::{
    dispatch_agent, sign_queue, signer_listening, wire, SignOutcome,
};
use crate::control::tests::{connected_binding_fixture, scripted_json_backend};
use ottto_protocol::{
    CloudConnectEnsure, CloudConnectSubmit, Expect, GcpTarget, LocalControlCommand as Command,
    CLOUD_CONNECT_ATTEMPT_SCHEMA,
};
use serde_json::json;
use serial_test::serial;

/// [regress] Device challenges must reach the server before a hello. An untaken
/// Vertex approval can wake the app again without waiting for a new approval ID.
#[test]
#[serial]
fn vertex_dispatch_and_retry_without_a_signer_hello() {
    // Isolate the global listener, queue, and synthetic binding.
    if !crate::test_isolation::run_here() {
        return;
    }
    let id = "44444444-4444-4444-8444-444444444444";
    let approval_id = "55555555-5555-4555-8555-555555555555";
    let table = "my-test.ds.gcp_billing_export_v1_AAAAAA_BBBBBB_CCCCCC";
    let target = GcpTarget {
        export_table: table.into(),
        location: "EU".into(),
        metrics_projects: vec![],
    };
    let code = "OTTTO-SETUP-abcdefghijklmnopqrstuvwxyz";
    let view = target.view(code).unwrap();
    let expect = Expect::Gcp {
        target: target.clone(),
        setup_code: code.into(),
    };
    let facts = json!({
        "v":"ottto.cloud_connect.approval.v4","aud":"app.ottto.net","approval_id":approval_id,
        "attempt_id":id,"org_id":"org_test","source":"vertex","operation":"connect",
        "replaces":null,"input_revision":1,"device_id":"device-connected","device_generation":1,
        "sign_by":4102444800_i64,"grant":{"variant":"gcp_v3","metrics":[]},
        "target":{"kind":"gcp_billing_export","project_id":"my-test","billing_account_id":"AAAAAA-BBBBBB-CCCCCC",
            "location":"EU","export_table":table,"view":view,"pool":"ottto-abcdefgh","provider":"ottto-aws-abcdefgh"}
    });
    let reply = json!({
        "schema_version":CLOUD_CONNECT_ATTEMPT_SCHEMA,"source":"vertex","state":"cli_approval",
        "attempt_id":id,"input_revision":1,"approval":{"approval_id":approval_id,
            "payload_b64":wire::encode_base64url(facts.to_string().as_bytes()),
            "sign_by":"2100-01-01T00:00:00Z","next_actions":["approve_on_mac"]}
    })
    .to_string();
    // The loopback server takes static responses for the lifetime of this child.
    static APPROVAL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let reply = APPROVAL.get_or_init(|| reply).as_str();
    let (base, server) = scripted_json_backend(vec![
        (503, "{}"),
        (503, "{}"),
        (200, reply),
        (200, reply),
        (200, reply),
        (200, reply),
        (200, reply),
    ]);
    let (root, _guards, daemon, device) = connected_binding_fixture("vertex-dispatch", base);
    ottto_core::FileDeviceStore::default()
        .save_with_credential_generation(&ottto_core::LocalDeviceCredentialBinding {
            device,
            credential_generation: 1,
            continuity: Default::default(),
        })
        .unwrap();
    signer_listening("test".into());
    let timeout_ms = 10_000;
    let ensure = Command::CloudConnectEnsure {
        body: CloudConnectEnsure {
            source: "vertex".into(),
            reconnect: false,
            restart: false,
            metrics: false,
            client_request_id: "start".into(),
            observed_aws_account_id: None,
            gcp_target: Some(target),
        },
        timeout_ms,
    };
    let output = json!({
        "project_id":"my-test","project_number":"123","pool_id":"ottto-abcdefgh",
        "provider_id":"ottto-aws-abcdefgh","billing_export_table":table,"location":"EU",
        "script_version":"v4","billing_view":view,"metrics_requested":[],"metrics_effective":[]
    });
    let submit = Command::CloudConnectSubmit {
        attempt_id: id.into(),
        timeout_ms,
        body: CloudConnectSubmit::Gcp {
            input_revision: 1,
            request_id: "submit".into(),
            expect: expect.clone(),
            gcp_result: serde_json::from_value(output).unwrap(),
        },
    };
    for command in [ensure, submit] {
        let result = dispatch_agent(&daemon, command);
        assert_eq!(
            result["cloud_error"]["code"], "server_unavailable",
            "{result}"
        );
    }

    for (account, gcp_expect) in [
        (None, None),
        (Some("123456789012".into()), Some(expect.clone())),
        (None, Some(Expect::AwsAccount("123456789012".into()))),
    ] {
        let result = dispatch_agent(
            &daemon,
            Command::CloudConnectPoll {
                attempt_id: id.into(),
                observed_aws_account_id: account,
                gcp_expect,
                timeout_ms,
            },
        );
        assert_eq!(result["cloud_error"]["code"], "invalid_argument");
    }
    let poll = || {
        dispatch_agent(
            &daemon,
            Command::CloudConnectPoll {
                attempt_id: id.into(),
                observed_aws_account_id: None,
                gcp_expect: Some(expect.clone()),
                timeout_ms,
            },
        )
    };
    let first = poll();
    assert_eq!(first["local_approval"]["where"], "mac", "{first}");
    let old = {
        let mut state = sign_queue().lock();
        assert!(state.last_wake.is_some());
        state.last_wake = None;
        state.requests[0].queued_at = Instant::now() - APPROVAL_TAKE_TIMEOUT;
        state.requests[0].id.clone()
    };
    assert_eq!(poll()["cloud_error"]["code"], "mac_app_required");
    assert!(sign_queue().lock().requests.is_empty());
    assert_eq!(poll()["local_approval"]["approval_id"], approval_id);
    {
        let state = sign_queue().lock();
        assert!(state.last_wake.is_some());
        assert_ne!(state.requests[0].id, old);
    }
    let taken = sign_queue().poll(1, true).pop().unwrap();
    sign_queue()
        .answer(1, &taken.request_id, SignOutcome::BiometricUnavailable)
        .unwrap();
    let error = poll()["cloud_error"].clone();
    assert_eq!(error["code"], "mac_app_required");
    assert!(error["message"].as_str().unwrap().contains("MacBook lid"));
    assert!(sign_queue().lock().requests.is_empty());
    assert_eq!(poll()["local_approval"]["approval_id"], approval_id);
    let fresh = sign_queue().poll(1, true).pop().unwrap();
    assert_ne!(fresh.request_id, taken.request_id);
    assert_eq!(fresh.approval_id, taken.approval_id);
    let requests = server.join().unwrap();
    for request in &requests[..2] {
        assert!(request
            .lines()
            .next()
            .unwrap()
            .contains("/device-challenges "));
    }
    std::fs::remove_dir_all(root).unwrap();
}
