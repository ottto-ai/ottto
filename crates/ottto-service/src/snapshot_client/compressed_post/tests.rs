use crate::snapshot_client::tests::{
    clean_checkin_request, read_complete_http_request, read_http_bytes,
    terminal_status_request_with_manifest_window,
};
use crate::snapshot_client::{
    snapshot_upload_gzip_enabled, AgentStatusSnapshotUploadRequest, CloudSessionContractRejected,
    SnapshotApiClient, UploadFailureDiagnostics,
};
use ottto_protocol::{MachineIdentity, OperatingSystem, SourceKind};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const TOKEN: &str = "synthetic-relay";
const STATUS: &str = "agent-session-snapshots/status";

pub(crate) fn exchange<T>(
    path: &str,
    plain: &[u8],
    gzip: bool,
    status: u16,
    reply: &'static str,
    upload: impl FnOnce(&SnapshotApiClient) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let client = SnapshotApiClient::new(format!("http://{}", listener.local_addr().unwrap()));
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let request = read_http_bytes(&mut stream);
        write!(stream, "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len()).unwrap();
        (request, listener)
    });
    let result = upload(&client);
    let (request, listener) = server.join().unwrap();
    // Keep the listener open until the caller returns so a replay would be queued.
    listener.set_nonblocking(true).unwrap();
    assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    let end = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let headers = std::str::from_utf8(&request[..end]).unwrap();
    let body = &request[end + 4..];
    let header = |name: &str| {
        headers.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        })
    };
    assert!(
        headers.starts_with(&format!("POST /api/v1/{path} ")),
        "{path}"
    );
    let bearer = format!("Bearer {TOKEN}");
    assert!(header("Authorization") == Some(bearer.as_str()));
    assert_eq!(header("Accept"), Some("application/json"));
    assert_eq!(header("Content-Type"), Some("application/json"));
    assert_eq!(
        header("Content-Length").unwrap().parse::<usize>().unwrap(),
        body.len()
    );
    assert_eq!(header("Content-Encoding"), gzip.then_some("gzip"), "{path}");
    if gzip {
        let mut decoded = Vec::new();
        flate2::read::GzDecoder::new(body)
            .read_to_end(&mut decoded)
            .unwrap();
        assert!(decoded == plain, "{path}");
    } else {
        assert!(body == plain, "{path}");
    }
    result
}

fn check_json<T: serde::Serialize, R>(
    path: &str,
    request: &T,
    reply: &'static str,
    upload: impl FnOnce(&SnapshotApiClient, &str, &T) -> anyhow::Result<R>,
) {
    let plain = serde_json::to_vec(request).unwrap();
    exchange(path, &plain, true, 200, reply, |client| {
        upload(client, TOKEN, request)
    })
    .unwrap();
}

/// [behaviour] Every small upload route preserves the original JSON bytes and relay headers.
#[test]
fn gzip_preserves_uploaded_json() {
    if !crate::test_isolation::run_here() {
        return;
    }
    for report in [
        clean_checkin_request(),
        terminal_status_request_with_manifest_window(30),
    ] {
        check_json(
            STATUS,
            &report,
            r#"{"accepted":true,"source":"codex","machine_id":"synthetic","disabled":false}"#,
            SnapshotApiClient::report_status,
        );
    }
    let agent = AgentStatusSnapshotUploadRequest {
        machine_id: "synthetic".into(),
        snapshots: ["claude_code", "codex", "pi"]
            .map(|source| {
                serde_json::from_value(json!({
                    "source": source, "status": "available", "collection_method":"manual_fallback",
                    "captured_at":"2026-01-01T00:00:00Z", "expires_at":"2026-01-01T00:15:00Z",
                    "account":{"login_state":"signed_in","provider":source,"plan_type":"pro",
                        "account_identifier_hash":"a".repeat(64),"confidence":"high"},
                    "quota_windows":[{"name":"weekly","scope":"account","status":"ok",
                        "freshness":"fresh","used_percent":23,"remaining_cents":770}],
                    "plan_observations":[{"plan_type":"pro","confidence":"high"}]
                }))
                .unwrap()
            })
            .to_vec(),
    };
    check_json(
        "agent-status/snapshots",
        &agent,
        r#"{"accepted":3,"machine_id":"synthetic","sources":["claude_code","codex","pi"]}"#,
        SnapshotApiClient::upload_agent_status,
    );
    let mut status = ottto_core::empty_status(
        MachineIdentity {
            machine_id: "synthetic".into(),
            installation_id: "test".into(),
            display_name: String::new(),
            hostname: String::new(),
            os: OperatingSystem::Macos,
            arch: "arm64".into(),
            local_platform_version: "1".into(),
            hardware_uuid: None,
            account_scope: None,
        },
        "2026-01-01T00:00:00Z",
    );
    crate::refresh_canonical_local_health(&mut status);
    let mut heartbeat = status.runtime_heartbeat.unwrap();
    heartbeat.account_id = Some("synthetic-account".into());
    heartbeat.org_id = Some("synthetic-organization".into());
    heartbeat.boot_id = Some("synthetic-boot".into());
    heartbeat.session_id = Some("synthetic-session".into());
    check_json(
        "apps/health/heartbeat",
        &heartbeat,
        "{}",
        SnapshotApiClient::upload_local_health_heartbeat,
    );
    check_json(
        "apps/health/projection",
        status.canonical_health.as_ref().unwrap(),
        "{}",
        SnapshotApiClient::upload_local_health_projection,
    );
    let row = json!({
        "credits_used":"1.2500","uncached_input_tokens":120000,
        "cached_input_tokens":3000,"output_tokens":456,"total_tokens":123456
    });
    let value = json!({"rows":vec![row; 20]});
    type Post<T> = fn(&SnapshotApiClient, &str, &T) -> anyhow::Result<Value>;
    let uploads: [(&str, Post<Value>); 4] = [
        (
            "provider-daily-reference/batches",
            |client, token, batch| {
                client.upload_provider_daily_reference_batch_with_timeout(
                    token,
                    batch,
                    Duration::from_secs(10),
                )
            },
        ),
        (
            "apps/health/source-control",
            SnapshotApiClient::upload_source_control,
        ),
        ("mcp/inventory", SnapshotApiClient::upload_mcp_inventory),
        (
            "context-footprint/snapshot",
            SnapshotApiClient::upload_context_footprint,
        ),
    ];
    for (path, send) in uploads {
        check_json(path, &value, "{}", send);
    }

    // Whitespace in the supplied slices must survive as well.
    let bytes = serde_json::to_vec_pretty(&value).unwrap();
    let inventories: [(&str, Post<[u8]>); 2] = [
        (
            "agent-memory/inventory",
            SnapshotApiClient::upload_agent_memory_inventory,
        ),
        (
            "scheduled-tasks/inventory",
            SnapshotApiClient::upload_scheduled_task_inventory,
        ),
    ];
    for (path, send) in inventories {
        exchange(path, &bytes, true, 200, "{}", |client| {
            send(client, TOKEN, &bytes)
        })
        .unwrap();
    }
}

/// [behaviour] Only a gzip 415 disables compression across clients. No error is replayed.
#[test]
fn gzip_refusal_preserves_upload_errors() {
    if !crate::test_isolation::run_here() {
        return;
    }
    let report = clean_checkin_request();
    let bytes = serde_json::to_vec(&report).unwrap();
    for status in [400, 415] {
        let error = exchange(STATUS, &bytes, true, status, "{}", |client| {
            client.report_status(TOKEN, &report)
        })
        .unwrap_err();
        let failure = error.downcast_ref::<UploadFailureDiagnostics>().unwrap();
        assert_eq!(failure.http_status, Some(status));
    }
    exchange(
        "agent-memory/inventory",
        &bytes,
        false,
        200,
        "{}",
        |client| client.upload_agent_memory_inventory(TOKEN, &bytes),
    )
    .unwrap();
}

/// [behaviour] Small or incompressible bodies travel unchanged without a coding header.
#[test]
fn small_or_unprofitable_upload_stays_plain() {
    if !crate::test_isolation::run_here() {
        return;
    }
    let control = json!({"source":SourceKind::Codex,"enabled":false});
    exchange(
        "apps/health/source-control",
        &serde_json::to_vec(&control).unwrap(),
        false,
        200,
        "{}",
        |client| client.upload_source_control(TOKEN, &control),
    )
    .unwrap();

    let mut state = 0x12345678u32;
    let noise = (0..1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect::<Vec<_>>();
    assert!(super::gzip(&noise).unwrap().len() >= noise.len());
    exchange(
        "agent-memory/inventory",
        &noise,
        false,
        200,
        "{}",
        |client| client.upload_agent_memory_inventory(TOKEN, &noise),
    )
    .unwrap();
}

/// [regress] A pause during a cloud gzip refusal prevents the plain
/// resend. A 400 never negotiates gzip and local uploads are unaffected.
#[test]
fn cloud_gzip_fallback_is_separate_from_local_uploads() {
    for (status, pause) in [(400, false), (415, false), (415, true)] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = SnapshotApiClient::new(format!("http://{}", listener.local_addr().unwrap()));
        let on = std::sync::Arc::new(AtomicBool::new(true));
        let server_on = on.clone();
        let server = std::thread::spawn(move || {
            let mut captured = Vec::new();
            for attempt in 0..if status == 415 && !pause { 3 } else { 1 } {
                let (mut stream, _) = listener.accept().unwrap();
                captured.push(read_complete_http_request(&mut stream));
                if pause {
                    server_on.store(false, Ordering::SeqCst);
                }
                let code = if attempt == 0 { status } else { 200 };
                let body = "{}";
                write!(stream, "HTTP/1.1 {code} Result\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{body}").unwrap();
            }
            (captured, listener)
        });
        let cloud_gzip = AtomicBool::new(true);
        let local_gzip = snapshot_upload_gzip_enabled();
        let body = json!({"synthetic": "content-free"});
        let result = client.upload_cloud_session_changes_with_timeout(
            "fixture-relay",
            &body,
            Duration::from_secs(5),
            &cloud_gzip,
            || on.load(Ordering::SeqCst),
        );
        if pause {
            assert!(result.is_err());
        } else if status == 415 {
            result.unwrap();
            client
                .upload_cloud_session_changes_with_timeout(
                    "fixture-relay",
                    &body,
                    Duration::from_secs(5),
                    &cloud_gzip,
                    || true,
                )
                .unwrap();
        } else {
            assert!(result
                .unwrap_err()
                .downcast_ref::<CloudSessionContractRejected>()
                .is_some());
        }
        assert_eq!(snapshot_upload_gzip_enabled(), local_gzip);
        let (captured, listener) = server.join().unwrap();
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        for (index, request) in captured.iter().enumerate() {
            let (headers, bytes) = request.split_once("\r\n\r\n").unwrap();
            assert_eq!(
                headers
                    .lines()
                    .any(|line| line.eq_ignore_ascii_case("Content-Encoding: gzip")),
                index == 0
            );
            if index > 0 {
                assert_eq!(serde_json::from_str::<Value>(bytes).unwrap(), body);
            }
        }
        assert_eq!(cloud_gzip.load(Ordering::Relaxed), status != 415);
    }
}
