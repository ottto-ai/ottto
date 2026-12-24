//! The relay transport over a loopback server.

use super::*;

fn read_http_request(stream: &mut std::net::TcpStream) -> String {
    use std::io::Read;

    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut request = Vec::new();
    let mut buffer = [0_u8; 4096];
    while let Ok(read) = stream.read(&mut buffer) {
        if read == 0 {
            break;
        }
        request.extend_from_slice(&buffer[..read]);
        if let Some(header_end) = request
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|offset| offset + 4)
        {
            let headers = String::from_utf8_lossy(&request[..header_end]);
            let content_length = headers.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            });
            if request.len() >= header_end + content_length.unwrap_or(0) {
                break;
            }
        }
    }
    let header_end = request
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap()
        + 4;
    let headers = String::from_utf8_lossy(&request[..header_end]);
    if headers
        .lines()
        .any(|line| line.eq_ignore_ascii_case("Content-Encoding: gzip"))
    {
        let mut decoded = String::new();
        flate2::read::GzDecoder::new(&request[header_end..])
            .read_to_string(&mut decoded)
            .unwrap();
        format!("{headers}{decoded}")
    } else {
        String::from_utf8_lossy(&request).to_string()
    }
}

fn relay_binding(api_base_url: String) -> CloudSessionRuntimeBinding {
    CloudSessionRuntimeBinding {
        api_base_url,
        device: LocalDeviceBinding {
            device_id: DEVICE_ID.to_string(),
            machine_id: None,
            sources: vec!["codex".to_string()],
        },
        organization_id: ORG_ID.to_string(),
        user_id: USER_ID.to_string(),
    }
}

#[test]
fn relay_token_redirect_never_forwards_the_device_secret() {
    use std::io::{ErrorKind, Write};
    use std::net::TcpListener;

    let attacker = TcpListener::bind("127.0.0.1:0").unwrap();
    let attacker_address = attacker.local_addr().unwrap();
    attacker.set_nonblocking(true).unwrap();
    let relay = TcpListener::bind("127.0.0.1:0").unwrap();
    let relay_address = relay.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(String::new()));
    let server_captured = Arc::clone(&captured);
    let server = thread::spawn(move || {
        let (mut stream, _) = relay.accept().unwrap();
        *server_captured.lock().unwrap() = read_http_request(&mut stream);
        write!(
            stream,
            "HTTP/1.1 302 Found\r\nLocation: http://{attacker_address}/capture\r\nContent-Type: application/json\r\nContent-Length: 31\r\nConnection: close\r\n\r\n{{\"token\":\"redirect-body-token\"}}"
        )
        .unwrap();
    });

    let transport = RelayCloudSessionTransport::new(
        relay_binding(format!("http://{relay_address}")),
        "redirect-guard-secret".to_string(),
    );
    let error = transport
        .token(Instant::now() + Duration::from_secs(2))
        .unwrap_err();
    let diagnostics = error
        .downcast_ref::<crate::snapshot_client::UploadFailureDiagnostics>()
        .unwrap();
    assert_eq!(diagnostics.status_family(), "http_3xx");
    server.join().unwrap();
    assert!(captured
        .lock()
        .unwrap()
        .contains("X-Ottto-Device-Secret: redirect-guard-secret"));
    assert!(matches!(
        attacker.accept(),
        Err(error) if error.kind() == ErrorKind::WouldBlock
    ));
}

/// [format] The relay reads the Codex activity hint and posts the exact v3
/// body, raw task id included, to the changes route, each retried once after a 401 with a fresh
/// relay token. A 409 is a refusal and a 410 reads like a missing route,
/// without reading either body; a 404 on the hint reads as an older server.
/// A pause while a 401 is on its way asks for no new token.
#[test]
#[serial_test::serial]
fn relay_reads_the_hint_and_maps_refusals_on_the_exact_routes() {
    use std::io::Write;
    use std::net::TcpListener;

    let (root, checkpoints) = store("relay-http");
    let server_root = root.clone();
    let cli = Cli::head(page("task_e_raw id é|\\", None));
    let fixture = Server::new();
    slice(
        &mut CloudCollector::default(),
        &inputs(&checkpoints, &cli, &fixture),
        Instant::now(),
        Duration::ZERO,
    );
    let request = fixture.requests.borrow()[0].clone();
    let hint = Hint::on().decoded();
    let hint_body = json!({
        "source": "codex",
        "server_time": "2026-07-21T10:00:00Z",
        "last_data_at": null,
        "record_count_15m": 0,
        "record_count_24h": 0,
        "local_usage_reconciliation_enabled": true,
        "backfill_window_days": 183,
        "session_titles_enabled": false,
        "workspace_labels_enabled": false,
        "recommended_scan_after": "2026-07-21T10:05:00Z",
        "codex_cloud_tasks_enabled": true,
        "codex_cloud_tasks_contract": "cloud_session_changes.v3"
    })
    .to_string();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let server_captured = Arc::clone(&captured);
    let server = thread::spawn(move || {
        let mut tokens = 0;
        let mut hints = 0;
        let mut changes = 0;
        while hints < 4 || changes < 4 {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_http_request(&mut stream);
            server_captured.lock().unwrap().push(request.clone());
            let (status, body) = if request.contains("/relay-token HTTP/1.1") {
                tokens += 1;
                (
                    "200 OK",
                    format!(
                        r#"{{"token":"relay-token-{tokens}","expires_at":"2099-01-01T00:00:00Z"}}"#
                    ),
                )
            } else if request.contains("/activity-hints") {
                hints += 1;
                match hints {
                    1 => ("401 Unauthorized", r#"{"detail":"expired"}"#.to_string()),
                    2 => ("200 OK", hint_body.clone()),
                    3 => ("404 Not Found", r#"{"detail":"not found"}"#.to_string()),
                    _ => {
                        crate::snapshot_sync::disable_snapshot_source(&server_root, Codex).unwrap();
                        ("401 Unauthorized", r#"{"detail":"expired"}"#.to_string())
                    }
                }
            } else {
                changes += 1;
                match changes {
                    1 => ("401 Unauthorized", r#"{"detail":"expired"}"#.to_string()),
                    2 => {
                        let body: Value =
                            serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1)
                                .unwrap();
                        let entities = body["observations"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|change| {
                                json!({
                                    "source_session_id": change["source_session_id"],
                                    "outcome": "accepted",
                                    "head_etag": "c".repeat(64),
                                    "accepted_seq": 7,
                                    "reason": null
                                })
                            })
                            .collect::<Vec<_>>();
                        (
                            "200 OK",
                            json!({
                                "schema_version": "cloud_session_changes_ack.v3",
                                "entities": entities
                            })
                            .to_string(),
                        )
                    }
                    3 => (
                        "409 Conflict",
                        json!({"detail": {
                            "message": "The upload policy changed; read it again.",
                            "code": "cloud_upload_policy_mismatch",
                            "retryable": true
                        }})
                        .to_string(),
                    ),
                    _ => (
                        "410 Gone",
                        json!({"detail": {
                            "message": "This contract is retired.",
                            "code": "cloud_sessions_contract_retired"
                        }})
                        .to_string(),
                    ),
                }
            };
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
        }
        listener
    });

    let mut relay = RelayCloudSessionTransport::new(
        relay_binding(format!("http://{address}")),
        "device-secret".to_string(),
    );
    relay.support_dir = root;
    let read = relay.read_hint(Duration::from_secs(5)).unwrap();
    assert_eq!(codex_cloud_listing(&read), Some(OFF));
    assert_eq!(codex_cloud_listing(&hint), codex_cloud_listing(&read));
    let ack = relay
        .send_changes(&request, Duration::from_secs(5))
        .unwrap();
    assert!(request.settle(&ack).is_ok());
    let Err(conflict) = relay.send_changes(&request, Duration::from_secs(5)) else {
        panic!("a 409 must fail");
    };
    assert_eq!(
        conflict.downcast_ref::<crate::snapshot_client::CloudTaskRefused>(),
        Some(&crate::snapshot_client::CloudTaskRefused { status: 409 })
    );
    let Err(gone) = relay.send_changes(&request, Duration::from_secs(5)) else {
        panic!("a 410 must fail");
    };
    assert_eq!(
        gone.downcast_ref::<crate::snapshot_client::CloudSessionRouteUnsupported>(),
        Some(&crate::snapshot_client::CloudSessionRouteUnsupported { status: 410 })
    );
    let Err(missing) = relay.read_hint(Duration::from_secs(5)) else {
        panic!("a missing hint route must fail");
    };
    assert!(missing
        .downcast_ref::<crate::snapshot_client::CloudSessionRouteUnsupported>()
        .is_some());
    assert!(relay.read_hint(Duration::from_secs(5)).is_err());
    let listener = server.join().unwrap();
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );

    let requests = captured.lock().unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request
                .starts_with("GET /api/v1/agent-session-snapshots/activity-hints HTTP/1.1"))
            .count(),
        4
    );
    let changes = requests
        .iter()
        .filter(|request| {
            request.starts_with("POST /api/v1/cloud-session-observations/changes HTTP/1.1")
        })
        .collect::<Vec<_>>();
    assert_eq!(changes.len(), 4);
    let bodies = changes
        .iter()
        .map(|request| request.split_once("\r\n\r\n").unwrap().1)
        .collect::<Vec<_>>();
    assert!(bodies.iter().all(|body| *body == bodies[0]));
    assert_eq!(
        serde_json::from_str::<CloudSessionChangesV2>(bodies[0]).unwrap(),
        request
    );
    let sent: Value = serde_json::from_str(bodies[0]).unwrap();
    assert_eq!(sent["source"], json!("codex"));
    assert_eq!(
        sent["observations"][0]["source_session_id"].as_str(),
        Some("task_e_raw id é|\\")
    );
    for body in &bodies {
        assert!(!body.contains("cursor"));
        assert!(!body.contains("grant"));
        assert!(!body.contains("entity_key"));
    }
    let bearer = |request: &str| {
        request
            .lines()
            .find(|line| line.starts_with("Authorization: Bearer "))
            .map(str::to_string)
    };
    assert_ne!(bearer(changes[0]), bearer(changes[1]));
    assert!(requests
        .iter()
        .all(|request| !request.contains("device-secret") || request.contains("/relay-token")));
}
