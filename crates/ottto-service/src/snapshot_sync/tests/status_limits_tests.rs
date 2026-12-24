use super::*;
use crate::snapshot_sync::status_limits::{cut_to_server_limits, STATUS_ROWS_PER_REQUEST_MAX};

/// [behaviour] Every list the server limits is cut to its limit with the first
/// entries kept, and each cut is named in fixed words and counts. A row inside
/// the limits is left as it was.
#[test]
fn each_list_of_a_status_row_is_cut_to_the_servers_limit_and_named() {
    let mut row = test_agent_status(SourceKind::Codex);
    row.quota_windows = (0..23)
        .map(|n| ottto_protocol::AgentQuotaWindow {
            name: format!("private-{n}"),
            ..Default::default()
        })
        .collect();
    row.credit_balances = vec![Default::default(); 21];
    row.capabilities = vec![
        ottto_protocol::AgentCapabilityGap {
            capability: "private".to_string(),
            status: ottto_protocol::AgentCapabilityStatus::Unsupported,
            detail: None,
        };
        52
    ];
    row.diagnostics = vec![
        ottto_protocol::AgentStatusDiagnostic::source(
            "private",
            ottto_protocol::AgentDiagnosticSeverity::Info,
            "private",
        );
        55
    ];
    let names = cut_to_server_limits(&mut row)
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    assert_eq!(
        names,
        [
            "agent status cut to server limits: codex: field=quota_windows, kept=20, left_out=3",
            "agent status cut to server limits: codex: field=credit_balances, kept=20, left_out=1",
            "agent status cut to server limits: codex: field=capabilities, kept=50, left_out=2",
            "agent status cut to server limits: codex: field=diagnostics, kept=50, left_out=5",
        ]
    );
    assert_eq!(row.quota_windows.len(), 20);
    assert_eq!(row.quota_windows[19].name, "private-19");

    let inside = row.clone();
    assert!(cut_to_server_limits(&mut row).is_empty());
    assert_eq!(row, inside);
}

/// [behaviour] Rows past the server's request limit are sent in a further
/// request, in order and each once, and every answer counts.
#[test]
fn status_rows_past_one_request_go_in_the_next() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind status server");
    let address = listener.local_addr().expect("local address");
    let server = std::thread::spawn(move || {
        (0..2)
            .map(|_| {
                let (mut stream, _) = listener.accept().expect("accept status request");
                let request = read_complete_http_request(&mut stream);
                let body = request.split("\r\n\r\n").nth(1).expect("request body");
                let body: serde_json::Value = serde_json::from_str(body).expect("request JSON");
                let hashes = body["snapshots"]
                    .as_array()
                    .expect("rows")
                    .iter()
                    .map(|row| row["account"]["account_identifier_hash"].to_string())
                    .collect::<Vec<_>>();
                let answer = format!(
                    r#"{{"accepted":{},"machine_id":"otm_test","sources":["codex"]}}"#,
                    hashes.len()
                );
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                    answer.len()
                )
                .expect("answer");
                hashes
            })
            .collect::<Vec<_>>()
    });
    let rows = (0..13)
        .map(|n| {
            let mut row = test_agent_status(SourceKind::Codex);
            row.account = Some(test_agent_account(&format!("account-{n}"), "organization"));
            row
        })
        .collect::<Vec<_>>();

    let client = SnapshotApiClient::new(format!("http://{address}"));
    let accepted =
        upload_agent_status(&client, "relay-token", "otm_test", &rows).expect("upload rows");

    assert_eq!(accepted, 13);
    let requests = server.join().expect("status server");
    assert_eq!(requests[0].len(), STATUS_ROWS_PER_REQUEST_MAX);
    assert_eq!(
        requests.concat(),
        (0..13)
            .map(|n| format!("\"account-{n}\""))
            .collect::<Vec<_>>()
    );
}
