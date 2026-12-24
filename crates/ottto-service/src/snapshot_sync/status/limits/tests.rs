use super::super::upload_agent_status;
use super::*;
use crate::snapshot_client::SnapshotApiClient;
use crate::snapshot_sync::tests::{
    read_complete_http_request, test_agent_account, test_agent_status,
};
use ottto_protocol::SourceKind;
use serde_json::json;
use std::cell::Cell;
use std::io::Write;
use std::net::TcpListener;

fn reading(account: usize, plan: &str, session: Option<usize>) -> AgentStatusPlanObservation {
    serde_json::from_value(json!({
        "provider": "anthropic",
        "plan_type": plan,
        "account_identifier_hash": format!("account-{account}"),
        "organization_identifier_hash": "organization",
        "source_session_id": session.map(|n| format!("session-{n}")),
        "confidence": "high",
        "is_current": false,
    }))
    .expect("plan reading")
}

/// A Claude row of login 0 on the Max plan with these readings.
fn row(readings: Vec<AgentStatusPlanObservation>) -> AgentStatusSnapshot {
    let mut row = test_agent_status(SourceKind::ClaudeCode);
    let mut account = test_agent_account("account-0", "organization");
    account.plan_type = Some("max".to_string());
    account.subscription_product = None;
    account.credential_fingerprint_hash = None;
    row.account = Some(account);
    row.plan_observations = readings;
    row
}

fn cuts(row: &mut AgentStatusSnapshot) -> Vec<String> {
    cut_to_server_limits(2, row)
        .iter()
        .map(|cut| {
            let text = cut.to_string();
            text.strip_prefix("agent status cut to server limits: ")
                .expect("fixed words")
                .to_string()
        })
        .collect()
}

/// [behaviour] Every list the server limits is cut to its limit with the first
/// entries kept, and each cut is named in fixed words and counts.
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
    assert_eq!(
        cuts(&mut row),
        [
            "codex: row=2, field=quota_windows, kept=20, left_out=3",
            "codex: row=2, field=credit_balances, kept=20, left_out=1",
            "codex: row=2, field=capabilities, kept=50, left_out=2",
            "codex: row=2, field=diagnostics, kept=50, left_out=5",
        ]
    );
    assert_eq!(row.quota_windows[19].name, "private-19");
}

/// [money] A row inside both plan limits keeps every reading, so every session
/// keeps its plan. Past 100 readings only the oldest sessions of a login that
/// is still named go.
#[test]
fn only_the_oldest_sessions_go_past_the_reading_limit() {
    let readings = |sessions: usize| {
        let accounts = (0..21).map(|account| reading(account, "max", None));
        // Newest first, all of the last account.
        accounts
            .chain((0..sessions).map(|n| reading(20, "max", Some(n))))
            .collect::<Vec<_>>()
    };
    let mut inside = row(readings(79));
    let before = inside.clone();
    assert!(cuts(&mut inside).is_empty());
    assert_eq!(inside, before);

    let mut over = row(readings(82));
    assert_eq!(
        cuts(&mut over),
        ["claude_code: row=2, field=plan_observations, kept=100, left_out=3"]
    );
    assert_eq!(over, before);
}

/// [money] A row names at most 21 identities, its own account included. The
/// one past it goes with its sessions, and the current Desktop account stays
/// wherever it stands.
#[test]
fn whole_identities_go_past_the_identity_limit() {
    let mut readings = (1..22)
        .flat_map(|account| [None, Some(account)].map(|n| reading(account, "max", n)))
        .collect::<Vec<_>>();
    let mut fits = row(readings[..40].to_vec());
    assert!(cuts(&mut fits).is_empty(), "the own account and 20 others");

    readings[40].is_current = Some(true);
    let mut over = row(readings.clone());
    assert_eq!(
        cuts(&mut over),
        [
            "claude_code: row=2, field=plan_identities, kept=21, left_out=1",
            "claude_code: row=2, field=plan_observations, kept=40, left_out=2",
        ]
    );
    readings.drain(38..40);
    assert_eq!(over.plan_observations, readings);
}

/// [money] One account under two plans is two identities, a raw id counts when
/// there is no hash, and readings of a plan without a login count one by one.
#[test]
fn plans_logins_and_readings_without_a_login_count_as_identities() {
    let mut raw = reading(0, "max", None);
    raw.account_id = raw.account_identifier_hash.take();
    let mut plan_only = reading(0, "max", None);
    plan_only.account_identifier_hash = None;
    plan_only.organization_identifier_hash = None;
    for (readings, identities) in [
        (vec![reading(0, "max", None), reading(0, "max", Some(1))], 1),
        (vec![reading(0, "max", None), reading(0, "pro", Some(1))], 2),
        (vec![reading(0, "max", None), raw], 2),
        (vec![plan_only.clone(), plan_only.clone()], 3),
    ] {
        let mut row = row(readings);
        let (counted, _) = cut_plan_readings(row.account.as_ref(), &mut row.plan_observations);
        assert_eq!(counted, (identities, 0));
    }

    // An account without an id, and a plan reading for each of 21 models.
    let mut weak = row(vec![plan_only; 21]);
    let account = weak.account.as_mut().expect("account");
    account.account_identifier_hash = None;
    account.organization_identifier_hash = None;
    assert_eq!(
        cuts(&mut weak),
        [
            "claude_code: row=2, field=plan_identities, kept=21, left_out=1",
            "claude_code: row=2, field=plan_observations, kept=20, left_out=1",
        ]
    );
}

/// [behaviour] Ten large rows go in two requests, none over the shared size. A
/// row over that goes alone. One the route would refuse is left out and named;
/// the rows after it still go.
#[test]
fn requests_are_split_by_size_as_well_as_by_count() {
    let sized = |bytes: usize| {
        let mut row = test_agent_status(SourceKind::Codex);
        row.diagnostics = vec![ottto_protocol::AgentStatusDiagnostic::source(
            "private",
            ottto_protocol::AgentDiagnosticSeverity::Info,
            "x".repeat(bytes),
        )];
        row
    };
    let whole = |request: &[AgentStatusSnapshot]| {
        json_bytes(&AgentStatusSnapshotUploadRequest {
            machine_id: "machine".to_string(),
            snapshots: request.to_vec(),
        })
    };
    let (requests, left_out) = split_into_requests("machine", vec![sized(100_000); 10]);
    assert_eq!(requests.iter().map(Vec::len).collect::<Vec<_>>(), [7, 3]);
    assert!(left_out.is_empty());
    assert!(requests
        .iter()
        .all(|request| whole(request) <= STATUS_REQUEST_BYTES_MAX));

    // The largest row the route takes, and one byte more.
    let room = STATUS_ROUTE_BYTES_MAX - whole(&[sized(0)]);
    let rows = [1, room, 2, room + 1, 3].map(sized).to_vec();
    let (requests, left_out) = split_into_requests("machine", rows);
    assert!(requests == [vec![sized(1)], vec![sized(room)], vec![sized(2), sized(3)]]);
    assert_eq!(whole(&requests[1]), STATUS_ROUTE_BYTES_MAX);
    assert_eq!(
        left_out[0].to_string(),
        "agent status cut to server limits: codex: row=4, field=row_bytes, kept=0, left_out=1"
    );
}

/// [behaviour] What the server left out is logged in fixed words: an unknown
/// code is `other`, and its text never shows. An absent or odd field is quiet.
#[test]
fn a_status_shortened_by_the_server_is_logged_in_fixed_words() {
    let answer = |diagnostics: serde_json::Value| {
        let mut body = json!({"accepted": 2, "machine_id": "machine", "sources": ["codex"]});
        if diagnostics != json!("absent") {
            body["source_plan_diagnostics"] = diagnostics;
        }
        let response: crate::snapshot_client::AgentStatusSnapshotUploadResponse =
            serde_json::from_value(body).expect("the upload was accepted");
        shortened_by_the_server(SnapshotSource::Codex, &response.source_plan_diagnostics)
    };
    let entry = |code: &str| json!({"code": code, "severity": "warning", "message": "private text", "observed_at": null});
    assert_eq!(
        answer(json!([entry("source_plan_capacity_refused")])).as_deref(),
        Some("agent status shortened by the server: codex: entries=1, code=source_plan_capacity_refused")
    );
    assert_eq!(
        answer(json!([
            entry("source_plan_capacity_refused"),
            entry("private")
        ]))
        .as_deref(),
        Some("agent status shortened by the server: codex: entries=2, code=other")
    );
    for quiet in [json!("absent"), json!(null), json!([]), json!("private")] {
        assert_eq!(answer(quiet), None);
    }
}

/// [behaviour] Rows past the server's request limit go in a further request, in
/// order and each once, and the server's own counts add up. Paused between the
/// two, the rest stays on this Mac.
#[test]
fn status_rows_past_one_request_go_in_the_next_unless_paused() {
    let rows = (0..13)
        .map(|n| {
            let mut row = test_agent_status(SourceKind::Codex);
            row.account = Some(test_agent_account(&format!("account-{n}"), "organization"));
            row
        })
        .collect::<Vec<_>>();
    // The server takes one row less than each request holds.
    for (requests, accepted) in [(2, 11), (1, 9)] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind status server");
        let address = listener.local_addr().expect("local address");
        let server = std::thread::spawn(move || {
            (0..requests)
                .map(|_| {
                    let (mut stream, _) = listener.accept().expect("accept status request");
                    let request = read_complete_http_request(&mut stream);
                    let body = request.split("\r\n\r\n").nth(1).expect("request body");
                    let body: serde_json::Value =
                        serde_json::from_str(body).expect("request JSON");
                    let accounts = body["snapshots"]
                        .as_array()
                        .expect("rows")
                        .iter()
                        .map(|row| row["account"]["account_identifier_hash"].clone())
                        .collect::<Vec<_>>();
                    let answer = json!({
                        "accepted": accounts.len() - 1, "machine_id": "machine", "sources": ["codex"],
                    })
                    .to_string();
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                        answer.len()
                    )
                    .expect("answer");
                    accounts
                })
                .collect::<Vec<_>>()
        });
        let client = SnapshotApiClient::new(format!("http://{address}"));
        let asked = Cell::new(0);
        let source_on = || asked.replace(asked.get() + 1) < requests;
        let sent = upload_agent_status(&client, "relay-token", "machine", &rows, source_on);
        assert_eq!(sent.expect("upload rows"), accepted);
        let expected = (0..13)
            .map(|n| json!(format!("account-{n}")))
            .collect::<Vec<_>>();
        let expected = expected.chunks(10).take(requests).collect::<Vec<_>>();
        assert_eq!(server.join().expect("status server"), expected);
    }
}
