//! An approval withdrawn in another browser reaches this Mac only through the
//! server's refusal of its next upload.

use super::all_logins::{slot_login, SECOND_WORKSPACE};
use super::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;

/// Answers `ticks` token requests and refuses the upload after each with
/// `403` and `refusal`.
fn refusing_server(refusal: &'static str, ticks: usize) -> (String, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        for request in 0..ticks * 2 {
            let (status, body) = if request % 2 == 0 {
                let token = r#"{"token":"withdrawn-test","expires_at":"2099-01-01T00:00:00Z"}"#;
                (200, token)
            } else {
                (403, refusal)
            };
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut length = 0;
            loop {
                let mut line = String::new();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
                if line == "\r\n" {
                    break;
                }
            }
            reader.read_exact(&mut vec![0; length]).unwrap();
            write!(stream, "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        }
    });
    (address, server)
}

/// [behaviour] The refusal that names the withdrawal stops every later read.
/// A refusal for any other reason leaves the approval alone.
#[test]
#[serial_test::serial]
fn only_a_refusal_that_names_the_withdrawal_ends_the_approval() {
    for (refusal, status, reads) in [
        (
            r#"{"detail":{"code":"provider_daily_reference_grant_revoked","message":"m","retryable":false}}"#,
            GrantStatus::Revoked,
            1,
        ),
        (r#"{"detail":"No matching grant"}"#, GrantStatus::Enabled, 2),
        (r#"{"detail":{"code":"revoked"}}"#, GrantStatus::Enabled, 2),
        ("not json", GrantStatus::Enabled, 2),
    ] {
        let collector = collector("withdrawn-elsewhere");
        enabled(&collector);
        let (address, server) = refusing_server(refusal, reads);
        let mut transport = RelayTransport::new(
            address,
            LocalDeviceBinding {
                device_id: INSTALLATION_ID.to_string(),
                machine_id: None,
                sources: vec![SOURCE.to_string()],
            },
            "withdrawn-elsewhere-secret".to_string(),
        );
        transport.support_dir = temp_dir("withdrawn-elsewhere-support");
        let reader = StaticReader::new(poisoned_payload());

        for due in [now(), now() + TimeDuration::hours(7)] {
            let cycle = collect_one(&collector, &runtime(), &login(), &reader, &transport, due);
            let blames_the_app = cycle
                .diagnostics
                .iter()
                .any(|line| line.code == "codex_daily_aggregates_collector_not_admitted");
            assert_eq!(blames_the_app, status == GrantStatus::Enabled, "{refusal}");
        }

        assert_eq!(reader.calls.get(), reads, "{refusal}");
        let grant = collector.grants().load().unwrap().unwrap();
        assert_eq!(grant.status, status, "{refusal}");
        server.join().unwrap();
    }
}

/// [behaviour] Once this Mac knows, no login is read again, also after a
/// restart, until the person approves again.
#[test]
fn only_a_new_approval_starts_reading_again() {
    let root = temp_dir("withdrawn-restart");
    let started = || {
        Collector::new(
            GrantStore::new(root.join("grant.json")),
            StateStore::new(root.join("state.json")),
            root.join(SENTINEL_FILE),
        )
    };
    let reader = StaticReader::new(poisoned_payload());
    let tick = |transport: &dyn DailyReferenceTransport, hours: i64| {
        let collector = started();
        let logins = vec![login(), slot_login(SECOND_WORKSPACE)];
        let at = now() + TimeDuration::hours(hours);
        collector.run_tick(
            &runtime(),
            &discovered(&collector, logins),
            &reader,
            transport,
            &move || at,
        );
    };
    enabled(&started());

    let withdrawn = RejectingTransport::new(UploadError::GrantRevoked);
    tick(&withdrawn, 0);
    assert_eq!(reader.calls.get(), 1, "the second login is not read");
    tick(&withdrawn, 7);
    assert_eq!(reader.calls.get(), 1, "nothing is read after a restart");

    let local = started().grants().enable(&setup(), now()).unwrap();
    started()
        .grants()
        .bind_backend_grant(&grant_response(&local, "enabled", 3), INSTALLATION_ID)
        .unwrap();
    tick(&RecordingTransport::default(), 14);
    assert_eq!(reader.calls.get(), 3, "both logins are read again");
}

/// [behaviour] The answer about an older approval does not end a newer one.
#[test]
fn a_newer_approval_survives_the_answer_about_the_older_one() {
    let collector = collector("withdrawn-then-approved");
    let older = enabled(&collector).backend_binding.unwrap();
    let local = collector.grants().enable(&setup(), now()).unwrap();
    collector
        .grants()
        .bind_backend_grant(&grant_response(&local, "enabled", 3), INSTALLATION_ID)
        .unwrap();

    assert!(!collector.grants().revoke_for(&older, now()).unwrap());

    let grant = collector.grants().load().unwrap().unwrap();
    assert_eq!(grant.status, GrantStatus::Enabled);
}
