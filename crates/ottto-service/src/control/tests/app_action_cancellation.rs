use super::*;
use std::sync::atomic::AtomicBool;

struct PollWork(Arc<AtomicBool>);
impl app_work::AppWork for PollWork {
    fn live(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
    fn begin(&self) -> bool {
        self.live()
    }
}

#[test]
fn xpc_mach_setup_poll_cancellation_stops_before_next_effect() {
    if !crate::test_isolation::run_here() {
        return;
    }
    let scratch = crate::test_scratch::ScratchDir::new("action-poll");
    let _home = EnvVarGuard::set_path("HOME", scratch.as_ref());
    let _support = EnvVarGuard::set_path("OTTTO_LOCAL_PLATFORM_SUPPORT_DIR", scratch.as_ref());
    let _secrets = EnvVarGuard::set_path(OTTTO_SECRET_FALLBACK_DIR_ENV, scratch.as_ref());
    // Revoke liveness before writing the selected response, while the
    // caller is still inside the actual heartbeat, claim, or event request.
    let replies = [
        ("/local-client/heartbeat ", "{}"),
        (
            "/local-client/next-action ",
            r#"{"action":{"id":"fixture","action_type":"install_source"}}"#,
        ),
        ("/local-client/actions/fixture/events ", "{}"),
        ("/local-client/actions/fixture/complete ", SCAN_DETAIL),
    ];
    for last in 0..replies.len() {
        let processed = run_cancelled_poll(replies[..=last].to_vec(), last);
        assert_eq!(processed, usize::from(last == 3));
    }
}

fn run_cancelled_poll(expected: Vec<(&'static str, &'static str)>, cancel_at: usize) -> usize {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let base = format!("http://{address}");
    let work = PollWork(Arc::new(AtomicBool::new(true)));
    let live = Arc::clone(&work.0);
    let server = thread::spawn(move || {
        for index in 0.. {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_complete_http_request(&mut stream);
            if request.is_empty() {
                assert_eq!(index, expected.len());
                break;
            }
            let (expected_request, reply) = expected[index];
            assert!(
                request.contains(expected_request),
                "expected {expected_request}, got {}",
                request.lines().next().unwrap()
            );
            if index == cancel_at {
                live.store(false, Ordering::SeqCst);
            }
            write_json_response(&mut stream, 200, "OK", reply);
        }
    });
    let mut credentials = SetupRunCredentials {
        setup_run_token: "fixture".into(),
        connection: LocalConnectionBinding {
            setup_run_id: "fixture".into(),
            setup_run_token_expires_at: String::new(),
            machine_id: None,
            claim_code: None,
            api_base_url: base.clone(),
        },
    };
    let _base = EnvVarGuard::set_str("OTTTO_API_BASE_URL", &base);
    FileConnectionStore::default()
        .save(&credentials.connection)
        .unwrap();
    let mut processed = 0;
    let result = process_setup_actions_with_status(
        &daemon(),
        &base,
        &mut credentials,
        &test_machine(),
        &mut processed,
        Some(&work),
    );
    // An empty connection ends the fixture even when an expected call was skipped.
    drop(std::net::TcpStream::connect(address).unwrap());
    server.join().unwrap();
    assert!(matches!(result, Err(LocalApiError::TimedOut(_))));
    processed
}

#[test]
fn xpc_mach_install_cancellation_preserves_the_device_staging_boundary() {
    if !crate::test_isolation::run_here() {
        return;
    }
    // This child exits after this test. Keep registration's background sync
    // from outliving its fixture directory and socket.
    assert!(crate::snapshot_sync::claim_one_shot_sync_slot_for_test());
    const INSTALL: &str = "/local-client/install-sessions ";
    const START: &str = "device.registration.started";
    const PREPARE: &str = "/devices/registration-preparations ";
    const CONFIRM: &str = "/device-credential-preparations/p/confirm ";
    let install_steps = [
        ("/local-client/heartbeat ", "{}"),
        (
            "/local-client/next-action ",
            r#"{"action":{"id":"fixture","action_type":"install_source","source":"pi"}}"#,
        ),
        ("/local-client/actions/fixture/events ", "{}"),
        (
            INSTALL,
            r#"{"install_session_id":"s","install_session_token":"fixture"}"#,
        ),
        (START, "{}"),
        (
            PREPARE,
            r#"{"preparation_id":"p","capability":"device_credential_prepare_confirm_v1","expires_at":"2099-01-01T00:00:00Z","credential_generation":1,"device":{"id":"fixture","sources":["pi"]},"candidate_secret":"fixture-candidate","credential_rotation_planned":false}"#,
        ),
        (
            CONFIRM,
            r#"{"preparation_id":"p","status":"confirmed","confirmed_at":"2026-01-01T00:00:00Z","credential_generation":1,"device":{"id":"fixture","sources":["pi"]},"credential_rotation_performed":false}"#,
        ),
    ];
    // The prepare reply alone grants no authority. A confirm request means
    // the candidate is already durable and the response must be reconciled.
    for boundary in [INSTALL, START, PREPARE, CONFIRM] {
        let scratch = crate::test_scratch::ScratchDir::new("install-cancel");
        let _home = EnvVarGuard::set_path("HOME", scratch.as_ref());
        let _support = EnvVarGuard::set_path("OTTTO_LOCAL_PLATFORM_SUPPORT_DIR", scratch.as_ref());
        let _secrets = EnvVarGuard::set_path(OTTTO_SECRET_FALLBACK_DIR_ENV, scratch.as_ref());
        // The device has its account reads answer, so registration asks for
        // none outside the fixture's steps. Only an "off" outlives it.
        fs::write(
            scratch.join("account-reads.json"),
            r#"{"schema_version":1,"device_id":"fixture","answer":"off"}"#,
        )
        .unwrap();
        let cancel_at = install_steps
            .iter()
            .position(|(step, _)| *step == boundary)
            .unwrap();
        let mut expected = install_steps[..=cancel_at].to_vec();
        let committed = boundary == CONFIRM;
        if committed {
            expected.extend([
                ("device.registration.completed", "{}"),
                ("secure_store.saved", "{}"),
                ("config.patch.skipped", "{}"),
                (r#""status":"succeeded""#, SCAN_DETAIL),
            ]);
        } else {
            expected.push((r#""error_code":"setup_action_timed_out""#, SCAN_DETAIL));
        }
        assert_eq!(run_cancelled_poll(expected, cancel_at), 1);
        assert_eq!(IDENTITY_MUTATION_RESERVATION.load(Ordering::SeqCst), 0);
        assert!(FilePendingDeviceCredentialStore::default()
            .load()
            .unwrap()
            .is_none());
        assert!(matches!(
            KeychainSecretStore::new(OTTTO_PENDING_RELAY_DEVICE_SECRET_ACCOUNT).load(),
            Err(TokenStoreError::Missing)
        ));
        let active = FileDeviceStore::default().load().unwrap();
        assert_eq!(
            active.map(|device| device.device_id),
            committed.then(|| "fixture".to_string())
        );
        let secret = KeychainSecretStore::new(OTTTO_RELAY_DEVICE_SECRET_ACCOUNT).load();
        if committed {
            assert_eq!(secret.unwrap(), "fixture-candidate");
        } else {
            assert!(matches!(secret, Err(TokenStoreError::Missing)));
        }
    }
}
