use super::*;

/// [behaviour] Header sheds keep the server floor while sustained refusal
/// uses the existing randomized ladder. A successful upload resets the streak.
#[test]
#[serial(source_cadences, source_upload_deadlines)]
fn repeated_header_sheds_climb_the_ladder_without_retrying_early() {
    clear_source_upload_deadlines_for_test();
    for source in [
        SnapshotSource::ClaudeCode,
        SnapshotSource::Codex,
        SnapshotSource::Pi,
    ] {
        let header = Duration::from_secs(60);
        let first = note_shed_and_backoff(source, Some(header));
        assert!((header..=Duration::from_secs(72)).contains(&first));
        for attempt in 1..=6 {
            let wait = note_shed_and_backoff(source, Some(header));
            let ceiling = (SHED_BACKOFF_BASE * (1 << attempt))
                .min(crate::snapshot_client::MAX_HONOURED_RETRY_AFTER);
            assert!((header..=ceiling.max(Duration::from_secs(72))).contains(&wait));
        }
        // A saturated ladder draw must sometimes exceed header-only jitter.
        // 64 draws also pass with the documented entropy-failure midpoint.
        assert!(
            (0..64).any(|_| note_shed_and_backoff(source, Some(header)) > Duration::from_secs(72))
        );
        let cap = crate::snapshot_client::MAX_HONOURED_RETRY_AFTER;
        assert_eq!(note_shed_and_backoff(source, Some(cap)), cap);
        clear_shed_streak(source);
        assert!(note_shed_and_backoff(source, Some(header)) <= Duration::from_secs(72));
    }
    clear_source_upload_deadlines_for_test();
}

/// [behaviour] Small-route sheds preserve Retry-After seconds, dates and absence.
#[test]
#[serial(env, source_cadences)]
fn activity_hint_sheds_preserve_retry_after() {
    use std::net::TcpListener;
    for (status, header, expected) in [
        (408, "Retry-After: 60\r\n", Some(60)),
        (
            429,
            "Retry-After: Sun, 26 Jul 2099 10:02:00 GMT\r\n",
            Some(1800),
        ),
        (503, "", None),
        (503, "Retry-After: invalid\r\n", None),
    ] {
        clear_source_upload_deadlines_for_test();
        defer_source_uploads(SnapshotSource::Pi, Duration::from_secs(600));
        let previous_deadline = source_upload_deadlines().lock().unwrap()["pi"];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = SnapshotApiClient::new(format!("http://{}", listener.local_addr().unwrap()));
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_complete_http_request(&mut stream);
            write!(
                stream,
                "HTTP/1.1 {status} Error\r\n{header}Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
        });
        let error = small_source_upload(SnapshotSource::Pi, || client.get_activity_hint("relay"))
            .err()
            .expect("shed error");
        let shed = error.downcast_ref::<UploadShed>().unwrap();
        assert_eq!(shed.status, status);
        assert_eq!(shed.retry_after.map(|v| v.as_secs()), expected);
        assert_eq!(source_shed_streaks().lock().unwrap().get("pi"), Some(&1));
        assert!(source_upload_deadlines().lock().unwrap()["pi"] >= previous_deadline);
        server.join().unwrap();
    }
    clear_source_upload_deadlines_for_test();
}

/// [behaviour] A multi-item 413 reuses bounded splitting; a cutoff keeps the remainder owed.
#[test]
fn batch_413_splits_and_preserves_cutoffs() {
    for reject_children in [false, true] {
        let items = test_fingerprints(32);
        let mut progress = test_upload_progress();
        let mut accepted = 0;
        let mut attempts = Vec::new();
        let result = upload_resumable_batches(
            &items,
            &unique_poison_scope(),
            &mut progress,
            &mut accepted,
            String::as_str,
            |batch| {
                attempts.push(batch.len());
                if batch.len() > 1 && (reject_children || batch.len() == items.len()) {
                    Err(anyhow::Error::new(UploadFailureDiagnostics::for_http_test(
                        "local snapshot upload",
                        "snapshot_batch",
                        413,
                        false,
                    )))
                } else {
                    Ok(accept_fingerprints(batch))
                }
            },
            |_| Ok(()),
        );
        if reject_children {
            assert!(result.is_err());
            assert_eq!(attempts, [32, 16, 8, 4, 2, 1, 1, 2, 1, 1, 4]);
            assert_eq!(accepted, 4);
            let retried = upload_resumable_batches(
                &items,
                &unique_poison_scope(),
                &mut progress,
                &mut accepted,
                String::as_str,
                |batch| Ok(accept_fingerprints(batch)),
                |_| Ok(()),
            );
            assert_eq!(retried.unwrap(), ResumableUploadResult::Completed);
            assert_eq!(accepted, items.len() as u64);
            assert!(progress.quarantined_fingerprints.is_empty());
        } else {
            assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
            assert_eq!(attempts, [32, 16, 16]);
            assert_eq!(accepted, 32);
            assert_eq!(progress.accepted_fingerprints.len(), 32);
        }
    }
}

/// All shed callers latch collection status immediately, without waiting for a prepare skip.
#[test]
fn source_collection_latches_the_effective_shed_deadline_at_the_setter() {
    if !crate::test_isolation::run_here() {
        return;
    }
    use ottto_protocol::SourceCollectionState::ServerBackoff;
    crate::scan_clock::with_clock(0, || {
        for source in SnapshotSource::ALL {
            let wall = "2026-11-15T10:00:00Z";
            defer_source_uploads(source, Duration::from_secs(600));
            assert!(
                collection_health(source, true, wall).is_none(),
                "no collection yet"
            );
            start_collection_health(source);
            assert_eq!(
                collection_health(source, true, wall).unwrap().state,
                ServerBackoff
            );
            defer_source_uploads(source, Duration::from_secs(1800));
            defer_source_uploads(source, Duration::from_secs(60));
            let status = collection_health(source, true, wall).unwrap();
            assert_eq!(status.state, ServerBackoff);
            assert_eq!(status.until.as_deref(), Some("2026-11-15T10:30:00Z"));
            assert!(status.last_scan_at.is_none());
            assert!(collection_health(source, false, wall).is_none());
        }
    });
}

/// A round without a pass keeps the last answer until a file changes, and the
/// oldest source decides.
#[test]
fn all_sent_at_is_the_oldest_source_and_stands_until_a_file_changes() {
    if !crate::test_isolation::run_here() {
        return;
    }
    crate::scan_clock::with_clock(0, || {
        let (one, two) = (SnapshotSource::Codex, SnapshotSource::Pi);
        for source in [one, two] {
            start_collection_health(source);
            with_source_cadence_state(source, |cadence| {
                cadence.record_scan_success(crate::scan_clock::now(), 0)
            });
        }
        note_all_sent(one, None);
        assert_eq!(all_sent_at(&[one]), None, "no pass has sent anything yet");
        note_all_sent(one, Some(true));
        let first = all_sent_at(&[one]);
        assert!(first.is_some());
        assert_eq!(all_sent_at(&[one, two]), None, "one source is unknown");
        assert_eq!(all_sent_at(&[]), None, "no source is on");
        note_all_sent(two, Some(true));
        assert_eq!(all_sent_at(&[two, one]), first);

        note_all_sent(one, None);
        assert_ne!(all_sent_at(&[one]), first, "nothing changed since");
        // The server's count of recent records is no change on this machine.
        with_source_cadence_state(one, |cadence| {
            cadence.record_backend_hint(crate::scan_clock::now(), 5, true, true)
        });
        let before_hint = all_sent_at(&[one]);
        note_all_sent(one, None);
        let waited = all_sent_at(&[one]);
        assert_ne!(waited, before_hint, "a repeated server count");
        with_source_cadence_state(one, |cadence| {
            cadence.record_file_event(crate::scan_clock::now())
        });
        note_all_sent(one, None);
        assert_eq!(all_sent_at(&[one]), waited, "a file changed");
        note_all_sent(one, Some(true));
        let sent = all_sent_at(&[one]);
        assert_ne!(sent, waited, "the next pass sent it");
        note_all_sent(one, Some(false));
        note_all_sent(one, None);
        assert_eq!(all_sent_at(&[one]), sent, "a pass left something");
        reset_collection_health(one);
        assert_eq!(all_sent_at(&[one]), None, "paused");
    });
}

/// [behaviour] A failed status round names each app's cause in fixed words: a
/// running upload backoff, a refused relay token or a refused status upload.
/// The two requests add their status family and whether a retry can help, and
/// refused content adds the rows sent, the rows the server named, the field and
/// the check.
#[test]
fn a_failed_status_round_names_each_apps_cause() {
    use std::net::TcpListener;
    if !crate::test_isolation::run_here() {
        return;
    }
    let root = test_dir("agent-status-failure-causes");
    let (support_dir, secrets_dir) = (root.join("support"), root.join("secrets"));
    std::fs::create_dir_all(&support_dir).unwrap();
    std::fs::create_dir_all(&secrets_dir).unwrap();
    let _support = EnvVarGuard::set_path("OTTTO_LOCAL_PLATFORM_SUPPORT_DIR", &support_dir);
    let _secrets = EnvVarGuard::set_path(OTTTO_SECRET_FALLBACK_DIR_ENV, &secrets_dir);
    FileDeviceStore::default()
        .save(&LocalDeviceBinding {
            device_id: "device_test".into(),
            machine_id: Some("otm_test".into()),
            sources: vec!["codex".into(), "claude_code".into(), "pi".into()],
        })
        .unwrap();
    std::fs::write(
        secrets_dir.join(OTTTO_RELAY_DEVICE_SECRET_ACCOUNT),
        "device-secret",
    )
    .unwrap();

    // Codex waits, Pi's token is refused, and Claude Code's two status rows are
    // refused for one row, then as a whole, then for now.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let _api = EnvVarGuard::set_str("OTTTO_API_BASE_URL", &format!("http://{address}"));
    let server = std::thread::spawn(move || {
        let mut status_posts = 0;
        for _ in 0..7 {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_complete_http_request(&mut stream);
            assert!(!request.contains("\"source\":\"codex\""), "Codex waits");
            let (status, body) = if !request.contains("/relay-token") {
                status_posts += 1;
                match status_posts {
                    1 => (
                        "422 Unprocessable Entity",
                        r#"{"errors":[{"type":"too_long","loc":["body","snapshots",1,"plan_observations"],"msg":"private reply","input":["private value"]}]}"#,
                    ),
                    2 => (
                        "422 Unprocessable Entity",
                        r#"{"errors":[{"loc":["body","snapshots"],"type":"private_kind","msg":"private reply"}]}"#,
                    ),
                    _ => ("503 Service Unavailable", r#"{"detail":"private reply"}"#),
                }
            } else if request.contains("\"source\":\"pi\"") {
                ("403 Forbidden", r#"{"detail":"private reply"}"#)
            } else {
                (
                    "200 OK",
                    r#"{"token":"private-token","expires_at":"2026-06-01T10:15:00Z"}"#,
                )
            };
            write!(
                stream,
                "HTTP/1.1 {status}\r\nRetry-After: 60\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    let failed = |sources: &[SourceKind]| {
        let snapshots = sources
            .iter()
            .cloned()
            .map(test_agent_status)
            .collect::<Vec<_>>();
        let text = safe_error(&upload_status_now(&snapshots).unwrap_err());
        let mut parts = text.split("; ").map(str::to_string).collect::<Vec<_>>();
        assert_eq!(parts.remove(0), "agent status upload failed");
        parts.sort();
        parts
    };

    defer_source_uploads(SnapshotSource::Codex, Duration::from_secs(600));
    assert_eq!(
        failed(&[
            SourceKind::Codex,
            SourceKind::ClaudeCode,
            SourceKind::ClaudeCode,
            SourceKind::Pi
        ]),
        [
            "claude_code: cause=status_upload, status_family=http_4xx, http_status=422, retryable=false, rows=2, refused_rows=1, field=plan_observations, check=too_long",
            "codex: cause=upload_backoff",
            "pi: cause=relay_token, status_family=http_4xx, http_status=403, retryable=false",
        ]
    );
    let again = [SourceKind::ClaudeCode, SourceKind::ClaudeCode];
    assert_eq!(
        failed(&again),
        ["claude_code: cause=same_content_refused"],
        "the same rows wait"
    );
    assert_eq!(
        crate::scan_clock::with_clock(61, || failed(&again)),
        ["claude_code: cause=status_upload, status_family=http_4xx, http_status=422, retryable=false, rows=2, refused_rows=not_named, field=none, check=other"]
    );
    assert_eq!(
        failed(&[SourceKind::ClaudeCode]),
        ["claude_code: cause=status_upload, status_family=http_5xx, http_status=503, retryable=true"]
    );
    assert_eq!(
        failed(&[SourceKind::ClaudeCode]),
        ["claude_code: cause=upload_backoff"],
        "the refusal for now started the wait"
    );
    server.join().unwrap();
    let _ = std::fs::remove_dir_all(root);
}
