// Exercise the actual finish_sync_source exit, not a copied settlement order.
// All transcripts, credentials and HTTP responses are synthetic and local.
// Real prepare/finish calls mutate the process-global source manifest cache,
// so their tests also hold source_manifests across the whole cycle.
use super::*;

#[derive(Clone, Copy, Debug)]
enum FinishOutcome {
    /// The backend accepts every body.
    Accept,
    Retryable,
    Identity,
    Identity429,
    Validation,
    Witness,
    ConflictValidation,
    /// Every body is refused as ordinary non-permanent mixed usage.
    Mixed,
    PermanentStatusFailure,
    PermanentUncleanCensus,
    /// Every body is refused for a reason the backend already dominates with
    /// an accepted record; `admit_residue` is the activity-hint admission of
    /// `census_residue_status:v1`.
    Dominated {
        reason: &'static str,
        admit_residue: bool,
    },
}

impl FinishOutcome {
    /// The refused body is retained, then two quiet cycles re-disclose it.
    fn retains_refusal_across_quiet_cycles(self) -> bool {
        matches!(self, FinishOutcome::Dominated { .. })
    }
}

// Reuse the loopback receiver's witness calculation for offered-body custody checks.
fn finish_wire_body_witness(item: &serde_json::Value) -> String {
    assert!(item.get("cache_observations").is_none());
    assert!(item.get("context_curve").is_none());
    let mut payload = serde_json::Map::new();
    for key in [
        "session_account_evidence",
        "tool_usage",
        "tool_usage_truncated",
    ] {
        if let Some(value) = item.get(key) {
            payload.insert(key.into(), value.clone());
        }
    }
    format!(
        "{:x}",
        Sha256::digest(
            crate::canonical_json::canonicalize(&serde_json::Value::Object(payload)).unwrap()
        )
    )
}

struct FinishServer {
    url: String,
    stop: Arc<std::sync::atomic::AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
    offered: Arc<Mutex<Vec<serde_json::Value>>>,
    terminal: Arc<Mutex<Vec<serde_json::Value>>>,
    app_statuses: Arc<std::sync::atomic::AtomicUsize>,
}

impl FinishServer {
    fn new(outcome: FinishOutcome) -> Self {
        use std::sync::atomic::{AtomicBool, Ordering};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let done = stop.clone();
        let offered = Arc::new(Mutex::new(Vec::new()));
        let bodies = offered.clone();
        let terminal = Arc::new(Mutex::new(Vec::new()));
        let statuses = terminal.clone();
        let app_statuses = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let app_status_posts = app_statuses.clone();
        let worker = std::thread::spawn(move || {
            while !done.load(Ordering::Relaxed) {
                let (mut stream, _) = match listener.accept() {
                    Ok(accepted) => accepted,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("synthetic finish accept: {error}"),
                };
                stream.set_nonblocking(false).unwrap();
                let request = read_complete_http_request(&mut stream);
                assert!(http_request_complete(request.as_bytes()));
                let raw = request.split_once("\r\n\r\n").unwrap().1;
                let value: serde_json::Value = if raw.is_empty() {
                    serde_json::Value::Null
                } else {
                    serde_json::from_str(raw).unwrap()
                };
                let mut status = "200 OK";
                let response = if request.contains("/relay-token") {
                    serde_json::json!({"token":"synthetic-finish-token","expires_at":"2099-01-01T00:00:00Z"})
                } else if request.contains("/activity-hints") {
                    let mut hint = serde_json::json!({"source":"claude_code","server_time":current_rfc3339(),
                        "session_request_account_source_contract":"session_request_account_source:v1",
                        "last_data_at":null,"record_count_15m":0,"record_count_24h":0,
                        "local_usage_reconciliation_enabled":true,"backfill_window_days":183,
                        "recommended_scan_after":"2099-01-01T00:00:00Z"});
                    if matches!(
                        outcome,
                        FinishOutcome::Dominated {
                            admit_residue: true,
                            ..
                        }
                    ) {
                        hint["census_residue_status_contract"] =
                            crate::snapshot_client::CENSUS_RESIDUE_STATUS_CONTRACT.into();
                    }
                    hint
                } else if request.contains("/agent-status/snapshots") {
                    app_status_posts.fetch_add(1, Ordering::Relaxed);
                    serde_json::json!({"accepted":1,"machine_id":"otm_test","sources":["claude_code"]})
                } else if let Some(items) = value.get("snapshots").and_then(|v| v.as_array()) {
                    assert!(!items.is_empty());
                    bodies.lock().unwrap().extend(items.iter().cloned());
                    let retryable = matches!(
                        outcome,
                        FinishOutcome::Retryable | FinishOutcome::ConflictValidation
                    );
                    let references = items
                        .iter()
                        .map(|item| {
                            serde_json::json!({
                                "source_session_id":item["source_session_id"],
                                "snapshot_fingerprint":item["snapshot_fingerprint"],
                                "occurrence_count":1
                            })
                        })
                        .collect::<Vec<_>>();
                    let mixed = matches!(outcome, FinishOutcome::Mixed);
                    let reason = match outcome {
                        FinishOutcome::Dominated { reason, .. } => reason,
                        FinishOutcome::Mixed => "accepted_log_stale_older_mixed",
                        _ => "invalid",
                    };
                    let rejected = items
                        .iter()
                        .map(|item| {
                            serde_json::json!({
                                "source_session_id":item["source_session_id"],
                                "snapshot_fingerprint":item["snapshot_fingerprint"],
                                "reason":reason,"detail":"synthetic finish refusal",
                                "permanent":!mixed,"occurrence_count":1
                            })
                        })
                        .collect::<Vec<_>>();
                    let validation_index = items
                        .iter()
                        .position(|item| item["source_session_id"] == IDENTITY_PIPELINE_ROOT);
                    if matches!(
                        outcome,
                        FinishOutcome::Identity | FinishOutcome::Identity429
                    ) {
                        status = if matches!(outcome, FinishOutcome::Identity429) {
                            "429 Too Many Requests"
                        } else {
                            "503 Service Unavailable"
                        };
                        serde_json::json!({"code":"snapshot_original_identity_unavailable", "errors":(0..items.len()).map(|i| serde_json::json!({"loc":["body","snapshots",i]})).collect::<Vec<_>>()})
                    } else if let Some(index) = validation_index.filter(|_| {
                        matches!(
                            outcome,
                            FinishOutcome::Validation | FinishOutcome::ConflictValidation
                        )
                    }) {
                        status = "422 Unprocessable Entity";
                        serde_json::json!({"errors":[{"loc":["body","snapshots",index,"field"]}]})
                    } else if matches!(outcome, FinishOutcome::Accept | FinishOutcome::Witness) {
                        let entities = items.iter().map(|item| {
                            let exclusive = item.get("usage_accounting_contract").and_then(|v| v.as_str())
                                == Some("session_exclusive_reported_usage:v1");
                            let version = item.get("session_account_evidence").is_some()
                                .then_some(if exclusive { 8u64 } else { 7u64 });
                            let digest = finish_wire_body_witness(item);
                            serde_json::json!({"source_session_id":item["source_session_id"],
                                "snapshot_fingerprint":item["snapshot_fingerprint"],"occurrence_count":1,
                                "body_witness_version":version,"body_witness_digest":version.map(|_| if matches!(outcome, FinishOutcome::Witness) { "0".repeat(64) } else { digest })})
                        }).collect::<Vec<_>>();
                        serde_json::json!({"accepted":items.len(),"sessions_reconciled":items.len(),
                            "session_ids":[],"disabled":false,"disabled_reason":null,
                            "entity_ack_contract":"snapshot_entity_ack:v1","accepted_entities":entities,
                            "unchanged_entities":[],"rejected_entities":[],"conflict_entities":[]})
                    } else {
                        serde_json::json!({"accepted":0,"sessions_reconciled":0,"session_ids":[],
                        "disabled":false,"disabled_reason":null,
                        "entity_ack_contract":"snapshot_entity_ack:v1","accepted_entities":[],
                        "unchanged_entities":[],
                        "conflict_entities":if retryable { references } else { Vec::new() },
                        "rejected_entities":if retryable { Vec::new() } else { rejected }})
                    }
                } else {
                    if value["report_kind"] == "scan_status" {
                        statuses.lock().unwrap().push(value.clone());
                        if matches!(outcome, FinishOutcome::PermanentStatusFailure) {
                            status = "503 Service Unavailable";
                        }
                    }
                    serde_json::json!({"accepted":true,"source":"claude_code","machine_id":"otm_test","disabled":false})
                };
                if matches!(status, "503 Service Unavailable" | "429 Too Many Requests")
                    && matches!(
                        outcome,
                        FinishOutcome::Identity | FinishOutcome::Identity429
                    )
                {
                    let body = response.to_string();
                    write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nRetry-After: 60\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
                } else {
                    loopback_response(&mut stream, status, &response.to_string());
                }
            }
        });
        Self {
            url,
            stop,
            worker: Some(worker),
            offered,
            terminal,
            app_statuses,
        }
    }
}

/// Stops a loopback test server and joins its worker. A worker panic fails
/// the test unless the test is already unwinding.
pub(super) fn stop_server(
    stop: &std::sync::atomic::AtomicBool,
    worker: &mut Option<std::thread::JoinHandle<()>>,
) {
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let result = worker.take().unwrap().join();
    if !std::thread::panicking() {
        result.unwrap();
    }
}

impl Drop for FinishServer {
    fn drop(&mut self) {
        stop_server(&self.stop, &mut self.worker);
    }
}

fn permanent_finish_pipeline(outcome: FinishOutcome) {
    if !crate::heap_layout_bound::layout_supported() {
        writeln!(std::io::stderr().lock(), "permanent_finish_pipeline: outcome={outcome:?} supported_positive=UNEXECUTED layout_supported=false").unwrap();
        return;
    }
    let fixture = IdentityPipelineHome::new();
    if matches!(outcome, FinishOutcome::ConflictValidation) {
        let project = fixture.home.join(".claude/projects/-synthetic-repo");
        let original =
            std::fs::read_to_string(project.join(format!("{IDENTITY_PIPELINE_ROOT}.jsonl")))
                .unwrap();
        let sibling = "3338a80a-f36e-4cbc-a5bb-50fc66430ba5";
        std::fs::write(
            project.join(format!("{sibling}.jsonl")),
            original
                .replace(IDENTITY_PIPELINE_ROOT, sibling)
                .replace("req_", "sibling_req_"),
        )
        .unwrap();
    }
    let cadence = IdentityPipelineCadence::new();
    let support = fixture.base.join("permanent-finish-support");
    let secrets = fixture.base.join("permanent-finish-secrets");
    std::fs::create_dir_all(&support).unwrap();
    std::fs::create_dir_all(&secrets).unwrap();
    let _support = EnvVarGuard::set_path("OTTTO_LOCAL_PLATFORM_SUPPORT_DIR", &support);
    let _secrets = EnvVarGuard::set_path(OTTTO_SECRET_FALLBACK_DIR_ENV, &secrets);
    let server = FinishServer::new(outcome);
    let _api = EnvVarGuard::set_str("OTTTO_API_BASE_URL", &server.url);
    let device = LocalDeviceBinding {
        device_id: "permanent-finish-device".into(),
        machine_id: Some("otm_test".into()),
        sources: vec!["claude_code".into()],
    };
    FileDeviceStore::default().save(&device).unwrap();
    std::fs::write(
        secrets.join(OTTTO_RELAY_DEVICE_SECRET_ACCOUNT),
        "device-secret",
    )
    .unwrap();
    write_native_bootstrap_sidecars(&fixture, &support);
    if matches!(outcome, FinishOutcome::PermanentUncleanCensus) {
        // A real parse loss makes the native census unclean. Missing optional
        // sidecars alone does not invalidate this root's native request census.
        // Keep the healthy root available for an actual permanent response;
        // a separate damaged transcript prevents a complete native census.
        let broken = fixture
            .home
            .join(".claude/projects/-synthetic-repo")
            .join("2448a80a-f36e-4cbc-a5bb-50fc66430ba5.jsonl");
        std::fs::write(broken, b"{\n").unwrap();
    }
    let client = SnapshotApiClient::new(server.url.clone());
    let daemon = test_daemon("otm_test");
    let mut transport = crate::net_resilience::TransportCycleOutcome::default();
    let collection = || AgentStatusCollection {
        codex_status_counts: None,
        snapshots: vec![test_agent_status(SourceKind::ClaudeCode)],
        source_health_snapshot: test_agent_status(SourceKind::ClaudeCode),
        codex_scan_homes: Vec::new(),
        codex_home_bindings: Vec::new(),
        setup_snapshot_index: None,
    };
    let cycles = if outcome.retains_refusal_across_quiet_cycles() {
        3
    } else {
        1
    };
    for cycle in 0..cycles {
        cadence.next_due_cycle();
        let frame = crate::agent_status_refresh::with_test_collection(collection(), || {
            prepare_sync_source(
                &client,
                &device,
                "device-secret",
                SnapshotSource::ClaudeCode,
                "otm_test",
                &fixture.home,
                &support,
                &daemon,
                &mut transport,
                daemon.snapshot_scan_account_witness().unwrap(),
            )
        })
        .unwrap()
        .expect("real due native preparation");
        let (preparation, index, scan) = collect_preparation_with_rotation(frame);
        let unclean = matches!(outcome, FinishOutcome::PermanentUncleanCensus);
        assert_eq!(scan.census_complete, !unclean);
        let selected_losses = [
            scan.malformed_json_line_count,
            scan.invalid_utf8_line_count,
            scan.unreadable_path_count,
            scan.disappeared_file_count,
        ];
        assert_eq!(
            scan.scanned_file_count,
            if unclean || matches!(outcome, FinishOutcome::ConflictValidation) {
                2
            } else {
                usize::from(cycle < 2)
            },
            "actual native read, then ordinary quiet page"
        );
        if cycle == 0 {
            assert_eq!(
                scan.snapshots.len(),
                if matches!(outcome, FinishOutcome::ConflictValidation) {
                    2
                } else {
                    1
                }
            );
        }
        let index_path = preparation.index_path.clone();
        let progress_path = preparation.upload_progress_path.clone();
        let sent_at = current_unix_seconds();
        let result = crate::agent_status_refresh::with_test_collection(collection(), || {
            finish_sync_source(
                preparation,
                index,
                scan,
                &device,
                "device-secret",
                "otm_test",
                &fixture.home,
                &support,
                &daemon,
            )
        });
        assert_eq!(
            result.is_ok(),
            !matches!(
                outcome,
                FinishOutcome::Identity429
                    | FinishOutcome::Validation
                    | FinishOutcome::Witness
                    | FinishOutcome::ConflictValidation
            ),
            "{outcome:?}: {result:?}"
        );
        // A held entity has its own quarantine clock: no finished cycle,
        // conflicts included, enters the whole-source failure ladder.
        let failing = source_cadences()
            .lock()
            .unwrap()
            .get("claude_code")
            .map(|cadence| cadence.state() == ottto_protocol::LocalCollectorState::Failing);
        assert_eq!(failing, Some(false), "{outcome:?}, cycle {cycle}");
        let saved = ScanIndex::load(&index_path).unwrap();
        assert!(saved.generation > 0, "real selected save");
        let offered = server.offered.lock().unwrap();
        assert_eq!(
            offered.len(),
            if matches!(outcome, FinishOutcome::ConflictValidation) {
                3
            } else {
                1
            }
        );
        let fingerprint = offered[0]["snapshot_fingerprint"].as_str().unwrap();
        assert!(
            !saved.accepted_snapshot_fingerprint_recorded(fingerprint),
            "a refusal is never an ACK"
        );
        assert!(saved
            .quarantined_snapshot_fingerprints
            .contains_key(fingerprint));
        let progress = SnapshotUploadProgress::load_for_index(
            &ScanIndex::load(&index_path).unwrap(),
            &index_path,
            &progress_path,
            &snapshot_upload_destination_namespace(&device, "device-secret"),
            snapshot_quarantine_witness(SnapshotSource::ClaudeCode),
        )
        .unwrap();
        assert!(!progress.accepted_fingerprints.contains(fingerprint));
        if matches!(
            outcome,
            FinishOutcome::Identity | FinishOutcome::Identity429
        ) {
            let record = &saved.quarantined_snapshot_fingerprints[fingerprint];
            assert!(
                (sent_at + 60..=current_unix_seconds() + 72)
                    .contains(&record.retry_after_unix_seconds),
                "both identity statuses retain the server Retry-After window"
            );
            assert_eq!(
                record.upload_body_witness.as_ref(),
                Some(&finish_wire_body_witness(&offered[0]))
            );
            assert!(
                saved.bounded_sweep_had_unsettled_upload(),
                "an OK verdict never settles held delivery"
            );
        }
        if matches!(outcome, FinishOutcome::ConflictValidation) {
            assert_eq!(saved.quarantined_snapshot_fingerprints.len(), 2);
            for item in offered.iter() {
                let fp = item["snapshot_fingerprint"].as_str().unwrap();
                let record = &saved.quarantined_snapshot_fingerprints[fp];
                assert_eq!(
                    record.disposition,
                    SnapshotQuarantineDisposition::RetryPending
                );
                assert!(record.upload_body_witness.is_some());
                assert_eq!(
                    record.upload_body_witness.as_ref(),
                    Some(&finish_wire_body_witness(item))
                );
                assert!(!saved.accepted_snapshot_fingerprint_recorded(fp));
            }
        }
        if let FinishOutcome::Dominated {
            reason: "accepted_log_stale_older_upload",
            ..
        } = outcome
        {
            assert!(progress.permanent_rejections[fingerprint]
                .exposure
                .is_some());
            // Finish transfers terminal quarantine custody to the saved
            // index. Rebind it through ordinary preparation before counting
            // dominance, exactly as the next source cycle does.
            let mut rebound = progress.clone();
            rebound.prepare_quarantine_retries(&saved.quarantined_snapshot_fingerprints);
            let refusals = PermanentRefusalCounts::of(&rebound);
            assert_eq!(
                refusals.dominated, 1,
                "fresh server coverage survives reload"
            );
            assert_eq!(refusals.exposure.owed_entities, 0);
        }
        if matches!(
            outcome,
            FinishOutcome::Mixed
                | FinishOutcome::Retryable
                | FinishOutcome::Identity
                | FinishOutcome::Identity429
                | FinishOutcome::Validation
                | FinishOutcome::Witness
                | FinishOutcome::ConflictValidation
        ) {
            assert!(!progress.permanent_rejections.contains_key(fingerprint));
            assert_eq!(
                saved.quarantined_snapshot_fingerprints[fingerprint].disposition,
                SnapshotQuarantineDisposition::RetryPending,
                "the refused body stays owed in the saved index"
            );
        } else if !matches!(outcome, FinishOutcome::Retryable) {
            assert!(
                progress.permanent_rejections.contains_key(fingerprint),
                "permanent refusal debt survives finish"
            );
        }
        let terminal = server.terminal.lock().unwrap();
        assert_eq!(
            terminal.len(),
            cycle + 1,
            "one terminal report per actual finish"
        );
        assert_eq!(
            terminal[cycle]["last_error_code"],
            match outcome {
                // The held body stays disclosed even when the pass finishes.
                FinishOutcome::Retryable
                | FinishOutcome::Mixed
                | FinishOutcome::Identity
                | FinishOutcome::Identity429
                | FinishOutcome::ConflictValidation => "server_error",
                FinishOutcome::Validation | FinishOutcome::Witness => "server_error",
                // The refused body is settled unproven-terminal residue; the
                // server already owns a better or newer record for it.
                FinishOutcome::Dominated {
                    admit_residue: true,
                    ..
                } => "census_residue",
                // A backend that predates the admission reads settled residue
                // only in the legacy shape.
                FinishOutcome::Dominated {
                    admit_residue: false,
                    ..
                } => "parse_error",
                _ => "backend_validation_error",
            },
            "{outcome:?}, cycle {cycle}"
        );
        if let FinishOutcome::Dominated { admit_residue, .. } = outcome {
            assert_eq!(terminal[cycle]["last_census_residue_settled"], true);
            assert_eq!(terminal[cycle]["last_snapshot_unproven_terminal_count"], 1);
            assert_eq!(
                terminal[cycle]["consecutive_failures"],
                u64::from(!admit_residue)
            );
            assert_eq!(
                terminal[cycle]["last_success_at"].is_string(),
                admit_residue
            );
        }
        for (key, expected) in [
            "last_malformed_json_line_count",
            "last_invalid_utf8_line_count",
            "last_unreadable_path_count",
            "last_disappeared_file_count",
        ]
        .into_iter()
        .zip(selected_losses)
        {
            assert_eq!(
                terminal[cycle][key], expected,
                "terminal disclosure must equal the real selected scan, not a fixture assumption"
            );
        }
        assert_eq!(terminal[cycle]["last_census_complete"], !unclean);
        writeln!(std::io::stderr().lock(), "permanent_finish_pipeline: outcome={outcome:?} cycle={cycle} selected_save=true refusal_not_accepted=true refusal_debt_retained=true").unwrap();
        if cycle == 0 && outcome.retains_refusal_across_quiet_cycles() {
            // Change only the source revision, not usage or its body witness. The
            // normal-window pass must perform its own native parse and retain the
            // original permanent refusal without offering that body again.
            let transcript = fixture
                .home
                .join(".claude/projects/-synthetic-repo")
                .join(format!("{IDENTITY_PIPELINE_ROOT}.jsonl"));
            std::fs::OpenOptions::new()
                .append(true)
                .open(transcript)
                .unwrap()
                .write_all(b"\n")
                .unwrap();
        }
    }
}

/// [regress] A one-time sync reads which apps are on once, so an app paused
/// while an earlier one was synced still had its status sent.
#[test]
#[serial]
#[serial(source_cadences, source_manifests)]
#[serial(client_report)]
fn a_pause_during_a_one_time_sync_holds_the_app_status_until_resume() {
    let source = SnapshotSource::ClaudeCode;
    let fixture = IdentityPipelineHome::new();
    let cadence = IdentityPipelineCadence::new();
    let support = fixture.base.join("pause-support");
    let secrets = fixture.base.join("pause-secrets");
    std::fs::create_dir_all(&support).unwrap();
    std::fs::create_dir_all(&secrets).unwrap();
    let _support = EnvVarGuard::set_path("OTTTO_LOCAL_PLATFORM_SUPPORT_DIR", &support);
    let _secrets = EnvVarGuard::set_path(OTTTO_SECRET_FALLBACK_DIR_ENV, &secrets);
    let server = FinishServer::new(FinishOutcome::Accept);
    let _api = EnvVarGuard::set_str("OTTTO_API_BASE_URL", &server.url);
    let device = LocalDeviceBinding {
        device_id: "pause-device".into(),
        machine_id: Some("otm_test".into()),
        sources: vec!["claude_code".into()],
    };
    FileDeviceStore::default().save(&device).unwrap();
    std::fs::write(
        secrets.join(OTTTO_RELAY_DEVICE_SECRET_ACCOUNT),
        "device-secret",
    )
    .unwrap();
    let client = SnapshotApiClient::new(server.url.clone());
    let daemon = test_daemon("otm_test");
    let sync = || {
        cadence.next_due_cycle();
        let collection = AgentStatusCollection {
            codex_status_counts: None,
            snapshots: vec![test_agent_status(SourceKind::ClaudeCode)],
            source_health_snapshot: test_agent_status(SourceKind::ClaudeCode),
            codex_scan_homes: Vec::new(),
            codex_home_bindings: Vec::new(),
            setup_snapshot_index: None,
        };
        let frame = crate::agent_status_refresh::with_test_collection(collection, || {
            prepare_sync_source(
                &client,
                &device,
                "device-secret",
                source,
                "otm_test",
                &fixture.home,
                &support,
                &daemon,
                &mut crate::net_resilience::TransportCycleOutcome::default(),
                daemon.snapshot_scan_account_witness().unwrap(),
            )
        })
        .unwrap();
        assert!(frame.is_some());
        drop(frame);
        server
            .app_statuses
            .load(std::sync::atomic::Ordering::Relaxed)
    };
    crate::snapshot_sync::disable_snapshot_source(&support, source).unwrap();
    assert_eq!(sync(), 0);
    crate::snapshot_sync::reconnect_snapshot_source(&support, source).unwrap();
    crate::snapshot_sync::resume_reconnected_sources(&support);
    assert_eq!(sync(), 1);
}

#[test]
#[serial]
#[serial(source_cadences, source_manifests)]
#[serial(client_report)]
fn permanent_finish_real_pipeline_preserves_refusal_and_status_failures() {
    for outcome in [
        FinishOutcome::PermanentStatusFailure,
        FinishOutcome::PermanentUncleanCensus,
    ] {
        permanent_finish_pipeline(outcome);
    }
}

/// [regress] A cycle whose only offered entity conflicts quarantines that
/// entity on its own retry clock. It used to count as a source failure and
/// climb the whole-source 1 min to 1 h ladder. A pass whose only refusal is
/// an ordinary mixed-usage one, held alone, used to fail as deferred too;
/// it now finishes with that body still owed and disclosed.
#[test]
#[serial]
#[serial(source_cadences, source_manifests)]
#[serial(client_report)]
fn entity_conflict_finish_keeps_the_ordinary_source_cadence() {
    for outcome in [
        FinishOutcome::Retryable,
        FinishOutcome::Mixed,
        FinishOutcome::Identity,
        FinishOutcome::Identity429,
    ] {
        permanent_finish_pipeline(outcome);
    }
    super::claude_money_e2_pipeline_tests::reject_isolation_tests::assert_mixed_retryable_holds();
}

/// A server identity deadline isolates the hold without claiming its bytes were ACKed.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn identity_backoff_finish_keeps_retry_custody_and_returns_ok() {
    permanent_finish_pipeline(FinishOutcome::Identity);
}

/// Neither validation nor witness review becomes an isolated success.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn validation_and_witness_finish_still_defer() {
    for outcome in [FinishOutcome::Validation, FinishOutcome::Witness] {
        permanent_finish_pipeline(outcome);
    }
}

/// An isolated conflict cannot hide a validation hold in the same pass.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn mixed_conflict_and_validation_finish_still_defer() {
    permanent_finish_pipeline(FinishOutcome::ConflictValidation);
}

/// Body A is refused as dominated, then a newer body B of the same entity
/// gets a retryable conflict. A conflict finish leaves exactly one durable
/// fact for B: the index-owned `RetryPending(B)` quarantine beside the
/// permanent refusal of A. This fixture cannot vary only witness-bound
/// evidence, so that record is installed with the production retry deadline.
/// While B is pending, quiet cycles must not report a settled success.
#[test]
#[serial]
#[serial(source_cadences, source_manifests)]
#[serial(client_report)]
fn permanent_finish_dominated_refusal_with_pending_newer_body_is_not_success() {
    if !crate::heap_layout_bound::layout_supported() {
        writeln!(std::io::stderr().lock(), "permanent_finish_pending_newer_body: supported_positive=UNEXECUTED layout_supported=false").unwrap();
        return;
    }
    let fixture = IdentityPipelineHome::new();
    let cadence = IdentityPipelineCadence::new();
    let support = fixture.base.join("pending-newer-body-support");
    let secrets = fixture.base.join("pending-newer-body-secrets");
    std::fs::create_dir_all(&support).unwrap();
    std::fs::create_dir_all(&secrets).unwrap();
    let _support = EnvVarGuard::set_path("OTTTO_LOCAL_PLATFORM_SUPPORT_DIR", &support);
    let _secrets = EnvVarGuard::set_path(OTTTO_SECRET_FALLBACK_DIR_ENV, &secrets);
    let server = FinishServer::new(FinishOutcome::Dominated {
        reason: "usage_accounting_authority_downgrade",
        admit_residue: true,
    });
    let _api = EnvVarGuard::set_str("OTTTO_API_BASE_URL", &server.url);
    let device = LocalDeviceBinding {
        device_id: "pending-newer-body-device".into(),
        machine_id: Some("otm_test".into()),
        sources: vec!["claude_code".into()],
    };
    FileDeviceStore::default().save(&device).unwrap();
    std::fs::write(
        secrets.join(OTTTO_RELAY_DEVICE_SECRET_ACCOUNT),
        "device-secret",
    )
    .unwrap();
    write_native_bootstrap_sidecars(&fixture, &support);
    let client = SnapshotApiClient::new(server.url.clone());
    let daemon = test_daemon("otm_test");
    let mut transport = crate::net_resilience::TransportCycleOutcome::default();
    let collection = || AgentStatusCollection {
        codex_status_counts: None,
        snapshots: vec![test_agent_status(SourceKind::ClaudeCode)],
        source_health_snapshot: test_agent_status(SourceKind::ClaudeCode),
        codex_scan_homes: Vec::new(),
        codex_home_bindings: Vec::new(),
        setup_snapshot_index: None,
    };
    for cycle in 0..3 {
        cadence.next_due_cycle();
        let frame = crate::agent_status_refresh::with_test_collection(collection(), || {
            prepare_sync_source(
                &client,
                &device,
                "device-secret",
                SnapshotSource::ClaudeCode,
                "otm_test",
                &fixture.home,
                &support,
                &daemon,
                &mut transport,
                daemon.snapshot_scan_account_witness().unwrap(),
            )
        })
        .unwrap()
        .expect("real due native preparation");
        let (preparation, index, scan) = collect_preparation_with_rotation(frame);
        assert!(scan.census_complete);
        let index_path = preparation.index_path.clone();
        let progress_path = preparation.upload_progress_path.clone();
        let result = crate::agent_status_refresh::with_test_collection(collection(), || {
            finish_sync_source(
                preparation,
                index,
                scan,
                &device,
                "device-secret",
                "otm_test",
                &fixture.home,
                &support,
                &daemon,
            )
        });
        assert!(result.is_ok(), "cycle {cycle}: {result:?}");
        let fingerprint = {
            let offered = server.offered.lock().unwrap();
            assert_eq!(offered.len(), 1, "cycle {cycle}: no body is offered again");
            offered[0]["snapshot_fingerprint"]
                .as_str()
                .unwrap()
                .to_string()
        };
        let progress = SnapshotUploadProgress::load_for_index(
            &ScanIndex::load(&index_path).unwrap(),
            &index_path,
            &progress_path,
            &snapshot_upload_destination_namespace(&device, "device-secret"),
            snapshot_quarantine_witness(SnapshotSource::ClaudeCode),
        )
        .unwrap();
        assert!(
            progress.permanent_rejections.contains_key(&fingerprint),
            "cycle {cycle}: the refusal of body A is retained"
        );
        let mut saved = ScanIndex::load(&index_path).unwrap();
        assert!(!saved.accepted_snapshot_fingerprint_recorded(&fingerprint));
        let terminal = server.terminal.lock().unwrap();
        assert_eq!(terminal.len(), cycle + 1);
        if cycle == 0 {
            assert_eq!(terminal[cycle]["last_error_code"], "census_residue");
            let record = saved
                .quarantined_snapshot_fingerprints
                .get_mut(&fingerprint)
                .unwrap();
            assert_eq!(
                record.disposition,
                SnapshotQuarantineDisposition::UnprovenTerminal
            );
            record.upload_body_witness = Some("b".repeat(64));
            record.failed_reconstruction_count = 1;
            record.disposition = SnapshotQuarantineDisposition::RetryPending;
            record.retry_after_unix_seconds = quarantine_retry_after(&fingerprint);
            saved.save_fixture(&index_path).unwrap();
        } else {
            assert_eq!(
                saved.quarantined_snapshot_fingerprints[&fingerprint].disposition,
                SnapshotQuarantineDisposition::RetryPending,
                "cycle {cycle}: body B is still pending"
            );
            assert_eq!(
                terminal[cycle]["last_error_code"], "backend_validation_error",
                "cycle {cycle}: a refusal of an older body cannot settle a pending newer body"
            );
        }
        writeln!(
            std::io::stderr().lock(),
            "permanent_finish_pending_newer_body: cycle={cycle} code={}",
            terminal[cycle]["last_error_code"]
        )
        .unwrap();
    }
}

// Same real finish fixture; the new tests own only a test-thread observer.
pub(crate) mod prior_index_lifetime_tests {
    include!("prior_index_lifetime_tests.rs");
}

// Same real prepare/finish pipeline; owns a test-thread re-offer clock.
pub(crate) mod reason_reoffer_pipeline_tests {
    include!("reason_reoffer_pipeline_tests.rs");

    /// [behaviour] A request-level validation refusal earns no ACK. The next
    /// due prepare fetches the older receiver's hint and re-hashes the body.
    #[test]
    #[serial]
    #[serial(source_cadences, source_manifests)]
    #[serial(client_report)]
    fn inherited_entrypoint_rollback_retries_without_the_member() {
        use super::prior_index_lifetime_tests::Guard as RetryClock;
        if !supported("inherited_entrypoint_rollback") {
            return;
        }
        let now = current_unix_seconds();
        let mut pipeline = ReofferPipeline::new("entrypoint-rollback", Answer::MixedReceivers, now);
        let path = pipeline.transcript();
        let rows = std::fs::read_to_string(&path).unwrap();
        let header = serde_json::json!({"type":"system","sessionId":IDENTITY_PIPELINE_ROOT,
        "entrypoint":"claude-desktop","entrypointInherited":true});
        std::fs::write(path, format!("{header}\n{rows}")).unwrap();
        FINALIZED_PROBE_ITEMS.with(|slot| *slot.borrow_mut() = Some(Vec::new()));
        let first = pipeline.cycle(now);
        let mut legacy = FINALIZED_PROBE_ITEMS.with(|slot| slot.borrow_mut().take().unwrap());
        let sent = pipeline.server.offered();
        assert_eq!(sent.len(), 1);
        let refused = &sent[0];
        assert_eq!(refused["origin"]["entrypoint_inherited"], true);
        let old = fingerprint_of(refused);
        assert!(!first.index.accepted_snapshot_fingerprint_recorded(&old));
        assert_eq!(
            pipeline.server.last_terminal()["last_error_code"],
            "backend_validation_error"
        );

        pipeline.server.answer(Answer::Accept);
        let _clock = RetryClock::new(false, None, Some(now + DAY));
        let next = pipeline.cycle(now + DAY);
        assert!(next.result.is_ok(), "{:?}", next.result);
        let offers = pipeline.server.offered();
        assert_eq!(offers.len(), 2);
        let accepted = &offers[1];
        assert!(accepted["origin"].get("entrypoint_inherited").is_none());
        assert_eq!(accepted["origin"]["entrypoint"], "claude-desktop");
        assert_ne!(
            accepted["semantic_envelope"]["component_hashes"]["attribution"],
            refused["semantic_envelope"]["component_hashes"]["attribution"]
        );
        assert_eq!(
            accepted["semantic_envelope"]["content_hash"],
            refused["semantic_envelope"]["content_hash"]
        );
        assert_ne!(old, fingerprint_of(accepted));

        // Rebuild the pre-extension projection from the first scan. Compare
        // the entire canonical snapshot, including every derived hash.
        let source = SnapshotSource::ClaudeCode;
        assert_eq!(legacy.len(), 1);
        let item = &mut legacy[0];
        assert_eq!(item.snapshot_fingerprint, old);
        item.origin.as_mut().unwrap().entrypoint_inherited = None;
        item.snapshot_fingerprint = crate::snapshots::snapshot_fingerprint(source, item);
        // The observer runs before finish applies the cache contract.
        assert!(!next.cache_enabled);
        prepare_snapshot_cache_for_upload(item, &first.progress, next.cache_enabled);
        let mut expected = serde_json::to_value(&*item).unwrap();
        expected["semantic_envelope"] =
            serde_json::json!(crate::snapshots::snapshot_semantic_envelope(
                source,
                item,
                crate::upload_policy::SnapshotUploadPolicy::default()
            ));
        // Each cycle stamps the real clock here. No hash covers it.
        expected["collected_at"] = accepted["collected_at"].clone();
        assert_eq!(
            crate::canonical_json::canonicalize(accepted).unwrap(),
            crate::canonical_json::canonicalize(&expected).unwrap()
        );
        assert!(next
            .index
            .accepted_snapshot_fingerprint_recorded(&fingerprint_of(accepted)));
        assert!(!next.index.accepted_snapshot_fingerprint_recorded(&old));
    }
}

// Same real prepare/finish pipeline across a same-account re-login.
pub(crate) mod relogin_pipeline_tests {
    include!("../relogin_pipeline_tests.rs");
}

// Same real prepare/finish pipeline; a late Task member's exact hint.
pub(crate) mod late_member_finish_pipeline_tests {
    include!("late_member_finish_pipeline_tests.rs");
}

pub(crate) mod once_credit_oracle_tests {
    include!("../once_credit_oracle_tests.rs");
}

thread_local! {
    static ACK_POST_SAVE_FAILURE: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
    static ACK_CACHE_PROBE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static COUNTED_CAP_BODY: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Supply chart output after the identity fold, just before finish finalizes
/// the upload body and fingerprint.
pub(in crate::snapshot_sync) fn prepare_counted_cap_body_for_test(
    source: SnapshotSource,
    policy: SnapshotUploadPolicy,
    items: &mut [SnapshotItem],
) {
    let Some(at_item_cap) = COUNTED_CAP_BODY.take() else {
        return;
    };
    let [item] = items else {
        panic!("expected one finish body");
    };
    crate::snapshots::clear_counted_request_positions(item);
    if at_item_cap {
        item.session_display_name = Some(String::new());
        let mut wire = item.clone();
        prepare_snapshot_cache_for_upload(&mut wire, &test_upload_progress(), false);
        let request = snapshot_batch_request(
            source,
            "otm_test",
            vec![&wire],
            policy,
            crate::client_report::ClientReport::empty(),
        );
        let json = serde_json::to_value(request).unwrap();
        let bytes = serde_json::to_vec(&json["snapshots"][0]).unwrap().len();
        let cap = crate::snapshots::MAX_SNAPSHOT_ITEM_WIRE_BYTES;
        item.session_display_name = Some("x".repeat(cap - bytes));
    }
    item.context_request_count = Some(item.request_count);
}

/// The cache producer's ownership proof is covered separately. Supply a
/// synthetic cache patch after that fold to isolate finish's bootstrap exit.
pub(in crate::snapshot_sync) fn ack_cache_probe_for_test(items: &mut [SnapshotItem]) {
    reason_reoffer_pipeline_tests::observe_finalized_probe_items(items);
    once_credit_oracle_tests::observe_finalized_items(items);
    if ACK_CACHE_PROBE.with(|slot| slot.replace(false)) {
        items
            .first_mut()
            .expect("fixture has a current body")
            .cache_observations = pending_head_index_item().1.cache_observations;
    }
}

pub(in crate::snapshot_sync) fn ack_post_save_failure(stage: &'static str) -> Result<()> {
    if ACK_POST_SAVE_FAILURE.with(|slot| slot.get() == Some(stage)) {
        ACK_POST_SAVE_FAILURE.with(|slot| slot.set(None));
        return Err(anyhow!("synthetic post-index-save failure: {stage}"));
    }
    Ok(())
}

/// One scripted response per snapshot POST; an empty script accepts.
#[derive(Clone, Copy, Debug)]
enum AckScriptedPost {
    Accept,
    Disabled,
    /// Every entity is a held conflict: a Deferred page.
    Conflict,
    /// The identity-unavailable shed naming every entity, at this status.
    Identity(&'static str),
    /// A plain 503 with `Retry-After: 60`: the backend sheds the page.
    Shed,
    /// The connection closes before any answer.
    Drop,
    /// The backend refuses the relay authorization (401).
    Unauthorized,
    /// The backend cannot read the gzip body (415).
    RefuseEncoding,
    /// A 400 that names no item.
    BadRequest,
    /// A 422 that names no item.
    UnnamedRejection,
    /// A well-formed ACK for a fingerprint the request did not carry.
    ForeignAck,
}

type CheckpointRace = (PathBuf, Arc<Mutex<Option<Vec<u8>>>>);

/// Observations at the HTTP boundary for tests that opt in. The callback runs
/// once, after receiving a batch and before constructing its acknowledgement.
#[derive(Default)]
struct AckBatchObserver {
    hint_fields: serde_json::Map<String, serde_json::Value>,
    requests: Vec<Vec<u8>>,
    gzip: Vec<bool>,
    replies: Vec<serde_json::Value>,
    before_ack: Option<Box<dyn FnOnce() + Send>>,
}

struct AckScriptedServer {
    url: String,
    observer: Arc<Mutex<Option<AckBatchObserver>>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
    /// Every snapshot offered, accepted or not.
    offered: Arc<Mutex<Vec<serde_json::Value>>>,
    script: Arc<Mutex<VecDeque<AckScriptedPost>>>,
    advance_before_ack: Arc<Mutex<Option<CheckpointRace>>>,
    /// Every terminal status body, in arrival order.
    statuses: Arc<Mutex<Vec<serde_json::Value>>>,
    /// While set, the terminal status endpoint answers 500.
    status_fails: Arc<std::sync::atomic::AtomicBool>,
    /// The next snapshot POST takes this progress ledger's lock, as another
    /// owner would, and keeps it in `held_progress_lock` until the test
    /// drops it: the page's own ledger save then fails.
    lock_progress_on_post: Arc<Mutex<Option<PathBuf>>>,
    held_progress_lock:
        Arc<Mutex<Option<crate::snapshot_sync::progress_rows::SnapshotProgressLock>>>,
}

impl AckScriptedServer {
    fn new() -> Self {
        use std::sync::atomic::{AtomicBool, Ordering};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let done = stop.clone();
        let offered = Arc::new(Mutex::new(Vec::new()));
        let bodies = offered.clone();
        let script = Arc::new(Mutex::new(VecDeque::new()));
        let posts = script.clone();
        let advance_before_ack = Arc::new(Mutex::new(None::<CheckpointRace>));
        let checkpoint_race = advance_before_ack.clone();
        let statuses = Arc::new(Mutex::new(Vec::new()));
        let reported = statuses.clone();
        let status_fails = Arc::new(AtomicBool::new(false));
        let failing = status_fails.clone();
        let lock_progress_on_post = Arc::new(Mutex::new(None::<PathBuf>));
        let lock_on_post = lock_progress_on_post.clone();
        let held_progress_lock = Arc::new(Mutex::new(None));
        let held = held_progress_lock.clone();
        let observer = Arc::new(Mutex::new(None::<AckBatchObserver>));
        let observing = observer.clone();
        let worker = std::thread::spawn(move || {
            while !done.load(Ordering::Relaxed) {
                let (mut stream, _) = match listener.accept() {
                    Ok(accepted) => accepted,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("synthetic scripted accept: {error}"),
                };
                stream.set_nonblocking(false).unwrap();
                let (request, gzip) = read_http_request_with_encoding(&mut stream);
                assert!(http_request_complete(request.as_bytes()));
                let raw = request.split_once("\r\n\r\n").unwrap().1;
                let mut request_line = request.lines().next().unwrap().split_ascii_whitespace();
                let batch = request_line.next() == Some("POST")
                    && request_line.next() == Some("/api/v1/agent-session-snapshots/batches");
                if batch {
                    let sample = observing.lock().unwrap().as_mut().and_then(|observer| {
                        observer.requests.push(raw.as_bytes().to_vec());
                        observer.gzip.push(gzip);
                        observer.before_ack.take()
                    });
                    if let Some(sample) = sample {
                        sample();
                    }
                }
                let value: serde_json::Value = if raw.is_empty() {
                    serde_json::Value::Null
                } else {
                    serde_json::from_str(raw).unwrap()
                };
                let mut status = "200 OK";
                let response = if request.contains("/relay-token") {
                    serde_json::json!({"token":"synthetic-finish-token","expires_at":"2099-01-01T00:00:00Z"})
                } else if request.contains("/activity-hints") {
                    let mut hint = serde_json::json!({"source":"claude_code","server_time":current_rfc3339(),
                        "session_request_account_source_contract":"session_request_account_source:v1",
                        "last_data_at":null,"record_count_15m":0,"record_count_24h":0,
                        "local_usage_reconciliation_enabled":true,"backfill_window_days":183,
                        "recommended_scan_after":"2099-01-01T00:00:00Z"});
                    if let Some(observer) = observing.lock().unwrap().as_ref() {
                        hint.as_object_mut()
                            .unwrap()
                            .extend(observer.hint_fields.clone());
                    }
                    hint
                } else if request.contains("/agent-status/snapshots") {
                    serde_json::json!({"accepted":1,"machine_id":"otm_test","sources":["claude_code"]})
                } else if let Some(items) = value.get("snapshots").and_then(|v| v.as_array()) {
                    assert!(!items.is_empty());
                    bodies.lock().unwrap().extend(items.iter().cloned());
                    if let Some((path, saved)) = checkpoint_race.lock().unwrap().take() {
                        let mut concurrent = ScanIndex::load(&path).unwrap();
                        concurrent.save(&path).unwrap();
                        *saved.lock().unwrap() =
                            Some(serde_json::to_vec(&ScanIndex::load(&path).unwrap()).unwrap());
                    }
                    if let Some(path) = lock_on_post.lock().unwrap().take() {
                        *held.lock().unwrap() = Some(
                            crate::snapshot_sync::progress_rows::SnapshotProgressLock::acquire(
                                &path,
                            )
                            .unwrap(),
                        );
                    }
                    let post = posts
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or(AckScriptedPost::Accept);
                    match post {
                        AckScriptedPost::Drop => {
                            drop(stream);
                            continue;
                        }
                        AckScriptedPost::Shed => {
                            status = "503 Service Unavailable";
                            serde_json::json!({})
                        }
                        AckScriptedPost::Unauthorized => {
                            status = "401 Unauthorized";
                            serde_json::json!({})
                        }
                        AckScriptedPost::RefuseEncoding => {
                            status = "415 Unsupported Media Type";
                            serde_json::json!({})
                        }
                        AckScriptedPost::BadRequest => {
                            status = "400 Bad Request";
                            serde_json::json!({})
                        }
                        AckScriptedPost::UnnamedRejection => {
                            status = "422 Unprocessable Entity";
                            serde_json::json!({})
                        }
                        AckScriptedPost::ForeignAck => {
                            let foreign = items
                                .iter()
                                .map(|item| {
                                    serde_json::json!({
                                "source_session_id":item["source_session_id"],
                                "snapshot_fingerprint":"f".repeat(64),
                                "occurrence_count":1})
                                })
                                .collect::<Vec<_>>();
                            serde_json::json!({"accepted":items.len(),
                                "sessions_reconciled":items.len(),"session_ids":[],
                                "disabled":false,"disabled_reason":null,
                                "entity_ack_contract":"snapshot_entity_ack:v1",
                                "accepted_entities":foreign,"unchanged_entities":[],
                                "rejected_entities":[],"conflict_entities":[]})
                        }
                        AckScriptedPost::Identity(code) => {
                            status = code;
                            serde_json::json!({"code":"snapshot_original_identity_unavailable",
                                "errors":(0..items.len()).map(|i| serde_json::json!({"loc":["body","snapshots",i]})).collect::<Vec<_>>()})
                        }
                        AckScriptedPost::Conflict => {
                            let conflicts = items
                                .iter()
                                .map(|item| {
                                    serde_json::json!({
                                "source_session_id":item["source_session_id"],
                                "snapshot_fingerprint":item["snapshot_fingerprint"],
                                "occurrence_count":1})
                                })
                                .collect::<Vec<_>>();
                            serde_json::json!({"accepted":0,"sessions_reconciled":0,
                                "session_ids":[],"disabled":false,"disabled_reason":null,
                                "entity_ack_contract":"snapshot_entity_ack:v1","accepted_entities":[],
                                "unchanged_entities":[],"rejected_entities":[],
                                "conflict_entities":conflicts})
                        }
                        AckScriptedPost::Disabled => serde_json::json!({"accepted":0,
                            "sessions_reconciled":0,"session_ids":[],"disabled":true,
                            "disabled_reason":"synthetic_disabled","accepted_entities":[],
                            "unchanged_entities":[],"rejected_entities":[],"conflict_entities":[]}),
                        AckScriptedPost::Accept => {
                            let entities = items.iter().map(|item| {
                                let mut payload = serde_json::Map::new();
                                for key in ["session_account_evidence", "tool_usage", "tool_usage_truncated"] {
                                    if let Some(value) = item.get(key) { payload.insert(key.into(), value.clone()); }
                                }
                                let exclusive = item.get("usage_accounting_contract").and_then(|v| v.as_str())
                                    == Some("session_exclusive_reported_usage:v1");
                                let version = item.get("session_account_evidence").is_some()
                                    .then_some(if exclusive { 8u64 } else { 7u64 });
                                let digest = format!("{:x}", Sha256::digest(
                                    crate::canonical_json::canonicalize(&serde_json::Value::Object(payload)).unwrap()));
                                serde_json::json!({"source_session_id":item["source_session_id"],
                                    "snapshot_fingerprint":item["snapshot_fingerprint"],"occurrence_count":1,
                                    "body_witness_version":version,"body_witness_digest":version.map(|_|digest)})
                            }).collect::<Vec<_>>();
                            serde_json::json!({"accepted":items.len(),"sessions_reconciled":items.len(),
                                "session_ids":[],"disabled":false,"disabled_reason":null,
                                "entity_ack_contract":"snapshot_entity_ack:v1","accepted_entities":entities,
                                "unchanged_entities":[],"rejected_entities":[],"conflict_entities":[]})
                        }
                    }
                } else {
                    if value["report_kind"] == "scan_status" {
                        reported.lock().unwrap().push(value.clone());
                        if failing.load(Ordering::Relaxed) {
                            // Not a shed: a 503 here would also defer the source.
                            status = "500 Internal Server Error";
                        }
                    }
                    serde_json::json!({"accepted":true,"source":"claude_code","machine_id":"otm_test","disabled":false})
                };
                if batch {
                    if let Some(observer) = observing.lock().unwrap().as_mut() {
                        observer.replies.push(response.clone());
                    }
                }
                if matches!(status, "200 OK" | "500 Internal Server Error") {
                    loopback_response(&mut stream, status, &response.to_string());
                } else {
                    let body = response.to_string();
                    write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nRetry-After: 60\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
                }
            }
        });
        Self {
            url,
            observer,
            stop,
            worker: Some(worker),
            offered,
            script,
            advance_before_ack,
            statuses,
            status_fails,
            lock_progress_on_post,
            held_progress_lock,
        }
    }
}

impl Drop for AckScriptedServer {
    fn drop(&mut self) {
        stop_server(&self.stop, &mut self.worker);
    }
}

/// Real prepare/finish for one synthetic Claude home. Each finished scan is
/// marked census-incomplete (see `prepare`) so complete-census cleanup never
/// retires the injected unrelated debt.
struct AckFinishHome {
    fixture: IdentityPipelineHome,
    observation_time: Option<&'static str>,
    cadence: IdentityPipelineCadence,
    support: PathBuf,
    device: LocalDeviceBinding,
    client: SnapshotApiClient,
    daemon: LocalDaemon,
    transport: crate::net_resilience::TransportCycleOutcome,
    _env: [EnvVarGuard; 3],
}

impl AckFinishHome {
    fn new(server: &AckScriptedServer) -> Self {
        crate::client_report::reset_for_test();
        let fixture = IdentityPipelineHome::new();
        let cadence = IdentityPipelineCadence::new();
        let support = fixture.base.join("ack-followup-support");
        let secrets = fixture.base.join("ack-followup-secrets");
        std::fs::create_dir_all(&support).unwrap();
        std::fs::create_dir_all(&secrets).unwrap();
        let env = [
            EnvVarGuard::set_path("OTTTO_LOCAL_PLATFORM_SUPPORT_DIR", &support),
            EnvVarGuard::set_path(OTTTO_SECRET_FALLBACK_DIR_ENV, &secrets),
            EnvVarGuard::set_str("OTTTO_API_BASE_URL", &server.url),
        ];
        let device = LocalDeviceBinding {
            device_id: "ack-followup-device".into(),
            machine_id: Some("otm_test".into()),
            sources: vec!["claude_code".into()],
        };
        FileDeviceStore::default().save(&device).unwrap();
        std::fs::write(
            secrets.join(OTTTO_RELAY_DEVICE_SECRET_ACCOUNT),
            "device-secret",
        )
        .unwrap();
        Self {
            fixture,
            observation_time: None,
            cadence,
            support,
            device,
            client: SnapshotApiClient::new(server.url.clone()),
            daemon: test_daemon("otm_test"),
            transport: crate::net_resilience::TransportCycleOutcome::default(),
            _env: env,
        }
    }

    fn collection() -> AgentStatusCollection {
        AgentStatusCollection {
            codex_status_counts: None,
            snapshots: vec![test_agent_status(SourceKind::ClaudeCode)],
            source_health_snapshot: test_agent_status(SourceKind::ClaudeCode),
            codex_scan_homes: Vec::new(),
            codex_home_bindings: Vec::new(),
            setup_snapshot_index: None,
        }
    }

    fn prepare(&mut self, cycle: &str) -> (SourcePreparation, ScanIndex, SourceScanResult) {
        let (preparation, index, mut scan) = self.prepare_raw();
        assert!(scan.census_complete, "{cycle}: the real scan is clean");
        assert_eq!(
            scan.snapshots.len(),
            1,
            "{cycle}: the never-committed transcript is read again"
        );
        // Existing debt fixtures deliberately leave census-dependent cleanup pending.
        scan.census_complete = false;
        (preparation, index, scan)
    }

    fn prepare_raw(&mut self) -> (SourcePreparation, ScanIndex, SourceScanResult) {
        self.cadence.next_due_cycle();
        let mut frame =
            crate::agent_status_refresh::with_test_collection(Self::collection(), || {
                prepare_sync_source(
                    &self.client,
                    &self.device,
                    "device-secret",
                    SnapshotSource::ClaudeCode,
                    "otm_test",
                    &self.fixture.home,
                    &self.support,
                    &self.daemon,
                    &mut self.transport,
                    self.daemon.snapshot_scan_account_witness().unwrap(),
                )
            })
            .unwrap()
            .expect("actual due source preparation");
        if let Some(at) = self.observation_time {
            frame.scan.as_mut().unwrap().set_oracle_collection_time(at);
            frame.scan_started_at = at.to_owned();
        }
        collect_preparation_with_rotation(frame)
    }

    fn finish(
        &mut self,
        preparation: SourcePreparation,
        index: ScanIndex,
        scan: SourceScanResult,
    ) -> Result<()> {
        crate::agent_status_refresh::with_test_collection(Self::collection(), || {
            finish_sync_source(
                preparation,
                index,
                scan,
                &self.device,
                "device-secret",
                "otm_test",
                &self.fixture.home,
                &self.support,
                &self.daemon,
            )
        })
    }
}

const SKILL_ID: &str = "0a1b2c3d-1111-4222-8333-444455556666";

/// A server with Readable labels on, and a home whose session uses one skill.
/// The transcript is written again with `end` after each line.
fn labelled_skill_home(tool: &str, input: serde_json::Value) -> (AckScriptedServer, AckFinishHome) {
    use base64::Engine as _;
    let server = AckScriptedServer::new();
    let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x42; 32]);
    let hint = serde_json::json!({
        "session_titles_enabled": true,
        "session_attribution_enabled": true,
        "session_attribution_labels_enabled": true,
        "session_attribution_hmac_key": key,
        "session_attribution_hmac_key_version":
            crate::session_attribution::SESSION_ATTRIBUTION_HMAC_KEY_VERSION,
    });
    *server.observer.lock().unwrap() = Some(AckBatchObserver {
        hint_fields: hint.as_object().unwrap().clone(),
        ..Default::default()
    });
    let home = AckFinishHome::new(&server);
    let content = serde_json::json!([
        {"type": "tool_use", "id": "toolu_1", "name": tool, "input": input},
        {"type": "tool_use", "id": "toolu_2", "name": "Read",
            "input": {"file_path": "/skills/pdf/SKILL.md"}},
    ]);
    rewrite_transcript(&home, "\n", |line, value| {
        if line == 2 {
            value["message"]["role"] = "assistant".into();
            value["message"]["content"] = content.clone();
        }
    });
    let path = home
        .fixture
        .home
        .join(".claude/projects/-synthetic-repo")
        .join(format!("{IDENTITY_PIPELINE_ROOT}.jsonl"));
    let results = serde_json::json!({"type":"user","sessionId":IDENTITY_PIPELINE_ROOT,
    "message":{"role":"user","content":[
        {"type":"tool_result","tool_use_id":"toolu_1","content":"Instructions"},
        {"type":"tool_result","tool_use_id":"toolu_2","content":"Instructions"}
    ]}});
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(path, format!("{text}{results}\n")).unwrap();
    (server, home)
}

fn rewrite_transcript(
    home: &AckFinishHome,
    end: &str,
    edit: impl Fn(usize, &mut serde_json::Value),
) {
    let project = home.fixture.home.join(".claude/projects/-synthetic-repo");
    let path = project.join(format!("{IDENTITY_PIPELINE_ROOT}.jsonl"));
    let text = std::fs::read_to_string(&path).unwrap();
    let lines = text.lines().enumerate().map(|(index, line)| {
        let mut value = serde_json::from_str(line).unwrap();
        edit(index, &mut value);
        format!("{value}{end}")
    });
    let text: String = lines.collect();
    std::fs::write(&path, text).unwrap();
}

/// One whole pass. Returns the one body it posted, after a second pass over
/// the same session, read in full again, posted none.
fn posted_once(server: &AckScriptedServer, home: &mut AckFinishHome) -> serde_json::Value {
    let (preparation, index, scan) = home.prepare("first");
    home.finish(preparation, index, scan).unwrap();
    assert_eq!(server.offered.lock().unwrap().len(), 1);
    let offered = read_again(server, home);
    assert_eq!(offered.len(), 1);
    offered[0].clone()
}

fn skill_labels(body: &serde_json::Value) -> Vec<Option<&str>> {
    let facts = body["attribution_facts"].as_array().unwrap().iter();
    facts
        .filter(|fact| fact["field"] == "skill_id")
        .map(|fact| fact.get("display_label").and_then(|label| label.as_str()))
        .collect()
}

/// A skill whose name holds an id goes up without a label, and still counts.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn an_invoked_skill_with_an_id_in_its_name_goes_up_without_a_label() {
    let input = serde_json::json!({"skill": format!("{SKILL_ID}:weekly-report")});
    let (server, mut home) = labelled_skill_home("Skill", input);
    let body = posted_once(&server, &mut home);
    assert!(!body.to_string().contains(SKILL_ID));
    assert_eq!(skill_labels(&body), [None, Some("pdf")]);
    assert_eq!(
        body["activity_summary"]["skills"],
        serde_json::json!(["pdf"])
    );
}

/// A skill folder named like an id is not in the session's list of skills,
/// and the session then does not say that it names every skill it saw.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn a_skill_folder_named_like_an_id_is_not_in_the_list_of_skills() {
    let input = serde_json::json!({"file_path": format!("/skills/{SKILL_ID}/SKILL.md")});
    let (server, mut home) = labelled_skill_home("Read", input);
    let body = posted_once(&server, &mut home);
    assert!(!body.to_string().contains(SKILL_ID));
    assert_eq!(skill_labels(&body), [None, Some("pdf")]);
    let summary = &body["activity_summary"];
    assert_eq!(summary["skills"], serde_json::json!(["pdf"]));
    assert_eq!(
        summary["capability_collection_version"],
        "agent_capability_usage:v1"
    );
}

/// Reads the session in full again and finishes the pass. Returns every body
/// posted so far; the index knows exactly the last one.
fn read_again(server: &AckScriptedServer, home: &mut AckFinishHome) -> Vec<serde_json::Value> {
    let project = home.fixture.home.join(".claude/projects/-synthetic-repo");
    let path = project.join(format!("{IDENTITY_PIPELINE_ROOT}.jsonl"));
    let text = std::fs::read_to_string(path).unwrap();
    let line = text.lines().next().unwrap();
    let spaces = line.len() - line.trim_end().len() + 1;
    rewrite_transcript(home, &format!("{:spaces$}\n", ""), |_, _| {});
    let (preparation, index, scan) = home.prepare_raw();
    assert_eq!(scan.snapshots.len(), 1, "the session is read again");
    let index_path = preparation.index_path.clone();
    home.finish(preparation, index, scan).unwrap();
    let offered = server.offered.lock().unwrap().clone();
    let last = offered.last().unwrap()["snapshot_fingerprint"].as_str();
    let saved = ScanIndex::load(&index_path).unwrap();
    let known = saved.accepted_snapshot_fingerprints_for_test().iter();
    assert_eq!(
        known.map(|name| Some(name.as_str())).collect::<Vec<_>>(),
        [last]
    );
    offered
}

/// Ordinary skill names go up as they are, and the session is sent once.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn a_session_with_ordinary_skill_names_is_not_sent_again() {
    let input = serde_json::json!({"skill": "weekly-report"});
    let (server, mut home) = labelled_skill_home("Skill", input);
    let (preparation, index, scan) = home.prepare("first");
    home.finish(preparation, index, scan).unwrap();
    assert_eq!(server.offered.lock().unwrap().len(), 1);
    for _ in 0..2 {
        let offered = read_again(&server, &mut home);
        assert_eq!(offered.len(), 1);
        assert_eq!(
            skill_labels(&offered[0]),
            [Some("weekly-report"), Some("pdf")]
        );
        let summary = &offered[0]["activity_summary"];
        assert_eq!(
            summary["skills"],
            serde_json::json!(["pdf", "weekly-report"])
        );
        assert_eq!(
            summary["capability_collection_version"],
            "agent_capability_usage:v2"
        );
    }
}

/// A full read sends a changed session once, with the same usage, and then no
/// more.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn a_changed_session_goes_up_once_at_the_next_full_read() {
    let input = serde_json::json!({"file_path": format!("/skills/{SKILL_ID}/SKILL.md")});
    let (server, mut home) = labelled_skill_home("Read", input);
    let (preparation, index, mut scan) = home.prepare("first");
    let item = &mut scan.snapshots[0];
    let facts = item.attribution_facts.iter_mut();
    let mut unnamed = facts.filter(|f| f.field == "skill_id" && f.display_label.is_none());
    let fact = unnamed.next().unwrap();
    fact.display_label = Some(SKILL_ID.into());
    fact.display_label_source = Some("skill_name".into());
    let summary = item.activity_summary.as_mut().unwrap();
    summary.skills.insert(0, SKILL_ID.into());
    summary.capability_collection_version = Some("agent_capability_usage:v2".into());
    home.finish(preparation, index, scan).unwrap();
    assert!(server.offered.lock().unwrap()[0]
        .to_string()
        .contains(SKILL_ID));

    for _ in 0..2 {
        let offered = read_again(&server, &mut home);
        assert_eq!(offered.len(), 2);
        assert!(!offered[1].to_string().contains(SKILL_ID));
        assert_eq!(skill_labels(&offered[1]), [None, Some("pdf")]);
        assert_eq!(
            offered[1]["source_session_id"],
            offered[0]["source_session_id"]
        );
        // Only the two components with skill names differ.
        let components = |body: &serde_json::Value| {
            let mut hashes = body["semantic_envelope"]["component_hashes"].clone();
            let hashes = hashes.as_object_mut().unwrap();
            assert!(hashes.remove("attribution").is_some());
            assert!(hashes.remove("activity_summary").is_some());
            assert!(!hashes.is_empty());
            hashes.clone()
        };
        assert_eq!(components(&offered[1]), components(&offered[0]));
        for key in [
            "usage_buckets",
            "request_count",
            "input_tokens",
            "output_tokens",
        ] {
            assert!(!offered[0][key].is_null(), "{key}");
            assert_eq!(offered[1][key], offered[0][key], "{key}");
        }
    }
}

/// [behaviour] The real finish posts one body with the chart count cleared
/// only when its wire form would cross the item cap.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn finish_trims_counted_request_positions_only_at_the_item_cap() {
    use crate::local_resource_diagnostics::{capture, source_finish};

    for at_item_cap in [false, true] {
        let server = AckScriptedServer::new();
        let mut home = AckFinishHome::new(&server);
        let (preparation, index, scan) = home.prepare("counted request positions");
        COUNTED_CAP_BODY.set(Some(at_item_cap));
        let (result, rows) = capture(|| {
            source_finish("claude_code", false, || {
                home.finish(preparation, index, scan)
            })
        });
        result.unwrap();
        let offered = server.offered.lock().unwrap();
        assert_eq!(offered.len(), 1, "exactly one body reached a POST");
        let sent_count = offered[0].get("context_request_count");
        if at_item_cap {
            assert!(sent_count.is_none());
            assert_eq!(
                serde_json::to_vec(&offered[0]).unwrap().len(),
                crate::snapshots::MAX_SNAPSHOT_ITEM_WIRE_BYTES
            );
        } else {
            assert_eq!(sent_count, offered[0].get("request_count"));
            assert!(sent_count.is_some());
        }
        let finish = rows
            .iter()
            .find(|row| row["stage"] == "source_finish")
            .unwrap();
        assert_eq!(
            finish["counts"]["pass"]["counted_positions_trimmed_items"].as_u64(),
            Some(u64::from(at_item_cap))
        );
    }
}

/// A whole pass over HTTP: no body carries the id a connector was logged by,
/// and a second pass over the same transcript, read in full again, posts none.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn a_finished_session_goes_up_without_a_connectors_id() {
    const ID: &str = "12345678-abcd-4234-8234-123456789abc";
    let server = AckScriptedServer::new();
    let mut home = AckFinishHome::new(&server);
    let transcript = home
        .fixture
        .home
        .join(".claude/projects/-synthetic-repo")
        .join(format!("{IDENTITY_PIPELINE_ROOT}.jsonl"));
    let logged = std::fs::read_to_string(&transcript).unwrap();
    let mut lines: Vec<serde_json::Value> = logged
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    lines[2]["message"]["role"] = "assistant".into();
    lines[2]["message"]["content"] = serde_json::json!([{"type": "tool_use", "id": "toolu_1",
        "name": format!("mcp__{ID}__search"), "input": {}}]);
    let write = |end: &str| {
        let text: String = lines.iter().map(|line| format!("{line}{end}")).collect();
        std::fs::write(&transcript, text).unwrap();
    };
    write("\n");
    let (preparation, index, scan) = home.prepare("first");
    let read = serde_json::to_string(&scan.snapshots[0].tool_usage).unwrap();
    assert!(read.contains(ID), "{read}");
    home.finish(preparation, index, scan).unwrap();
    {
        let offered = server.offered.lock().unwrap();
        assert_eq!(offered.len(), 1);
        assert!(!offered[0].to_string().contains(ID));
        assert_eq!(
            offered[0]["tool_usage"],
            serde_json::json!([{"name": "mcp__other-connectors__search", "count": 1}])
        );
    }
    write(" \n");
    let (preparation, index, scan) = home.prepare_raw();
    home.finish(preparation, index, scan).unwrap();
    assert_eq!(server.offered.lock().unwrap().len(), 1);
}

fn ack_followup_debt(entities: usize) -> Vec<String> {
    (0..entities)
        .map(|entity| format!("{entity:064x}"))
        .collect()
}

fn ack_followup_set_debt(preparation: &mut SourcePreparation, debt: &[String], present: bool) {
    let progress = &mut preparation.upload_progress;
    if present {
        for fp in debt {
            progress.record_body(fp, fp);
        }
    } else {
        let debt = debt.iter().collect::<BTreeSet<_>>();
        progress
            .accepted_body_witnesses
            .retain(|fp, _| !debt.contains(fp));
        progress
            .accepted_fingerprints
            .retain(|fp| !debt.contains(fp));
    }
    progress
        .save_fixture(&preparation.upload_progress_path)
        .unwrap();
}

/// Incomplete-census capacity stop, then a Disabled finish, then
/// another incomplete-census capacity stop. The Disabled exit resets the
/// consecutive count, so the second stop reports 1, not 2.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn ack_census_wait_count_resets_on_a_disabled_finish_between_capacity_stops() {
    let server = AckScriptedServer::new();
    let mut home = AckFinishHome::new(&server);
    let source = SnapshotSource::ClaudeCode;
    ack_retention::note_capacity_stop_census(source, false, true);
    let debt = ack_followup_debt(5000);
    for (cycle, (with_debt, expected)) in [(true, 1), (false, 0), (true, 1)].into_iter().enumerate()
    {
        let (mut preparation, index, scan) = home.prepare(&format!("cycle {cycle}"));
        ack_followup_set_debt(&mut preparation, &debt, with_debt);
        if !with_debt {
            server
                .script
                .lock()
                .unwrap()
                .push_back(AckScriptedPost::Disabled);
            // A paced first import the disabled batch must not leave behind.
            with_source_cadence(source, |cadence| {
                let now = crate::scan_clock::now();
                cadence.record_scan_success(now, 1);
                assert!(cadence.request_paced_scan(
                    now,
                    Duration::ZERO,
                    crate::adaptive_collector::ContinuationPacing {
                        min_gap: Duration::from_secs(30),
                        idle_per_work: 0,
                    },
                    true,
                ));
            });
        }
        let offered_before = server.offered.lock().unwrap().len();
        let result = home.finish(preparation, index, scan);
        if !with_debt {
            assert_eq!(
                with_source_cadence(source, |cadence| cadence.paced_first_import()),
                Some(false),
                "cycle {cycle}: a disabled batch drops the paced request"
            );
        }
        if with_debt {
            let error = result.unwrap_err();
            assert!(
                error
                    .downcast_ref::<ack_retention::AckSettlementRequired>()
                    .is_some(),
                "cycle {cycle}: actual capacity stop"
            );
            assert_eq!(server.offered.lock().unwrap().len(), offered_before);
        } else {
            result.unwrap_or_else(|error| {
                panic!("cycle {cycle}: the backend disabled upload: {error:#}")
            });
            assert_eq!(
                server.offered.lock().unwrap().len(),
                offered_before + 1,
                "the Disabled response came from an actual POST"
            );
            assert!(server.script.lock().unwrap().is_empty());
        }
        assert_eq!(
            ack_retention::incomplete_census_capacity_stops(source),
            expected,
            "cycle {cycle}"
        );
    }
    ack_retention::note_capacity_stop_census(source, false, true);
}

/// [money] Claude telemetry sweep on the real prepare/finish: a selected
/// save that fails after a completed upload, and a page whose upload is held
/// as a conflict (Deferred), never reach the sweep even with a complete
/// roster in place. An accepted page with a clean save reaches the sweep.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn telemetry_retention_follows_only_a_completed_upload_and_saved_index() {
    const UNREAD: &str = "6338a80a-f36e-4cbc-a5bb-50fc66430ba5";
    for arm in ["save_fails", "deferred", "completed"] {
        let server = AckScriptedServer::new();
        let mut home = AckFinishHome::new(&server);
        let stem = crate::claude_local_otel::telemetry_stem(UNREAD);
        let pair = ["claude-code-effort", "claude-code-trace-ownership"].map(|dir| {
            let path = home
                .support
                .join("local-otel")
                .join(dir)
                .join(format!("{stem}.jsonl"));
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let row = serde_json::json!({"session_id":UNREAD, "request_id":"g0",
                "observed_at":"2026-08-02T07:00:10Z"});
            std::fs::write(&path, row.to_string() + "\n").unwrap();
            path
        });
        let (preparation, index, scan) = home.prepare(arm);
        let index_path = preparation.index_path.clone();
        crate::snapshots::money_freshness::walk_ended_for_test(
            SnapshotSource::ClaudeCode,
            Some(BTreeSet::new()),
        );
        crate::snapshots::claude_telemetry_retention::take_runs_for_test();
        let competing_bytes = Arc::new(Mutex::new(None));
        match arm {
            "save_fails" => {
                // Advance after the request reaches the server. A race before
                // POST correctly trips the native side-effect guard earlier.
                *server.advance_before_ack.lock().unwrap() =
                    Some((index_path.clone(), competing_bytes.clone()));
            }
            "deferred" => server
                .script
                .lock()
                .unwrap()
                .push_back(AckScriptedPost::Conflict),
            _ => {}
        }
        let offered = server.offered.lock().unwrap().len();
        let result = home.finish(preparation, index, scan);
        assert_eq!(
            server.offered.lock().unwrap().len(),
            offered + 1,
            "{arm}: an actual upload"
        );
        let runs = crate::snapshots::claude_telemetry_retention::take_runs_for_test();
        match arm {
            "save_fails" => {
                assert!(result.is_err(), "{arm}");
                assert_eq!(
                    serde_json::to_vec(&ScanIndex::load(&index_path).unwrap()).unwrap(),
                    competing_bytes.lock().unwrap().take().unwrap(),
                    "{arm}: the selected save never committed"
                );
                assert_eq!(runs, 0, "{arm}");
            }
            "deferred" => assert_eq!(runs, 0, "{arm}: {result:?}"),
            _ => {
                result.unwrap_or_else(|error| panic!("{arm}: {error:#}"));
                assert_eq!(runs, 1, "{arm}: the completed page reaches the sweep");
            }
        }
        if arm != "completed" {
            assert!(
                pair.iter().all(|path| path.exists()),
                "{arm}: pairs survive"
            );
        }
    }
}

mod identity_503_tests {
    include!("../identity_503_tests.rs");
}
