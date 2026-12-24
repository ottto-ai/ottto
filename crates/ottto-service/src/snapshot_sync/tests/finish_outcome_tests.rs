// Every way a pass can end: the exits of `finish_sync_source`, driven through
// the real function after a real prepare, on the scripted (`AckScriptedServer`,
// `AckFinishHome`) and oracle (`OracleServer`, `OracleHome`) fixtures. Every
// transcript, credential and HTTP answer is synthetic and local.
//
// "Receipt" is the terminal status report. "Withdrawn" means the receipt
// carries no census manifest. An exit pinned elsewhere names its test and file.
//
//  1. A continuation preparation reaches finish. Writes nothing, sends
//     nothing, returns an error. Not pinned here: plain error propagation
//     before any upload.
//  2. The recovery guard cannot be built, or the entry checks fail (recovery
//     validation, destination authority, the Codex fenced census write).
//     Nothing sent; only the Codex fenced census may be written. Not pinned
//     here: plain error propagation before any upload.
//  3. Idle pass (nothing read, no walk started). Advisory maintenance only;
//     sends no receipt; records a success cadence with zero accepted; re-arms
//     the walk gate; Ok. Pinned by `idle_pass_emits_no_body` and
//     `clean_source_idles_without_a_receipt` (walk_gate_oracle_tests.rs). The
//     zero-accepted cadence is not pinned here: the cadence exposes no
//     reading that tells it from any other quiet success.
//  4. A local save before the upload fails (telemetry seed, identity load,
//     copy-derived invalidation, tracking confirmation, quarantine prune,
//     manifest window, cache-head debt, re-offer deadline, reprojected
//     refusal, held quarantine retry, telemetry-only binding). Earlier saves
//     stand; nothing sent; error. `claude_finish_publishes_copy_invalidation_before_upload`
//     pins the copy-derived invalidation save.
//  5. Recovery-only pass whose local checkpoint fails. Nothing sent; error.
//     Not pinned here, as row 6.
//  6. Recovery-only pass whose local checkpoint succeeds. Saves the index
//     locally, uploads nothing, sends nothing, returns
//     "state_v2_save_recovered_retry". Not pinned here: it needs a state-store
//     save hold set before finish, which no finish fixture builds today.
//  7. The cache-head probe fails with an error that is neither a capacity
//     stop nor an outage, or applying its results fails. Probe pages already
//     acknowledged stay saved; no receipt, no cadence; the raw error. Not
//     pinned here: it needs the negotiated cache contract and a malformed
//     probe answer, which only the re-offer pipeline drives.
//  8. Shed upload. Saves outage custody and the partial checkpoint; sends
//     `server_error`, withdrawn, counts from the partial index (or the
//     committed one if that save failed); notes the shed and defers the
//     source; Ok. `shed_and_disabled_receipts_withdraw_the_manifest` pins the
//     receipt, the deferral and the return, not the saves or the counts; the
//     next pass walks: `unsettled_upload_never_arms`
//     (walk_gate_oracle_tests.rs).
//  9. Shed upload whose receipt cannot be sent: error.
//     `receipt_send_failure_at_each_exit`.
// 10. Upload disabled by the backend. Skips the selected save and the
//     markers; sends Disabled with the server's reason, withdrawn; defers
//     nothing; Ok. `shed_and_disabled_receipts_withdraw_the_manifest` pins the
//     receipt, the missing deferral and the return.
// 11. Disabled upload whose receipt cannot be sent: error.
//     `receipt_send_failure_at_each_exit`.
// 12. Shed or failed upload whose ACK release after a good partial save
//     fails. Index saved; no receipt; error. Not pinned here: it needs a
//     ledger save that fails only after the partial index save.
// 13. Failed upload, local state failure during the page. No partial index
//     save; sends `scan_error`, withdrawn; error "local snapshot state
//     failed". `failed_upload_receipt_names_each_failure_class` pins the
//     receipt, the error and that no ACK is durable. The skipped partial
//     save is not pinned: the fixture's held ledger lock would stop that save
//     as well.
// 14. Failed upload, capacity stop (ACK settlement pending). Partial
//     checkpoint; keeps the census-wait count; sends `scan_error`; error
//     "local snapshot ACK settlement pending".
//     `failed_upload_receipt_names_each_failure_class` (not the checkpoint);
//     the count's reset:
//     `ack_census_wait_count_resets_on_a_disabled_finish_between_capacity_stops`
//     (permanent_finish_pipeline_tests.rs).
// 15. Failed upload, an acknowledgement that does not match the request.
//     Sends `server_error`; error "backend snapshot response was invalid".
//     `failed_upload_receipt_names_each_failure_class`.
// 16. Failed upload, local contract preflight. Sends
//     `backend_validation_error`. Not pinned here: it needs a body over the
//     identity item cap, a much larger fixture.
// 17. Failed upload, backend authorization rejected. Sends `auth_error`.
//     `failed_upload_receipt_names_each_failure_class`.
// 18. Failed upload, backend payload rejection that names no item. Sends
//     `backend_validation_error`.
//     `failed_upload_receipt_names_each_failure_class`.
// 19. Failed upload, anything else (a dropped connection, an outage). Saves
//     outage custody and the partial checkpoint; records the loss; sends
//     `network_error`; error "upload local snapshots".
//     `failed_upload_receipt_names_each_failure_class` pins the receipt, the
//     error and the partial checkpoint; custody, restart and replay:
//     `crash_windows_preserve_placement_and_durable_suppression`
//     (once_credit_oracle_tests.rs).
// 20. Failed upload whose receipt cannot be sent: the upload's own error
//     text, not the receipt's. `receipt_send_failure_at_each_exit`.
// 21. Staging the selected ACK retirement fails. Page saves only; no
//     receipt; error. Not pinned here: no fixture makes staging fail.
// 22. Authority lost or the Codex checkpoint invalid before the selected
//     save, or the selected save fails. Page saves only; no receipt; error.
//     `e2_real_caller_parity_at_tight_allowances`
//     (prior_index_lifetime_tests.rs), with a competing save; which of the
//     two checks fires is not pinned.
// 23. Failure right after the selected save. Index saved and manifest
//     published; no receipt; error.
//     `durable_ack_suppresses_replay_of_the_prior_index`
//     (once_credit_oracle_tests.rs), `hint_loss_failed_finish_walks_next`
//     (walk_gate_oracle_tests.rs).
// 24. The unverified-history marker clear fails. Index saved, success
//     cadence recorded; no receipt; error.
//     `failure_after_the_selected_save_leaves_the_rest_to_the_next_pass`,
//     with the failure injected just before the clear; the cadence is not
//     pinned.
// 25. The backfill completion write fails. As row 24, and the unverified
//     marker may already be cleared.
//     `failure_after_the_selected_save_leaves_the_rest_to_the_next_pass`,
//     with the failure injected just before the write.
// 26. Retiring the pass's progress fails. Index and both markers written; no
//     receipt; error.
//     `failure_after_the_selected_save_leaves_the_rest_to_the_next_pass`
//     (the markers are already written), `hint_loss_deleted_file_walks_next`
//     (walk_gate_oracle_tests.rs). That the ledger itself is left unretired
//     is not pinned: a reload adopts what the saved index already holds.
// 27. Disclosed refusal (a rejected page, or a permanent refusal retained on
//     a quiet pass). Everything saved; sends the refusal state, with the
//     manifest exactly when the census is complete; a failed send is
//     ignored; Ok. `permanent_finish_real_pipeline_preserves_refusal_and_status_failures`
//     (permanent_finish_pipeline_tests.rs).
// 28. Deferred page whose holds are all isolated. As row 27; Ok.
//     `markers_and_manifest_on_a_finished_pass` (manifest and markers),
//     `identity_503_paged_ack_terminal_and_successor_custody`
//     (identity_503_tests.rs).
// 29. Deferred page with a hold that is not isolated. As row 27, then the
//     error `snapshot_entity_deferred`.
//     `validation_and_witness_finish_still_defer`
//     (permanent_finish_pipeline_tests.rs; it checks only that it fails).
// 30. Success whose receipt cannot be sent. Everything saved; error; the
//     walk gate is not armed and the next pass walks.
//     `success_receipt_send_failure_fails_the_pass_and_leaves_the_walk_gate_unarmed`
//     pins the tried receipt, the error, the empty gate and the next walk.
// 31. Success. Writes the markers (the unverified marker cleared on a gated,
//     complete, settled Claude census; destination completion with this
//     pass's scan start after a successful backfill); sends Success with the
//     manifest exactly when the census is complete; arms the walk gate when
//     nothing is owed; Ok. `markers_and_manifest_on_a_finished_pass`; Pi
//     completion is relied on by `owner_return_preserves_all_source_carry`
//     (relogin_pipeline_tests.rs). The completion write does not branch by
//     source, so Codex has no row of its own.

use super::*;

const SCAN_START: &str = "2026-11-02T03:04:05Z";

fn receipt_count(server: &AckScriptedServer) -> usize {
    server.statuses.lock().unwrap().len()
}

fn last_receipt(server: &AckScriptedServer) -> Value {
    let statuses = server.statuses.lock().unwrap();
    statuses.last().cloned().expect("a terminal receipt")
}

fn saved_generation(index_path: &Path) -> u64 {
    ScanIndex::load(index_path).map_or(0, |index| index.generation)
}

/// The saved ledger, reloaded from disk as the next pass would.
fn reload_progress(
    home: &AckFinishHome,
    index_path: &Path,
    progress_path: &Path,
) -> SnapshotUploadProgress {
    SnapshotUploadProgress::load_for_index(
        &ScanIndex::load(index_path).unwrap(),
        index_path,
        progress_path,
        &snapshot_upload_destination_namespace(&home.device, "device-secret"),
        snapshot_quarantine_witness(SnapshotSource::ClaudeCode),
    )
    .unwrap()
}

/// The status endpoint refused the receipt itself (the fixtures answer 500).
fn is_receipt_send_failure(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<crate::snapshot_client::UploadFailureDiagnostics>()
        .is_some_and(|diagnostics| {
            diagnostics
                .safe_message()
                .contains("endpoint=snapshot_status")
        })
}

fn mark_history_unverified(home: &AckFinishHome) {
    crate::backfill::update_backfill_state(&home.support, |state| {
        state.prior_history_unverified = true;
    })
    .unwrap();
}

fn completion_written(home: &AckFinishHome) -> bool {
    crate::backfill::load_backfill_state(&home.support).destination_completed(
        SnapshotSource::ClaudeCode.api_slug(),
        &snapshot_upload_destination_namespace(&home.device, "device-secret"),
    )
}

fn reset_shed_state(source: SnapshotSource) {
    crate::snapshot_sync::retry::clear_source_upload_deadlines_for_test();
    crate::snapshot_sync::retry::clear_shed_streak(source);
}

/// Shed and disabled passes fail when their receipt cannot be sent. A failed
/// upload returns its own error whatever the receipt does. The disclosed
/// refusal is pinned by `PermanentStatusFailure`, the success exit below.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
#[serial(source_upload_deadlines)]
fn receipt_send_failure_at_each_exit() {
    let source = SnapshotSource::ClaudeCode;
    for (post, propagated) in [
        (AckScriptedPost::Shed, true),
        (AckScriptedPost::Disabled, true),
        (AckScriptedPost::Drop, false),
    ] {
        reset_shed_state(source);
        let server = AckScriptedServer::new();
        let mut home = AckFinishHome::new(&server);
        let (preparation, index, scan) = home.prepare(&format!("{post:?}"));
        server.script.lock().unwrap().push_back(post);
        server
            .status_fails
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let error = home.finish(preparation, index, scan).unwrap_err();
        assert_eq!(server.offered.lock().unwrap().len(), 1, "{post:?}");
        assert_eq!(receipt_count(&server), 1, "{post:?}: the receipt was tried");
        let tried = last_receipt(&server);
        match post {
            AckScriptedPost::Shed => assert_eq!(tried["last_error_code"], "server_error"),
            AckScriptedPost::Disabled => assert_eq!(tried["enabled"], false),
            _ => assert_eq!(tried["last_error_code"], "network_error"),
        }
        if propagated {
            assert!(is_receipt_send_failure(&error), "{post:?}: {error:#}");
        } else {
            assert_eq!(error.to_string(), "upload local snapshots", "{error:#}");
        }
    }
    reset_shed_state(source);
}

/// [regress] A pause during the gzip POST leaves the batch owed until Resume.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn pause_before_plain_resend_keeps_batch_owed() {
    // Keep the process-wide gzip refusal inside this test's child.
    if !crate::test_isolation::run_here() {
        return;
    }
    let source = SnapshotSource::ClaudeCode;
    let server = AckScriptedServer::new();
    let mut home = AckFinishHome::new(&server);
    let receipts = crate::test_scratch::ScratchDir::canonical("pause-receipts");
    home.client = home.client.clone().with_receipt_state_dir(receipts.to_path_buf());
    let support = home.support.clone();
    *server.observer.lock().unwrap() = Some(AckBatchObserver {
        before_ack: Some(Box::new(move || {
            crate::snapshot_sync::disable_snapshot_source(&support, source).unwrap();
        })),
        ..Default::default()
    });
    server
        .script
        .lock()
        .unwrap()
        .push_back(AckScriptedPost::RefuseEncoding);
    let encodings = || server.observer.lock().unwrap().as_ref().unwrap().gzip.clone();
    let (prep, index, scan) = home.prepare_raw();
    let index_path = prep.index_path.clone();
    let progress_path = prep.upload_progress_path.clone();
    let error = home.finish(prep, index, scan).unwrap_err();
    assert_eq!(encodings(), [true], "only the refused gzip POST");
    assert!(error.downcast_ref::<SnapshotLocalStateRejected>().is_some());
    assert!(!crate::snapshot_client::snapshot_upload_gzip_enabled());
    assert!(crate::upload_receipts::private_rows_for_test(&receipts).is_empty());
    let fingerprint = server.offered.lock().unwrap()[0]["snapshot_fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(reload_progress(&home, &index_path, &progress_path)
        .accepted_fingerprints
        .is_empty());
    assert!(!ScanIndex::load(&index_path)
        .unwrap()
        .accepted_snapshot_fingerprint_recorded(&fingerprint));

    crate::snapshot_sync::reconnect_snapshot_source(&home.support, source).unwrap();
    crate::snapshot_sync::resume_reconnected_sources(&home.support);
    let (prep, index, scan) = home.prepare_raw();
    home.finish(prep, index, scan).unwrap();
    assert_eq!(encodings(), [true, false], "one plain POST after Resume");
    assert_eq!(
        server.offered.lock().unwrap()[1]["snapshot_fingerprint"],
        fingerprint
    );
    assert!(ScanIndex::load(&index_path)
        .unwrap()
        .accepted_snapshot_fingerprint_recorded(&fingerprint));
    assert_eq!(
        crate::upload_receipts::private_rows_for_test(&receipts).len(),
        1
    );

    let (prep, index, scan) = home.prepare_raw();
    home.finish(prep, index, scan).unwrap();
    assert_eq!(encodings(), [true, false], "the ACK settled the batch");
}

/// [behaviour] An enabled source retries a refused gzip batch once with identical JSON.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn enabled_source_retries_refused_gzip_batch_in_plain() {
    if !crate::test_isolation::run_here() {
        return;
    }
    let server = AckScriptedServer::new();
    let mut home = AckFinishHome::new(&server);
    *server.observer.lock().unwrap() = Some(AckBatchObserver::default());
    server
        .script
        .lock()
        .unwrap()
        .push_back(AckScriptedPost::RefuseEncoding);
    let (prep, index, scan) = home.prepare_raw();
    home.finish(prep, index, scan).unwrap();
    let observed = server.observer.lock().unwrap().take().unwrap();
    assert_eq!(observed.gzip, [true, false]);
    assert_eq!(observed.requests[0], observed.requests[1]);
}

/// [behaviour] A 400 to a gzip batch is not an encoding refusal: one POST, gzip
/// stays on, and the batch stays owed until a later pass is acknowledged.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn bad_request_keeps_gzip_batch_owed_for_a_later_pass() {
    // A regression would turn gzip off for the process; keep it in this child.
    if !crate::test_isolation::run_here() {
        return;
    }
    let server = AckScriptedServer::new();
    let mut home = AckFinishHome::new(&server);
    *server.observer.lock().unwrap() = Some(AckBatchObserver::default());
    server
        .script
        .lock()
        .unwrap()
        .push_back(AckScriptedPost::BadRequest);
    let encodings = || server.observer.lock().unwrap().as_ref().unwrap().gzip.clone();
    let offered = |post: usize| {
        server.offered.lock().unwrap()[post]["snapshot_fingerprint"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let (prep, index, scan) = home.prepare_raw();
    let index_path = prep.index_path.clone();
    let progress_path = prep.upload_progress_path.clone();
    home.finish(prep, index, scan).unwrap_err();
    assert_eq!(encodings(), [true], "no plain resend in the same pass");
    assert!(crate::snapshot_client::snapshot_upload_gzip_enabled());
    let fingerprint = offered(0);
    let progress = reload_progress(&home, &index_path, &progress_path);
    assert!(progress.accepted_fingerprints.is_empty());
    assert!(progress.quarantined_fingerprints.is_empty());
    assert!(!ScanIndex::load(&index_path)
        .unwrap()
        .accepted_snapshot_fingerprint_recorded(&fingerprint));

    let (prep, index, scan) = home.prepare_raw();
    home.finish(prep, index, scan).unwrap();
    assert_eq!(encodings(), [true, true], "the next pass sends gzip again");
    assert_eq!(offered(1), fingerprint);
    assert!(ScanIndex::load(&index_path)
        .unwrap()
        .accepted_snapshot_fingerprint_recorded(&fingerprint));

    let (prep, index, scan) = home.prepare_raw();
    home.finish(prep, index, scan).unwrap();
    assert_eq!(encodings(), [true, true], "the ACK settled the batch");
}

#[derive(Clone, Copy, Debug)]
enum Fault {
    Post(AckScriptedPost),
    /// Another owner holds the progress ledger's lock during the POST, so the
    /// page's own save of its ACK fails.
    LocalState,
    /// Retained ACK debt over the admission capacity: no page is sent.
    CapacityStop,
}

/// Six failure classes through the failed-upload exit: the receipt's code and
/// message, the returned error's context and that no ACK is durable. The pass
/// after each reports again with another code; what it serves is not pinned.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn failed_upload_receipt_names_each_failure_class() {
    use crate::snapshot_sync::ack_retention;
    let source = SnapshotSource::ClaudeCode;
    ack_retention::note_capacity_stop_census(source, false, true);
    let debt = ack_followup_debt(5000);
    for (fault, code, message, context) in [
        (
            Fault::Post(AckScriptedPost::Drop),
            "network_error",
            "local snapshot upload failed",
            "upload local snapshots",
        ),
        (
            Fault::Post(AckScriptedPost::Unauthorized),
            "auth_error",
            "backend rejected snapshot batch authorization",
            "backend rejected snapshot batch authorization",
        ),
        (
            Fault::Post(AckScriptedPost::UnnamedRejection),
            "backend_validation_error",
            "backend rejected snapshot batch payload validation",
            "backend rejected snapshot batch payload validation",
        ),
        (
            Fault::Post(AckScriptedPost::ForeignAck),
            "server_error",
            "backend snapshot response did not match the request",
            "backend snapshot response was invalid",
        ),
        (
            Fault::LocalState,
            "scan_error",
            "local snapshot checkpoint or destination state failed",
            "local snapshot state failed",
        ),
        (
            Fault::CapacityStop,
            "scan_error",
            "local snapshot ACK settlement pending",
            "local snapshot ACK settlement pending",
        ),
    ] {
        let server = AckScriptedServer::new();
        let mut home = AckFinishHome::new(&server);
        let (mut preparation, index, scan) = home.prepare(&format!("{fault:?}"));
        let index_path = preparation.index_path.clone();
        let progress_path = preparation.upload_progress_path.clone();
        match fault {
            Fault::Post(post) => server.script.lock().unwrap().push_back(post),
            Fault::LocalState => {
                *server.lock_progress_on_post.lock().unwrap() = Some(progress_path.clone());
            }
            Fault::CapacityStop => ack_followup_set_debt(&mut preparation, &debt, true),
        }
        let generation = saved_generation(&index_path);
        let error = home.finish(preparation, index, scan).unwrap_err();
        drop(server.held_progress_lock.lock().unwrap().take());
        assert_eq!(error.to_string(), context, "{fault:?}: {error:#}");
        assert_eq!(receipt_count(&server), 1, "{fault:?}");
        let sent = last_receipt(&server);
        assert_eq!(sent["last_error_code"], code, "{fault:?}");
        assert_eq!(sent["last_error_message"], message, "{fault:?}");
        assert_eq!(sent["enabled"], true, "{fault:?}");
        assert_eq!(sent["consecutive_failures"], 1, "{fault:?}");
        assert!(sent.get("manifest").is_none(), "{fault:?}: withdrawn");
        let offered = server.offered.lock().unwrap().clone();
        if let Fault::CapacityStop = fault {
            assert!(error
                .downcast_ref::<ack_retention::AckSettlementRequired>()
                .is_some());
            assert!(offered.is_empty(), "a capacity stop sends no page");
            assert_eq!(ack_retention::incomplete_census_capacity_stops(source), 1);
        } else {
            assert_eq!(offered.len(), 1, "{fault:?}: one real POST");
            let fingerprint = offered[0]["snapshot_fingerprint"].as_str().unwrap();
            let progress = reload_progress(&home, &index_path, &progress_path);
            assert!(
                !progress.accepted_fingerprints.contains(fingerprint),
                "{fault:?}: no ACK is durable"
            );
        }
        if let Fault::Post(AckScriptedPost::Drop) = fault {
            assert!(
                saved_generation(&index_path) > generation,
                "the outage's partial checkpoint commits the read"
            );
        }
        let (mut preparation, index, scan) = home.prepare_raw();
        if let Fault::CapacityStop = fault {
            ack_followup_set_debt(&mut preparation, &debt, false);
        }
        home.finish(preparation, index, scan)
            .unwrap_or_else(|error| panic!("{fault:?}: the next pass: {error:#}"));
        assert_eq!(receipt_count(&server), 2, "{fault:?}");
        assert_ne!(last_receipt(&server)["last_error_code"], code, "{fault:?}");
    }
    ack_retention::note_capacity_stop_census(source, false, true);
}

/// Shed and disabled receipts carry no manifest even after a complete census,
/// and both passes return Ok. Only the shed defers the source.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
#[serial(source_upload_deadlines)]
fn shed_and_disabled_receipts_withdraw_the_manifest() {
    let source = SnapshotSource::ClaudeCode;
    for post in [AckScriptedPost::Shed, AckScriptedPost::Disabled] {
        reset_shed_state(source);
        let server = AckScriptedServer::new();
        let mut home = AckFinishHome::new(&server);
        let (preparation, index, scan) = home.prepare_raw();
        assert!(
            scan.census_complete,
            "{post:?}: a manifest would be publishable"
        );
        server.script.lock().unwrap().push_back(post);
        home.finish(preparation, index, scan)
            .unwrap_or_else(|error| panic!("{post:?}: {error:#}"));
        assert_eq!(receipt_count(&server), 1, "{post:?}");
        let sent = last_receipt(&server);
        assert!(sent.get("manifest").is_none(), "{post:?}: {sent}");
        let backoff = crate::snapshot_sync::retry::source_upload_backoff_remaining(source);
        let streak = crate::snapshot_sync::retry::source_shed_streaks()
            .lock()
            .unwrap()
            .get(source.api_slug())
            .copied();
        if let AckScriptedPost::Shed = post {
            assert_eq!(sent["enabled"], true);
            assert_eq!(sent["last_error_code"], "server_error");
            assert_eq!(
                sent["last_error_message"],
                "backend shed the snapshot upload; honouring backoff"
            );
            assert!(
                backoff.is_some_and(|left| left > Duration::from_secs(50)),
                "the server's Retry-After is honoured: {backoff:?}"
            );
            assert_eq!(streak, Some(1));
        } else {
            assert_eq!(sent["enabled"], false);
            assert_eq!(sent["disabled_reason"], "synthetic_disabled");
            assert_eq!(sent.get("last_error_code"), Some(&Value::Null));
            assert_eq!(backoff, None);
            assert_eq!(streak, None);
        }
    }
    reset_shed_state(source);
}

/// The three failure points after the selected save. Each leaves the index
/// saved, sends no receipt, and leaves what follows it to the next pass. The
/// `unverified_marker` and `backfill_completion` points fire before their
/// markers' conditions are checked, so these rows pin only where each failure
/// falls in the order; `markers_and_manifest_on_a_finished_pass` pins the
/// conditions.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn failure_after_the_selected_save_leaves_the_rest_to_the_next_pass() {
    for (stage, gated, completion_at_failure) in [
        ("unverified_marker", true, false),
        ("backfill_completion", false, false),
        ("finish_cycle", false, true),
    ] {
        let server = AckScriptedServer::new();
        let mut home = AckFinishHome::new(&server);
        if gated {
            mark_history_unverified(&home);
        }
        let (preparation, index, scan) = home.prepare_raw();
        assert!(scan.census_complete, "{stage}");
        let index_path = preparation.index_path.clone();
        let generation = saved_generation(&index_path);
        let failure = SaveFailure::at(stage);
        let error = home.finish(preparation, index, scan).unwrap_err();
        drop(failure);
        assert_eq!(
            error.to_string(),
            format!("synthetic post-index-save failure: {stage}")
        );
        assert!(saved_generation(&index_path) > generation, "{stage}: saved");
        assert_eq!(receipt_count(&server), 0, "{stage}: no receipt");
        let state = crate::backfill::load_backfill_state(&home.support);
        assert_eq!(state.prior_history_unverified, gated, "{stage}");
        assert_eq!(completion_written(&home), completion_at_failure, "{stage}");
        if !gated {
            let offered = server.offered.lock().unwrap().clone();
            let fingerprint = offered[0]["snapshot_fingerprint"].as_str().unwrap();
            assert!(ScanIndex::load(&index_path)
                .unwrap()
                .accepted_snapshot_fingerprint_recorded(fingerprint));
        }
        let (preparation, index, scan) = home.prepare_raw();
        home.finish(preparation, index, scan)
            .unwrap_or_else(|error| panic!("{stage}: the next pass: {error:#}"));
        assert_eq!(receipt_count(&server), 1, "{stage}");
        if !gated {
            let sent = last_receipt(&server);
            assert_eq!(sent.get("last_error_code"), Some(&Value::Null), "{stage}");
        }
        let state = crate::backfill::load_backfill_state(&home.support);
        assert!(
            !state.prior_history_unverified,
            "{stage}: cleared next pass"
        );
        // A gated destination owes no bootstrap, so it records no completion.
        assert_eq!(completion_written(&home), !gated, "{stage}");
    }
}

/// The two markers and the manifest on passes that reach the end. The scan
/// start is set apart from the census window end, which the receipt binds,
/// so the completion timestamp cannot be confused with it.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn markers_and_manifest_on_a_finished_pass() {
    use AckScriptedPost::{Accept, Conflict};
    // (row, gated, census complete, answer, marker still set, completion)
    for (row, gated, complete, post, unverified_after, completion) in [
        ("settled walk", false, true, Accept, false, true),
        ("gated history", true, true, Accept, false, false),
        ("gated, census incomplete", true, false, Accept, true, false),
        ("census incomplete", false, false, Accept, false, false),
        ("held conflict", false, true, Conflict, false, false),
        (
            "conflict, census incomplete",
            false,
            false,
            Conflict,
            false,
            false,
        ),
    ] {
        let server = AckScriptedServer::new();
        let mut home = AckFinishHome::new(&server);
        if gated {
            mark_history_unverified(&home);
        }
        let (mut preparation, index, mut scan) = home.prepare_raw();
        assert!(scan.census_complete, "{row}: the real scan is clean");
        scan.census_complete = complete;
        preparation.scan_started_at = SCAN_START.into();
        server.script.lock().unwrap().push_back(post);
        home.finish(preparation, index, scan)
            .unwrap_or_else(|error| panic!("{row}: {error:#}"));
        assert_eq!(receipt_count(&server), 1, "{row}");
        let sent = last_receipt(&server);
        assert_eq!(sent.get("manifest").is_some(), complete, "{row}: {sent}");
        let code = sent["last_error_code"].as_str();
        match (post, gated, complete) {
            (Conflict, ..) => assert_eq!(code, Some("server_error"), "{row}: {sent}"),
            (_, false, true) => assert_eq!(code, None, "{row}: {sent}"),
            (_, false, false) => assert!(
                code.is_some_and(|code| code.starts_with("census_")),
                "{row}: an incomplete census is reported as one: {sent}"
            ),
            // A gated destination's own census status is not pinned here.
            (_, true, _) => assert_ne!(code, Some("server_error"), "{row}: {sent}"),
        }
        assert_ne!(sent["last_scan_started_at"], SCAN_START, "{row}");
        let state = crate::backfill::load_backfill_state(&home.support);
        assert_eq!(state.prior_history_unverified, unverified_after, "{row}");
        assert_eq!(completion_written(&home), completion, "{row}");
        assert_eq!(
            state.last_completed_at.as_deref(),
            completion.then_some(SCAN_START),
            "{row}: this pass's scan start"
        );
    }
}

/// The success receipt is the last step before the walk gate arms. When it
/// cannot be sent the pass fails with everything before it saved, the gate
/// stays unarmed, and the next pass walks.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn success_receipt_send_failure_fails_the_pass_and_leaves_the_walk_gate_unarmed() {
    use crate::snapshot_watcher::{simulate_transcript_events, with_simulated_watch};
    use crate::snapshots::walk_idle;
    assert!(
        crate::heap_layout_bound::layout_supported(),
        "this row needs the supported scan layout; it must not pass unrun"
    );
    let recording = Recording::start();
    let source = SnapshotSource::ClaudeCode;
    let server = OracleServer::new(source, recording.handle());
    let mut home = OracleHome::new(source, &server);
    home.row = "finish_success_receipt";
    let watched = source.default_roots(&home.fixture.home);
    let scan_statuses = |server: &OracleServer| {
        let statuses = server.statuses.lock().unwrap();
        statuses
            .iter()
            .filter(|status| status["report_kind"] == "scan_status")
            .cloned()
            .collect::<Vec<_>>()
    };
    with_simulated_watch(&watched, || {
        walk_idle::restart_for_test();
        // Control: clean passes settle the walk and arm the gate.
        let armed = (0..4).any(|_| {
            let cycle = home.cycle(&server, &recording);
            assert!(cycle.finish.is_ok(), "{:?}", cycle.finish);
            walk_idle::armed_for_test(source).is_some()
        });
        assert!(armed, "control: a clean walk arms the gate");
        let line = json!({"timestamp":"2026-11-01T07:03:00Z","type":"assistant",
            "sessionId":IDENTITY_PIPELINE_ROOT,"requestId":"req_3","message":{"id":"m3",
            "model":"claude-haiku-4-5","usage":{"input_tokens":5,"output_tokens":1}}});
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(home.transcript())
            .unwrap();
        writeln!(file, "{line}").unwrap();
        drop(file);
        simulate_transcript_events(source, &watched, &[home.transcript()]);
        walk_idle::age_for_test(source, 1800);
        let receipts = scan_statuses(&server).len();
        server
            .status_fails
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let failed = home.cycle(&server, &recording);
        server
            .status_fails
            .store(false, std::sync::atomic::Ordering::Relaxed);
        assert!(
            !failed.acknowledged.concat().is_empty(),
            "the change is ACKed"
        );
        let statuses = scan_statuses(&server);
        assert_eq!(statuses.len(), receipts + 1, "the receipt was tried");
        let tried = statuses.last().unwrap();
        assert_eq!(tried.get("last_error_code"), Some(&Value::Null), "{tried}");
        assert!(tried.get("manifest").is_some(), "complete census: {tried}");
        let error = failed.finish.unwrap_err();
        assert!(is_receipt_send_failure(&error), "{error:#}");
        assert_eq!(walk_idle::armed_for_test(source), None, "never armed");
        walk_idle::age_for_test(source, 1800);
        let next = home.cycle(&server, &recording);
        assert!(next.finish.is_ok(), "{:?}", next.finish);
        assert_eq!(next.gate["census_complete"], true, "walks: {}", next.gate);
        assert_eq!(scan_statuses(&server).len(), receipts + 2, "and reports");
    });
}

pub(super) fn exact_ack(item: &Value) -> Value {
    let exclusive = item["usage_accounting_contract"] == "session_exclusive_reported_usage:v1";
    let version = item
        .get("session_account_evidence")
        .is_some()
        .then_some(if exclusive { 8u64 } else { 7u64 });
    json!({"source_session_id":item["source_session_id"],
        "snapshot_fingerprint":item["snapshot_fingerprint"],"occurrence_count":1,
        "body_witness_version":version,
        "body_witness_digest":version.map(|_| finish_wire_body_witness(item))})
}

use transition::line_restart;

fn captured_offer(
    cycle: &Cycle,
    source: SnapshotSource,
    server: &OracleServer,
) -> (transition::RouteResult, Value) {
    assert!(cycle.finish.is_ok(), "{:?}", cycle.finish);
    assert_eq!(cycle.dropped_usage, 0);
    assert_eq!(cycle.gate["ownership_incomplete_file_count"], 0);
    assert_eq!(cycle.batches.len(), 1);
    assert_eq!(cycle.finalized.len(), 1);
    assert_durable(cycle);
    let mut route = emitted_route(cycle, source, server);
    if source == SnapshotSource::Codex {
        route.codex_evidence = transition::codex_evidence_of_items(&cycle.index, &cycle.finalized);
    }
    // Keep the original physical fingerprint in this same-file comparison.
    let [batch] = cycle.acknowledged.as_slice() else {
        panic!("one credited batch")
    };
    let [item] = batch.as_slice() else {
        panic!("one credited offer")
    };
    let session = item["source_session_id"].as_str().unwrap();
    let accepted = route.accepted.get_mut(session).unwrap();
    accepted
        .body
        .clone_from(&server.placement.lock().unwrap()[session]);
    let refs = std::mem::take(server.ack_refs.lock().unwrap().as_mut().unwrap());
    let [reference]: [Value; 1] = refs.try_into().expect("one actual ACK reference");
    (route, reference)
}

/// What an earlier cycle could settle, kept as owned values so the cycle and
/// its index handle are dropped before a cold close. Settling needs the
/// fingerprint in the ledger or among the index's file members.
struct Settles {
    fingerprint: String,
    known: std::collections::BTreeSet<String>,
}

impl Settles {
    fn of(cycle: Cycle) -> Self {
        let known = cycle
            .progress
            .accepted_body_witnesses
            .keys()
            .cloned()
            .chain(
                cycle
                    .index
                    .file_snapshot_fingerprints
                    .values()
                    .flat_map(|members| members.iter().cloned()),
            )
            .collect();
        Self {
            fingerprint: cycle.finalized[0].snapshot_fingerprint.clone(),
            known,
        }
    }

    fn misses(&self, body: &transition::Accepted) -> bool {
        !self
            .known
            .contains(body.body["snapshot_fingerprint"].as_str().unwrap())
    }
}

fn settled(cycle: &Cycle, body: &transition::Accepted) -> bool {
    let fingerprint = body.body["snapshot_fingerprint"].as_str().unwrap();
    let pair = BTreeMap::from([(fingerprint.to_owned(), body.witness.clone())]);
    cycle.progress.accepted_body_witnesses.get(fingerprint) == Some(&body.witness)
        || cycle
            .index
            .adopted_upload_progress_acks(&pair)
            .contains(fingerprint)
}

/// [money] Re-registering a home under another id between scan and
/// finish withholds the stale label without refusing the ordinary offer.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn replaced_folder_id_still_posts_and_settles() {
    let server = AckScriptedServer::new();
    *server.observer.lock().unwrap() = Some(AckBatchObserver {
        hint_fields: json!({"config_root_sources":["claude_code"]})
            .as_object()
            .unwrap()
            .clone(),
        ..Default::default()
    });
    let mut home = AckFinishHome::new(&server);
    let store = ottto_core::FileClaudeConfigSlotSettingsStore::default();
    assert!(store.path().starts_with(&home.support));
    let dir = home.fixture.home.join("slot");
    let projects = dir.join("projects");
    std::fs::create_dir_all(&projects).unwrap();
    std::fs::rename(
        home.fixture.home.join(".claude/projects/-synthetic-repo"),
        projects.join("-synthetic-repo"),
    )
    .unwrap();
    let register = || {
        store
            .register_path(1, dir.to_string_lossy().into_owned())
            .unwrap()
            .external_slots[0]
            .slot_id
            .clone()
    };
    let first = register();
    let (prep, index, scan) = home.prepare_raw();
    assert_eq!(scan.snapshots.len(), 1);
    assert_eq!(scan.folders.id(&scan.snapshots[0]), Some(first.as_str()));
    store.remove(1, &first).unwrap();
    assert_ne!(register(), first);
    home.finish(prep, index, scan).unwrap();
    let offered = server.offered.lock().unwrap();
    assert_eq!(offered.len(), 1);
    assert!(offered[0].get("config_root_id").is_none());
}

fn folder_offer(
    cycle: &mut Cycle,
    source: SnapshotSource,
    server: &OracleServer,
    tagged: bool,
) -> (transition::RouteResult, Value) {
    if tagged {
        line_restart::take_default_folder(&mut cycle.batches[0]);
    }
    let (mut route, reference) = captured_offer(cycle, source, server);
    if tagged {
        let body = &mut route.accepted.get_mut(line_restart::SESSION).unwrap().body;
        assert_eq!(
            body.as_object_mut().unwrap().remove("config_root_id"),
            Some(json!("default"))
        );
    }
    (route, reference)
}

fn finish_append(
    home: &mut OracleHome,
    server: &OracleServer,
    recording: &Recording,
    prior: &Settles,
    tagged: bool,
) -> transition::RouteResult {
    let mut grown = if tagged {
        server
            .script
            .lock()
            .unwrap()
            .push_back(vec![Answer::Transient]);
        let (mut retry, waits) =
            crate::snapshot_sync::retry::with_inplace_retry_test_clock(None, || {
                home.cycle(server, recording)
            });
        assert_eq!(waits.len(), 1);
        assert_eq!(retry.batches.len(), 2);
        assert_eq!(retry.batches[0], retry.batches[1]);
        retry.batches.pop();
        retry
    } else {
        home.cycle(server, recording)
    };
    let (route, reference) = folder_offer(&mut grown, home.source, server, tagged);
    line_restart::assert_offer(&route, &reference, true);
    let body = &route.accepted[line_restart::SESSION];
    assert_ne!(body.body["snapshot_fingerprint"], prior.fingerprint);
    assert!(
        prior.misses(body),
        "the saved prefix ACK leaves the append owed"
    );
    assert!(settled(&grown, body));
    let placed = server.placement.lock().unwrap().clone();
    drop(grown);
    server
        .hint_extra
        .lock()
        .unwrap()
        .remove("config_root_sources");
    home.restart();
    let quiet = home.cycle(server, recording);
    assert!(quiet.finish.is_ok(), "{:?}", quiet.finish);
    assert!(quiet.finalized.is_empty());
    assert!(quiet.acknowledged.is_empty());
    assert!(settled(&quiet, body));
    assert_eq!(*server.placement.lock().unwrap(), placed);
    let mut quiet_route = emitted_route(&quiet, home.source, server);
    quiet_route.mode = transition::Mode::Restart;
    transition::money_oracle::assert_quiet_restart_with_anchor_window(
        &quiet_route,
        quiet.quiet_anchor_window,
    );
    // A cold reopen may re-read a header, but it never posts again.
    drop(quiet);
    home.cold_restart();
    let cold = home.cycle(server, recording);
    assert!(cold.finish.is_ok(), "{:?}", cold.finish);
    assert!(cold.batches.is_empty(), "a cold reopen re-posts nothing");
    assert!(cold.finalized.is_empty());
    assert!(cold.acknowledged.is_empty());
    assert!(settled(&cold, body));
    assert_eq!(*server.placement.lock().unwrap(), placed);
    assert_eq!(cold.consumed, 0, "cold reload reads no parser bytes");
    drop(cold);
    route
}

impl line_restart::Transcript {
    pub(crate) fn assert_restart(self) {
        self.check_restart(false);
    }

    pub(crate) fn check_restart(self, compare_folders: bool) {
        let Self {
            source,
            prefix,
            suffix,
        } = self;
        let recording = Recording::start();
        let server = OracleServer::new(source, recording.handle());
        *server.ack_refs.lock().unwrap() = Some(Vec::new());
        let mut home = OracleHome::new(source, &server);
        let path = if source == SnapshotSource::Codex {
            home.transcript()
                .with_file_name(format!("rollout-{}.jsonl", line_restart::SESSION))
        } else {
            home.transcript()
        };
        if source == SnapshotSource::ClaudeCode {
            // Both projections own the responses after this file birth at 06:00 UTC.
            home.births
                .insert(index_key(&path), (NOW - 14400) * 1_000_000_000);
        }
        write_rows_at(&path, &prefix);
        let prior = home.cycle(&server, &recording);
        let (continued_a, reference) = captured_offer(&prior, source, &server);
        line_restart::assert_offer(&continued_a, &reference, false);
        let prior = Settles::of(prior);
        home.cold_restart();

        // Simulate an upgrade from a pass that knew nothing about labels.
        let enable = |server: &OracleServer| {
            if compare_folders {
                server
                    .hint_extra
                    .lock()
                    .unwrap()
                    .insert("config_root_sources".into(), json!([source.api_slug()]));
            }
        };
        enable(&server);
        // Independent destination ledgers read the same physical object. Both
        // commit the prefix before the single append that both readers observe.
        // The control then forgets its graph and continuation, keeping its
        // ledger, so it reads prefix and append with one Full.
        let full = {
            let recording = Recording::start();
            let server = OracleServer::new(source, recording.handle());
            *server.ack_refs.lock().unwrap() = Some(Vec::new());
            let mut control = OracleHome::new(source, &server);
            control.fixture.home.clone_from(&home.fixture.home);
            control.births.clone_from(&home.births);
            let _secrets = EnvVarGuard::set_path(
                OTTTO_SECRET_FALLBACK_DIR_ENV,
                &home.fixture.base.join("oracle-secrets"),
            );
            enable(&server);
            let mut prior = control.cycle(&server, &recording);
            let (full_a, reference) = folder_offer(&mut prior, source, &server, compare_folders);
            server.hint_extra.lock().unwrap().clear();
            line_restart::assert_offer(&full_a, &reference, false);
            line_restart::assert_same_offer(&full_a, &continued_a);
            control.restore_pre_cycle_index(&prior);
            let prior = Settles::of(prior);
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            file.write_all(line_restart::jsonl(&suffix).as_bytes())
                .unwrap();
            file.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(NOW - 1800))
                .unwrap();
            drop(file);
            finish_append(&mut control, &server, &recording, &prior, false)
        };
        let mut continued = finish_append(&mut home, &server, &recording, &prior, compare_folders);
        continued.mode = transition::Mode::DiskRestore;
        line_restart::assert_modes(
            &full,
            &continued,
            line_restart::jsonl(&prefix).len() as u64,
            line_restart::jsonl(&suffix).len() as u64,
        );
        line_restart::assert_same_offer(&full, &continued);
    }

    pub(crate) fn assert_replacement(source: SnapshotSource, inflated: &[Value], rows: &[Value]) {
        let recording = Recording::start();
        let server = OracleServer::new(source, recording.handle());
        *server.ack_refs.lock().unwrap() = Some(Vec::new());
        let mut home = OracleHome::new(source, &server);
        home.write_rows(inflated);
        let prior = home.cycle(&server, &recording);
        let (before, _) = captured_offer(&prior, source, &server);
        let prior = Settles::of(prior);
        home.cold_restart();
        home.write_rows(rows);
        let corrected = home.cycle(&server, &recording);
        let (after, _) = captured_offer(&corrected, source, &server);
        let zero = &after.accepted[line_restart::SESSION];
        line_restart::assert_pi_replacement(
            &before.accepted[line_restart::SESSION].body,
            &zero.body,
        );
        assert!(prior.misses(zero));
        assert!(settled(&corrected, zero));
    }
}

const COPY: &str = "2338a80a-f36e-4cbc-a5bb-50fc66430ba5";
const ABSENT: &str = "6338a80a-f36e-4cbc-a5bb-50fc66430ba5";
const COPY_CLOCK: &str = "2026-08-02T10:00:00Z";
const FLOOR: &str = "2026-08-02T06:00:00Z";
const ORG_B: &str = "22222222-2222-4222-8222-222222222222";
const FINISH_FOLD_RECEIPT_SHA256: &str =
    "2732182cc6c50c2c96f19ab68763fdcf1599b18d7847b94da3bdec4ae5cdf066";

fn copy_turn(session: &str, id: &str, at: &str, writer: &str) -> Value {
    json!({"type":"assistant", "sessionId":session, "version":writer,
        "timestamp":at, "requestId":id, "message":{"id":format!("msg-{id}"),
            "model":"claude-haiku-4-5","usage":{"input_tokens":10,"output_tokens":10,
                "cache_read_input_tokens":3,"cache_creation_input_tokens":7,
                "cache_creation":{"ephemeral_5m_input_tokens":5,"ephemeral_1h_input_tokens":2}}}})
}

fn copy_transcript_rows(session: &str) -> Vec<Value> {
    let a = copy_turn(session, "a", "2026-08-02T07:00:10Z", "2.1.222");
    if session == IDENTITY_PIPELINE_ROOT {
        return vec![a];
    }
    let org = |uuid: &str| {
        json!({"type":"attachment","sessionId":session,
        "attachment":{"type":"credential_org","organizationUuid":uuid}})
    };
    vec![
        org(IDENTITY_PIPELINE_ORG),
        a,
        copy_turn(session, "c", "2026-08-02T07:03:10Z", "2.1.229"),
        json!({"type":"attachment","sessionId":session,"attachment":{
            "type":"session_context","context":{"userEmail":""}}}),
        org(ORG_B),
        copy_turn(session, "own", "2026-08-02T08:10:00Z", "2.1.229"),
    ]
}

fn copy_clock(at: &str) -> OffsetDateTime {
    OffsetDateTime::parse(at, &Rfc3339).unwrap()
}

fn install_transcript(path: &Path, session: &str, modified: std::time::SystemTime) {
    write_rows_at(path, &copy_transcript_rows(session));
    // Discovery consults the real census clock before the observation clock is installed.
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(modified)
        .unwrap();
}

fn observe_copy_reads<T>(f: impl FnOnce() -> T) -> (T, Value) {
    let before = crate::claude_local_otel::evidence_read_counts_for_test();
    let (result, io) = crate::snapshots::OwnedSourceScan::observe_oracle_io(f);
    let after = crate::claude_local_otel::evidence_read_counts_for_test();
    (
        result,
        json!({"consumed":io.consumed, "anchors":io.anchor_reads,
        "cheap_checks":io.cheap_checks, "other":io.other_reads, "parse":io.parse_activity,
        "api_calls":after.0 - before.0, "trace_calls":after.1 - before.1}),
    )
}

/// Two completed reads, each with its own progress owner.
fn stored_copy(index: &Path, name: &str) -> (Value, Value, u64) {
    let point = crate::snapshots::state_v2::identity_rows_for_test::<Value>(index)
        .unwrap()
        .remove(name)
        .expect("stored COPY point");
    let read = crate::snapshot_sync::with_state_v2_progress_owner(index, None, |owner, _| {
        crate::snapshots::read_progress_rows(index, owner)
    })
    .unwrap();
    (point, read.ledger.unwrap(), read.rows.generation())
}

fn seed_copy(home: &AckFinishHome, prep: &mut SourcePreparation) -> (String, Value) {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../snapshots/fixtures/claude_released_copy_prefix.json"
    ))
    .unwrap();
    let body = &fixture["identity.copy"];
    for (n, org, count) in [(0, IDENTITY_PIPELINE_ORG, 2), (1, ORG_B, 1)] {
        let row = &body["usage_buckets"][n]["model_usage"][0];
        let evidence = row["evidence_ref"].as_u64().unwrap() as usize;
        let hash = ottto_core::billing_identity_hash("anthropic", "organization", org).unwrap();
        assert_eq!(
            (
                row["request_count"].as_u64(),
                body["request_evidence"][evidence]["provider_workspace_hash"].as_str()
            ),
            (Some(count), Some(hash.as_str()))
        );
    }
    let context = prep.attribution_context.as_ref();
    assert!(context.is_some());
    let p = &mut prep.upload_progress;
    assert!(p.rows.is_some());
    p.accepted_identity_buckets.bind_context(context);
    p.load_identity([COPY]).unwrap();
    let name = p.accepted_identity_buckets.row_name(COPY).unwrap();
    p.accepted_identity_buckets.record(body);
    p.save(&prep.upload_progress_path).unwrap();
    assert!(p.accepted_identity_buckets.get(COPY).is_none());
    let (point, ledger, generation) = stored_copy(&prep.index_path, &name);
    let accepted = &point["accepted"];
    let epoch = p.accepted_identity_buckets.epoch().unwrap();
    assert!(!epoch.is_empty());
    assert_eq!(
        [
            &accepted["key_epoch"],
            &ledger["accepted_identity_scope"]["key_epoch"]
        ],
        [&json!(epoch); 2]
    );
    assert_eq!(point["progress_generation"], generation);
    assert!(
        generation
            >= ledger["accepted_identity_scope"]["discard_before"]
                .as_u64()
                .unwrap()
    );
    let mut cold = reload_progress(home, &prep.index_path, &prep.upload_progress_path);
    cold.accepted_identity_buckets.bind_context(context);
    cold.load_identity([COPY]).unwrap();
    assert_eq!(
        serde_json::to_value(cold.accepted_identity_buckets.get(COPY).unwrap()).unwrap(),
        *accepted
    );
    let starts = [1_785_654_000_i64, 1_785_657_600];
    assert_eq!(accepted["starts"], json!(starts));
    let shares = accepted["shares"].as_array().unwrap();
    assert_eq!(shares.len(), 2);
    for (share, start) in shares.iter().zip(starts) {
        assert_eq!(share["bucket"], start);
        assert!(share["authority"].is_string());
    }
    assert_ne!(shares[0]["authority"], shares[1]["authority"]);
    (name, point)
}

fn copy_index_proof(index: &Path, copy: &Path) -> Value {
    let saved = ScanIndex::load(index).unwrap();
    let key = index_key(copy);
    json!({"file_receipt":saved.files.get(&key).and_then(|entry| entry.upload_context_receipt.as_ref()),
        "file_entities":saved.file_snapshot_fingerprints.get(&key),
        "accepted":saved.accepted_snapshot_fingerprints_for_test(), "proof":saved.upload_context_proof})
}

fn take_copy_batches(server: &AckScriptedServer) -> (Vec<Vec<u8>>, Vec<Value>) {
    let mut locked = server.observer.lock().unwrap();
    let observer = locked.as_mut().unwrap();
    (
        std::mem::take(&mut observer.requests),
        std::mem::take(&mut observer.replies),
    )
}

fn assert_no_copy_batches(server: &AckScriptedServer) -> Value {
    let (posts, replies) = take_copy_batches(server);
    assert_eq!(
        (posts.len(), replies.len()),
        (0, 0),
        "no batch, reply refs or accepted credit"
    );
    json!({"posts":posts.len(),"replies":replies})
}

/// Read the durable point and notices on the receiver thread while the sender
/// still awaits its first batch reply.
fn observe_before_copy_ack(
    server: &AckScriptedServer,
    index: PathBuf,
    name: String,
    support: PathBuf,
) -> std::sync::mpsc::Receiver<(Value, Value, BTreeSet<String>)> {
    let (send, recv) = std::sync::mpsc::channel();
    server.observer.lock().unwrap().as_mut().unwrap().before_ack = Some(Box::new(move || {
        let (point, ledger, _) = stored_copy(&index, &name);
        let pending = crate::claude_local_otel::telemetry_notices::pending(&support).unwrap();
        send.send((point, ledger["telemetry_only"].clone(), pending))
            .unwrap();
    }));
    recv
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CopyPass {
    RestartAfterFault,
    Control,
    Telemetry,
}

/// A normal transcript earns its file receipt in the base context. The entity
/// stamp uses the cycle's resumed-prefix context. Both are runtime inputs and
/// must be captured before reloading the selected index.
fn file_receipt<'a>(
    saved: &'a ScanIndex,
    file: &Path,
    base_context: &str,
) -> &'a crate::snapshots::upload_context_receipt::Receipt {
    let entry = &saved.files[&index_key(file)];
    let receipt = entry.upload_context_receipt.as_ref().expect("settled file");
    assert_eq!(receipt.context_fingerprint, base_context);
    assert_eq!(
        receipt.replay_generation,
        crate::snapshots::upload_context_receipt::RECEIPT_REPLAY_EPOCH
    );
    assert_eq!(receipt.source_witness, entry.source_file_fingerprint);
    assert_eq!(
        entry.last_upload_body_witness.as_ref(),
        Some(&receipt.body_witness)
    );
    receipt
}

fn settled_copy(
    index: &Path,
    copy: &Path,
    item: &SnapshotItem,
    base_context: &str,
    mode_context: &str,
) -> Value {
    let saved = ScanIndex::load(index).unwrap();
    let fp = &item.snapshot_fingerprint;
    let witness = snapshot_upload_body_witness(item);
    let accepted = saved.accepted_snapshot_fingerprint_recorded(fp);
    assert!(accepted);
    let proof = serde_json::to_value(&saved.upload_context_proof).unwrap();
    let stamp = &proof["entity_stamps"][fp.as_str()];
    assert_eq!(stamp["context_fingerprint"], mode_context);
    assert_eq!(stamp["body_witness"], witness);
    let (slot, rows) = crate::snapshots::upload_context_receipt::SlotRows::capture(item);
    assert_eq!(
        saved.upload_context_proof.request_contributions.get(&slot),
        Some(&rows)
    );
    assert_eq!(rows.body_witness, witness);
    let receipt = file_receipt(&saved, copy, base_context);
    assert_eq!(
        saved.file_snapshot_fingerprints[&index_key(copy)],
        BTreeSet::from([fp.clone()])
    );
    assert_eq!(
        item.source_file_fingerprint.as_ref(),
        Some(&receipt.source_witness)
    );
    assert_eq!(
        receipt.body_witness,
        crate::snapshots::snapshot_file_upload_body_set_hex([&witness])
    );
    json!({"stamp":stamp["body_witness"], "contribution":rows.body_witness,
           "file_body_set":receipt.body_witness, "accepted":accepted})
}

fn assert_corrected_copy_rows(body: &Value) {
    let buckets = body["usage_buckets"].as_array().unwrap();
    assert_eq!(buckets.len(), 2);
    for (bucket, start) in buckets
        .iter()
        .zip(["2026-08-02T07:00:00Z", "2026-08-02T08:00:00Z"])
    {
        assert_eq!(bucket["bucket_start"], start);
        assert_eq!(bucket["model_usage"].as_array().unwrap().len(), 1);
        let row = &bucket["model_usage"][0];
        assert_eq!(
            ["request_count", "input_tokens", "output_tokens"]
                .map(|field| row[field].as_u64().unwrap()),
            [1, 10, 10]
        );
        assert!(row.get("identity_parts").is_none());
    }
    assert!(buckets[0]["model_usage"][0].get("evidence_ref").is_none());
    let b = buckets[1]["model_usage"][0]["evidence_ref"]
        .as_u64()
        .unwrap() as usize;
    assert_eq!(
        body["request_evidence"][b]["provider_workspace_hash"],
        ottto_core::billing_identity_hash("anthropic", "organization", ORG_B).unwrap()
    );
}

fn copy_finish_arm(arm: CopyPass, modified: std::time::SystemTime) -> Value {
    use crate::claude_local_otel::telemetry_notices;
    use crate::snapshot_watcher::{request_listing_all, ListingTrigger};
    use crate::snapshots::claude_request_identity::take_identity_counts;
    use crate::snapshots::state_v2;
    use base64::Engine as _;

    let server = AckScriptedServer::new();
    let hint = json!({"server_time":COPY_CLOCK, "session_attribution_enabled":true,
        "session_attribution_hmac_key_version":crate::session_attribution::SESSION_ATTRIBUTION_HMAC_KEY_VERSION,
        "session_attribution_hmac_key":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x42;32])});
    *server.observer.lock().unwrap() = Some(AckBatchObserver {
        hint_fields: hint.as_object().unwrap().clone(),
        ..Default::default()
    });
    let mut home = AckFinishHome::new(&server);
    home.observation_time = Some(COPY_CLOCK);
    let root = home
        .fixture
        .home
        .join(".claude/projects/-synthetic-repo")
        .join(format!("{IDENTITY_PIPELINE_ROOT}.jsonl"));
    let copy = root.with_file_name(format!("{COPY}.jsonl"));
    let snapshots = home.support.join("snapshots");
    std::fs::create_dir_all(&snapshots).unwrap();
    std::fs::write(
        snapshots.join("claude_code-reemission-exclusions.txt"),
        "# no excluded sessions\n",
    )
    .unwrap();
    install_transcript(&root, IDENTITY_PIPELINE_ROOT, modified);
    let births = [
        (&root, "2026-08-02T07:00:00Z"),
        (&copy, "2026-08-02T07:03:00Z"),
    ]
    .map(|(path, at)| {
        (
            index_key(path),
            u64::try_from(copy_clock(at).unix_timestamp_nanos()).unwrap(),
        )
    })
    .into_iter()
    .collect();
    crate::snapshots::OwnedSourceScan::with_oracle_births(births, || {
        let (prep, index, scan) = home.prepare_raw();
        let index_path = prep.index_path.clone();
        let root_context = index.copy_prefix_base_upload_context.clone().unwrap();
        home.finish(prep, index, scan).unwrap();
        let (_, root_replies) = take_copy_batches(&server);
        assert_eq!(root_replies.len(), 1);
        assert_eq!(
            root_replies[0]["accepted_entities"][0]["source_session_id"],
            IDENTITY_PIPELINE_ROOT
        );
        file_receipt(&ScanIndex::load(&index_path).unwrap(), &root, &root_context);
        if arm == CopyPass::Telemetry {
            let mut observer = server.observer.lock().unwrap();
            let fields = &mut observer.as_mut().unwrap().hint_fields;
            fields.insert("snapshot_head_cas_enabled".into(), true.into());
            fields.insert(
                "claude_otel_only_sessions_contract".into(),
                "claude_otel_only_sessions:v1".into(),
            );
            fields.insert("claude_otel_only_pairing_floor".into(), FLOOR.into());
        }
        install_transcript(&copy, COPY, modified);
        request_listing_all(ListingTrigger::Rescan);
        let ((mut prep, mut index, mut scan), prepare_reads) =
            observe_copy_reads(|| home.prepare_raw());
        assert!(scan
            .snapshots
            .iter()
            .any(|item| item.source_session_id == COPY));
        let (name, seeded) = seed_copy(&home, &mut prep);
        let mut fault = Value::Null;
        let mut quiet = Value::Null;
        let receipts = receipt_count(&server);
        if arm == CopyPass::RestartAfterFault {
            let durable = stored_copy(&index_path, &name);
            let proof = copy_index_proof(&index_path, &copy);
            state_v2::take_progress_pages_for_test();
            take_identity_counts();
            state_v2::fail_next_progress_commit_for_test(&index, None);
            let (result, reads) = observe_copy_reads(|| home.finish(prep, index, scan));
            let invalidated = serde_json::to_value(take_identity_counts()).unwrap()["identity_cap"]
                ["copy_derived_proof_invalidated"]
                .clone();
            let pages = state_v2::take_progress_pages_for_test();
            let error = result.unwrap_err().to_string();
            assert_eq!(error, "snapshot upload progress page was not published");
            assert_eq!(
                (pages.not_published, pages.committed, pages.reload),
                (1, 0, 0)
            );
            assert_eq!(invalidated, 1);
            let traffic = assert_no_copy_batches(&server);
            let fault_receipts = receipt_count(&server) - receipts;
            assert_eq!(fault_receipts, 0);
            let after_fault = stored_copy(&index_path, &name);
            assert_eq!(after_fault, durable);
            assert_eq!(copy_index_proof(&index_path, &copy), proof);
            home.daemon = test_daemon("otm_test");
            state_v2::cold_close_for_test(&index_path).unwrap();
            crate::snapshots::clear_remembered_tripwire_for_test();
            request_listing_all(ListingTrigger::Start);
            let (retry, retry_reads) = observe_copy_reads(|| home.prepare_raw());
            (prep, index, scan) = retry;
            fault = json!({"error":error, "invalidated":invalidated, "not_published":pages.not_published,
                "committed":pages.committed, "reload":pages.reload, "traffic":traffic,
                "receipts":fault_receipts, "preserved_shares":after_fault.0["accepted"]["shares"],
                "finish_reads":reads, "retry_prepare_reads":retry_reads});
        }
        assert!(prep.attribution_context.is_some());
        assert!(!prep.cache_observations_enabled);
        assert!(scan
            .snapshots
            .iter()
            .any(|item| item.source_session_id == COPY));
        if arm == CopyPass::Telemetry {
            assert!(prep.upload_progress.telemetry_only.is_none());
            telemetry_notices::configure(&home.support, true).unwrap();
            for session in [COPY, ABSENT] {
                telemetry_notices::appended_for_test(&home.support, session);
            }
            assert_eq!(
                telemetry_notices::pending(&home.support).unwrap(),
                BTreeSet::from([COPY.to_owned(), ABSENT.to_owned()])
            );
        }
        let sample = observe_before_copy_ack(
            &server,
            index_path.clone(),
            name.clone(),
            home.support.clone(),
        );
        let capture = FinalizedCapture::start();
        let base_context = index.copy_prefix_base_upload_context.clone().unwrap();
        let progress = prep.upload_progress.clone();
        let policy = prep.upload_policy;
        let (result, finish_reads) = observe_copy_reads(|| home.finish(prep, index, scan));
        result.unwrap();
        let mut items = capture.take();
        drop(capture);
        let (point, ledger, pending) = sample
            .try_recv()
            .expect("first batch sampled before its ACK");
        assert!(
            point["progress_generation"].as_u64().unwrap()
                > seeded["progress_generation"].as_u64().unwrap()
        );
        assert_eq!(point["accepted"]["starts"], seeded["accepted"]["starts"]);
        assert_eq!(
            point["accepted"]["shares"],
            json!([seeded["accepted"]["shares"][1]])
        );
        assert!(pending.is_empty());
        if arm == CopyPass::Telemetry {
            assert_eq!(
                ledger["floor"],
                json!(copy_clock(FLOOR).unix_timestamp_nanos())
            );
            assert_eq!(ledger["candidates"], json!({(ABSENT):{}}));
        } else {
            assert!(ledger.is_null());
        }
        let (posts, replies) = take_copy_batches(&server);
        assert_eq!((posts.len(), replies.len(), items.len()), (1, 1, 1));
        let item = &mut items[0];
        prepare_snapshot_cache_for_upload(item, &progress, false);
        assert_eq!(
            (
                item.source_session_id.as_str(),
                item.request_identity_refusals
            ),
            (COPY, 0)
        );
        let fp = &item.snapshot_fingerprint;
        let witness = snapshot_upload_body_witness(item);
        let version = crate::snapshot_client::snapshot_ack_body_witness_version(item).unwrap();
        let reply = &replies[0];
        assert_eq!(reply["accepted"], 1);
        assert_eq!(
            reply["accepted_entities"],
            json!([{"source_session_id":COPY,
            "snapshot_fingerprint":fp,"occurrence_count":1,"body_witness_version":version,
            "body_witness_digest":version.map(|_| &witness)}])
        );
        for field in [
            "unchanged_entities",
            "rejected_entities",
            "conflict_entities",
        ] {
            assert_eq!(reply[field], json!([]));
        }
        assert_eq!(receipt_count(&server), receipts + 1);
        let status = last_receipt(&server);
        assert_eq!(
            (&status["last_uploaded_count"], &status["last_error_code"]),
            (&json!(1), &Value::Null)
        );
        let custody = settled_copy(
            &index_path,
            &copy,
            item,
            &base_context,
            progress.context_resend.active.as_deref().unwrap(),
        );
        let route = transition::RouteResult::emitted_under(
            transition::Mode::Ram,
            SnapshotSource::ClaudeCode,
            posts,
            &items,
            policy,
        );
        let body = &route.snapshots[COPY];
        assert_corrected_copy_rows(body);
        if arm == CopyPass::RestartAfterFault {
            let proof = copy_index_proof(&index_path, &copy);
            let (settled, _, _) = stored_copy(&index_path, &name);
            let quiet_start = receipt_count(&server);
            let ((prep, index, scan), reads) = observe_copy_reads(|| home.prepare_raw());
            let (result, finish) = observe_copy_reads(|| home.finish(prep, index, scan));
            result.unwrap();
            let traffic = assert_no_copy_batches(&server);
            assert_eq!(copy_index_proof(&index_path, &copy), proof);
            assert_eq!(stored_copy(&index_path, &name).0, settled);
            let uploaded: u64 = server.statuses.lock().unwrap()[quiet_start..]
                .iter()
                .map(|status| status["last_uploaded_count"].as_u64().unwrap())
                .sum();
            assert_eq!(uploaded, 0);
            quiet = json!({"traffic":traffic, "uploaded":uploaded, "prepare_reads":reads, "finish_reads":finish});
        }
        json!({"item":body, "reply":reply, "uploaded":status["last_uploaded_count"], "custody":custody,
            "before_ack":{"starts":point["accepted"]["starts"],"shares":point["accepted"]["shares"],
                "telemetry_floor":ledger["floor"],"candidates":ledger["candidates"],"pending":pending},
            "prepare_reads":prepare_reads, "finish_reads":finish_reads, "fault":fault, "quiet":quiet})
    })
}

/// [money] A failed invalidation keeps both accepted shares. The next batch
/// can store the corrected copy only after the first share is durably gone.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
#[serial(source_upload_deadlines)]
fn claude_finish_publishes_copy_invalidation_before_upload() {
    let modified = std::time::SystemTime::now() - Duration::from_secs(3600);
    let mut arms = [
        CopyPass::RestartAfterFault,
        CopyPass::Control,
        CopyPass::Telemetry,
    ]
    .map(|arm| {
        crate::snapshot_watcher::with_own_pending(|| {
            crate::snapshots::with_remembered_tripwire_restored_for_test(|| {
                crate::snapshots::with_max_gated_claude_revision(3, || {
                    with_scan_clock(copy_clock(COPY_CLOCK).unix_timestamp() as u64, || {
                        copy_finish_arm(arm, modified)
                    })
                })
            })
        })
    });
    for other in &arms[1..] {
        assert_eq!(arms[0]["item"], other["item"]);
        assert_eq!(arms[0]["reply"], other["reply"]);
    }
    for phase in ["prepare_reads", "finish_reads"] {
        assert_eq!(arms[0][phase], arms[1][phase], "unadvertised {phase}");
    }
    // All three ordered uploads matched. Keep one copy of the normalized wire
    // item alongside each arm's independent transport, storage and read results.
    let items = arms
        .each_mut()
        .map(|arm| arm.as_object_mut().unwrap().remove("item").unwrap());
    let [retry, control, telemetry] = arms;
    let receipt = json!({"item":items[0],"retry":retry,"control":control,"telemetry":telemetry});
    let wire = crate::canonical_json::canonicalize(&receipt).unwrap();
    println!("{}", String::from_utf8(wire).unwrap());
    // Pin the new display cells independently. The existing receipt still
    // checks every other wire field and all three arms byte for byte.
    let mut prior = receipt;
    let cell = |hour: &str| json!({
        "bucket_start":hour, "model":"claude-haiku-4-5", "size_band":"lt_100k",
        "requests":1, "prefix_tokens":20, "cache_read_tokens":3,
        "write_5m_tokens":5, "write_1h_tokens":2, "output_tokens":10
    });
    assert_eq!(
        prior["item"]
            .as_object_mut()
            .unwrap()
            .remove("context_size_counts"),
        Some(json!({"schema_version":1,"bust_requests":0,"cells":[
            cell("2026-08-02T07:00:00Z"), cell("2026-08-02T08:00:00Z")
        ]}))
    );
    let receipt =
        String::from_utf8(crate::canonical_json::canonicalize(&prior).unwrap()).unwrap();
    assert_eq!(
        format!("{:x}", sha2::Sha256::digest(receipt.as_bytes())),
        FINISH_FOLD_RECEIPT_SHA256,
        "{receipt}"
    );
}

// The armed selection of both real prepares on the seeded continuation parity
// destination, as a money step trace.
mod money_equivalence_tests {
    use super::*;

    #[test]
    #[serial]
    #[serial(source_cadences, source_manifests)]
    fn codex_continuation_prepare() {
        let Some(out) = std::env::var_os("OTTTO_MONEY_EQUIVALENCE_OUTPUT") else {
            return;
        };
        let parity = crate::snapshot_sync::tests::continuation_parity("continuation-prepare-trace");
        let frame = |armed: &crate::snapshot_sync::tests::ArmedSelection| {
            let counts = &armed.counts;
            json!({"cooldowns":armed.working_cooldowns,
                "outside_policy_window":counts.outside_policy_window,"leases":armed.leases,
                "claim_counts":{"due":counts.due,"selected":counts.selected,
                    "ineligible_unbound":counts.ineligible_unbound,
                    "clock_bound_skipped":counts.clock_bound_skipped,
                    "deferred_budget":counts.deferred_budget,
                    "cooldown_conflict_deferred":counts.cooldown_conflict_deferred}})
        };
        let trace = json!({"continuation":frame(&parity.continuation),
            "ordinary":frame(&parity.ordinary),"disk_unchanged":parity.disk_unchanged});
        super::super::money_equivalence_tests::emit_trace(
            &out,
            "codex_continuation_prepare",
            &trace,
        );
    }
}
