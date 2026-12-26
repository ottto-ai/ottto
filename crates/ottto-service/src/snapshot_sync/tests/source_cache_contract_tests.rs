//! Cache-observation negotiation, refusal witness reprojection and the full
//! replacement marker per source, through real prepare and finish on the oracle
//! fixtures. Every expected value is a literal, independent of the production
//! helpers that derive it.
use super::super::*;

const SOURCES: [SnapshotSource; 3] = [
    SnapshotSource::ClaudeCode,
    SnapshotSource::Codex,
    SnapshotSource::Pi,
];
const CACHE_V1: &str = "session_cache_observations:v1";
const REPLACEMENT_V1: &str = "cache_full_replacement:v1";
const WITNESS: &str = "snapshot_quarantine:v1";
/// SHA-256 of the oracle hint's upload policy JSON, and of the absent
/// attribution namespace (`none`).
const POLICY_DIGEST: &str = "9c965241b9814feeeb4b47af443f70e5b300ad1e52d41f523a3e5f8aeba6c40d";
const NAMESPACE_DIGEST: &str = "140bedbf9c3f6d56a9846d2ba7088798683f4da0c248231336e6a05679e4fdfe";

/// One activity hint: the contracts it offers, and whether Claude Code and
/// Codex negotiate cache observations and the full replacement under it.
struct Hint {
    row: &'static str,
    cache: Option<&'static str>,
    replacement: Option<&'static str>,
    observations: bool,
    replaces: bool,
}

const HINTS: [Hint; 6] = [
    Hint {
        row: "missing",
        cache: None,
        replacement: None,
        observations: false,
        replaces: false,
    },
    Hint {
        row: "cache",
        cache: Some(CACHE_V1),
        replacement: None,
        observations: true,
        replaces: false,
    },
    Hint {
        row: "cache_and_replacement",
        cache: Some(CACHE_V1),
        replacement: Some(REPLACEMENT_V1),
        observations: true,
        replaces: true,
    },
    Hint {
        row: "replacement_only",
        cache: None,
        replacement: Some(REPLACEMENT_V1),
        observations: false,
        replaces: false,
    },
    Hint {
        row: "cache_v2",
        cache: Some("session_cache_observations:v2"),
        replacement: Some(REPLACEMENT_V1),
        observations: false,
        replaces: false,
    },
    Hint {
        row: "replacement_v2",
        cache: Some(CACHE_V1),
        replacement: Some("cache_full_replacement:v2"),
        observations: true,
        replaces: false,
    },
];

/// The active refusal witness contract. Claude Code's upload context is its
/// resumed-prefix form; Pi's witness names no upload context.
fn witness(source: SnapshotSource, observations: bool) -> String {
    let context = match (source, observations) {
        (SnapshotSource::ClaudeCode, false) => {
            "49c2096da6d257f292be7a9c53385665cbd1ae29e95675464b97326049a57f3f"
        }
        (SnapshotSource::ClaudeCode, true) => {
            "c5d03b667a99022475ec222f05049974e9328b74da579ec88e68f94c0aef343c"
        }
        (SnapshotSource::Codex, false) => {
            "978f2f33295bb3ecf17127a7775007dacde0502139f7c521a80541a84c85ee1b"
        }
        (SnapshotSource::Codex, true) => {
            "4126ac74a1d82ceb0c68cde08e9906e1895d167632c93b19d72cf197b04adadf"
        }
        (SnapshotSource::Pi, _) => return WITNESS.into(),
    };
    format!("{WITNESS}:upload_context:{context}")
}

/// An oracle server whose every activity hint offers `hint`'s contracts.
fn offering(source: SnapshotSource, hint: &Hint, recording: &Recording) -> OracleServer {
    let server = OracleServer::new(source, recording.handle());
    let mut extra = server.hint_extra.lock().unwrap();
    for (key, contract) in [
        ("session_cache_observations_contract", hint.cache),
        ("cache_full_replacement_contract", hint.replacement),
    ] {
        if let Some(contract) = contract {
            extra.insert(key.into(), contract.into());
        }
    }
    drop(extra);
    server
}

/// What one real pass prepared, and how its finish ended.
struct Pass {
    observations: bool,
    replaces: bool,
    witness: String,
    finish: Result<()>,
}

/// One real pass on a due cadence: prepare, every scan step, `seed` on the
/// completed state, then finish.
fn real_pass(
    home: &mut OracleHome,
    seed: impl FnOnce(&mut SourcePreparation, &mut ScanIndex, &[SnapshotItem]),
) -> Pass {
    home.cadence.due();
    let collection = home.collection();
    let frame = with_scan_clock(home.now, || {
        crate::agent_status_refresh::with_test_collection(collection, || {
            prepare_sync_source(
                &home.client,
                &home.device,
                "device-secret",
                home.source,
                "otm_test",
                &home.fixture.home,
                &home.support,
                &home.daemon,
                &mut home.transport,
                home.daemon.snapshot_scan_account_witness().unwrap(),
            )
        })
    })
    .unwrap()
    .expect("a due pass");
    let observations = frame.cache_observations_enabled;
    let replaces = cache_full_replacement_negotiated(home.source, &frame.activity_hint);
    let witness = frame.upload_progress.active_quarantine_witness.clone();
    let now = home.now;
    let (mut preparation, mut index, scan) =
        run_on_scan_worker_stack_with_size(SNAPSHOT_SYNC_WORKER_STACK_BYTES, move || {
            with_scan_clock(now, || {
                let mut frame = frame;
                for _ in 0..1024 {
                    match frame.step() {
                        SourcePreparationStep::Pending(next) => frame = next,
                        SourcePreparationStep::Refused(_, reason) => {
                            panic!("unexpected refusal: {reason:?}")
                        }
                        SourcePreparationStep::Complete {
                            preparation,
                            index,
                            scan,
                        } => return (preparation, index, scan),
                    }
                }
                panic!("the pass exceeded 1024 steps");
            })
        });
    seed(&mut preparation, &mut index, &scan.snapshots);
    let collection = home.collection();
    let finish = with_scan_clock(now, || {
        crate::agent_status_refresh::with_test_collection(collection, || {
            finish_sync_source(
                preparation,
                index,
                scan,
                &home.device,
                "device-secret",
                "otm_test",
                &home.fixture.home,
                &home.support,
                &home.daemon,
            )
        })
    });
    Pass {
        observations,
        replaces,
        witness: witness.unwrap().contract,
        finish,
    }
}

/// The saved upload ledger, as the next pass would load it.
fn reload_progress(home: &OracleHome, contract: &str) -> SnapshotUploadProgress {
    let index_path = home.index_path();
    let mut active = snapshot_quarantine_witness(home.source);
    active.contract = contract.into();
    load_source_checkpoints(
        &index_path,
        &snapshot_upload_progress_path(&index_path),
        home.source,
        &snapshot_upload_destination_namespace(&home.device, "device-secret"),
        active,
    )
    .unwrap()
    .2
}

/// Finish gives the first finished body the cache fixture's patch.
struct CachePatch;
impl CachePatch {
    fn start() -> Self {
        ACK_CACHE_PROBE.with(|slot| slot.set(true));
        Self
    }
}
impl Drop for CachePatch {
    fn drop(&mut self) {
        ACK_CACHE_PROBE.with(|slot| slot.set(false));
    }
}

/// [regress] On an empty home, real prepare and finish under each hint: the
/// negotiated cache observations and full replacement, the active refusal
/// witness and the saved context inputs. Pi negotiates neither, and its
/// witness names no upload context.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn hint_contracts_negotiate_per_source() {
    for source in SOURCES {
        let negotiates = source != SnapshotSource::Pi;
        for hint in &HINTS {
            let row = format!("{}/{}", source.api_slug(), hint.row);
            let recording = Recording::start();
            let server = offering(source, hint, &recording);
            let mut home = OracleHome::new(source, &server);
            if source == SnapshotSource::ClaudeCode {
                std::fs::remove_file(home.transcript()).unwrap();
            }
            for root in source.default_roots(&home.fixture.home) {
                std::fs::create_dir_all(root).unwrap();
            }
            let pass = real_pass(&mut home, |_, _, _| {});
            assert!(pass.finish.is_ok(), "{row}: {:?}", pass.finish);
            let observations = negotiates && hint.observations;
            assert_eq!(pass.observations, observations, "{row}");
            assert_eq!(pass.replaces, negotiates && hint.replaces, "{row}");
            assert_eq!(pass.witness, witness(source, observations), "{row}");
            let resumed = source == SnapshotSource::ClaudeCode;
            let index = ScanIndex::load(&home.index_path()).unwrap();
            assert_eq!(
                serde_json::to_value(&index.upload_context_proof).unwrap()["inputs"],
                json!({"policy":POLICY_DIGEST,"namespace":NAMESPACE_DIGEST,
                    "cache_observations":observations,"copy_contract":false,
                    "resumed_prefix":resumed}),
                "{row}"
            );
        }
    }
}

/// [regress][money] A held refusal whose saved witness names another upload
/// context, for the exact body this pass finishes, with no retry lease: Claude
/// Code and Codex rewrite it to the active context and save; Pi keeps it and
/// skips that save. Its deadline, failure count and the ACK state stay.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn finish_reprojects_a_held_refusal_witness_per_source() {
    let other = format!("{WITNESS}:upload_context:{}", "0".repeat(64));
    for (source, row) in [
        (SnapshotSource::ClaudeCode, "reprojection_claude"),
        (SnapshotSource::Codex, "reprojection_codex"),
        (SnapshotSource::Pi, "reprojection_pi"),
    ] {
        let recording = Recording::start();
        let server = OracleServer::new(source, recording.handle());
        let mut home = OracleHome::new(source, &server);
        home.row = row;
        walk_gate_oracle_tests::install(&home);
        // A lost reply holds the exact finished body for a timed retry.
        *server.fallback.lock().unwrap() = Answer::Dropped;
        let first = {
            let _backoff = BackoffMidpoint::start();
            home.cycle(&server, &recording)
        };
        assert!(first.finish.is_err(), "{row}");
        assert!(!first.progress.quarantined_fingerprints.is_empty(), "{row}");
        *server.fallback.lock().unwrap() = Answer::Accept;
        // The file is read afresh while its hold is not yet due.
        home.restore_pre_cycle_index(&first);
        let mut seeded = None;
        let capture = FinalizedCapture::start();
        let failure = SaveFailure::at("selected_save");
        let pass = real_pass(&mut home, |preparation, _, _| {
            let progress = &mut preparation.upload_progress;
            for record in progress.quarantined_fingerprints.values_mut() {
                record.witness.contract.clone_from(&other);
            }
            progress.active_quarantine_retries.clear();
            progress.save(&preparation.upload_progress_path).unwrap();
            seeded = Some((
                progress.generation,
                progress.quarantined_fingerprints.clone(),
                progress.accepted_fingerprints.clone(),
                progress.accepted_body_witnesses.clone(),
            ));
        });
        drop(failure);
        let finished = capture.take();
        assert!(pass.finish.is_err(), "{row}: the selected save fails");
        let (generation, held, accepted, bodies) = seeded.unwrap();
        assert!(!held.is_empty(), "{row}");
        let saved = if source == SnapshotSource::Pi {
            other.clone()
        } else {
            witness(source, false)
        };
        let reloaded = reload_progress(&home, &pass.witness);
        for (fingerprint, record) in &held {
            assert!(
                finished
                    .iter()
                    .any(|item| item.snapshot_fingerprint == *fingerprint),
                "{row}: the held body is finished"
            );
            let mut expected = record.clone();
            expected.witness.contract.clone_from(&saved);
            assert_eq!(
                reloaded.quarantined_fingerprints.get(fingerprint),
                Some(&expected),
                "{row}"
            );
        }
        assert_eq!(reloaded.accepted_fingerprints, accepted, "{row}");
        assert_eq!(reloaded.accepted_body_witnesses, bodies, "{row}");
        if source == SnapshotSource::Pi {
            assert_eq!(reloaded.generation, generation, "{row}: no save");
        } else {
            assert!(reloaded.generation > generation, "{row}: saved");
        }
    }
}

/// [regress][money] An owed head-conflict answer for a session with a saved
/// head, a cache patch and no accepted cache state, through real finish: the
/// request marks the patch a full replacement only for Claude Code and Codex
/// under both exact contracts. Pi's request never carries the marker.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn owed_answer_marks_a_full_replacement_per_source() {
    for source in SOURCES {
        for hint in &HINTS {
            let row = format!("{}/{}", source.api_slug(), hint.row);
            let recording = Recording::start();
            let server = offering(source, hint, &recording);
            let mut home = OracleHome::new(source, &server);
            walk_gate_oracle_tests::install(&home);
            // The server keeps each request, then sheds it without computing
            // a body witness, which refuses a body that carries a cache patch.
            *server.fallback.lock().unwrap() = Answer::Shed;
            let _patch = CachePatch::start();
            real_pass(&mut home, |preparation, index, items| {
                let progress = &mut preparation.upload_progress;
                assert!(progress.accepted_cache_states.is_empty(), "{row}");
                let sessions = items
                    .iter()
                    .map(|item| cache_session_key(&item.source_session_id))
                    .collect::<BTreeSet<_>>();
                for session in &sessions {
                    progress
                        .accepted_cache_heads
                        .insert(session.clone(), "1".repeat(64));
                    progress.head_conflict_challenges.insert(
                        session.clone(),
                        HeadConflictChallenge {
                            challenge: "c".repeat(64),
                            stale_revision_v2_hash: "d".repeat(64),
                            answer_attempts: 0,
                            last_answer_unix: 0,
                        },
                    );
                }
                index.activate_head_conflict_sessions(sessions);
            });
            let sent = server
                .batches
                .lock()
                .unwrap()
                .iter()
                .map(|batch| String::from_utf8(batch.clone()).unwrap())
                .collect::<Vec<_>>();
            assert!(!sent.is_empty(), "{row}: the fresh body is offered");
            assert_eq!(
                sent.iter()
                    .any(|body| body.contains("\"full_replacement\":true")),
                source != SnapshotSource::Pi && hint.replaces,
                "{row}"
            );
        }
    }
}

/// [regress] Pi's refusal witness names no upload context, and Pi negotiates
/// no full replacement even under both exact contracts.
#[test]
fn pi_takes_no_context_suffix_and_no_replacement() {
    let hint = crate::snapshot_client::decode_activity_hint(json!({"source":"pi",
        "server_time":AT,"last_data_at":null,"record_count_15m":0,"record_count_24h":0,
        "local_usage_reconciliation_enabled":true,"backfill_window_days":183,
        "history_start_state":"none","history_start_at":null,"recommended_scan_after":"2099-01-01T00:00:00Z",
        "session_cache_observations_contract":CACHE_V1,
        "cache_full_replacement_contract":REPLACEMENT_V1}))
    .unwrap();
    for (source, contract, replaces) in [
        (
            SnapshotSource::ClaudeCode,
            "snapshot_quarantine:v1:upload_context:context",
            true,
        ),
        (
            SnapshotSource::Codex,
            "snapshot_quarantine:v1:upload_context:context",
            true,
        ),
        (SnapshotSource::Pi, "snapshot_quarantine:v1", false),
    ] {
        let active = crate::snapshots::snapshot_quarantine_witness_for_context(source, "context");
        assert_eq!(active.contract, contract);
        assert_eq!(cache_full_replacement_negotiated(source, &hint), replaces);
    }
}
