//! Offline exact-body ACK regression fixtures. No installed state or providers.
use super::*;
use crate::snapshot_client::{SnapshotBatchResponse, SnapshotEntityRef, SnapshotEntityRejection};

fn items(count: usize) -> Vec<SnapshotItem> {
    (0..count)
        .map(|i| {
            let mut item = crate::snapshots::cache_adapter_tests::cache_fixture_item();
            item.source_session_id = format!("synthetic-{i}");
            item.cache_observations = None;
            item.cache_observations_state = None;
            // Creator evidence puts every body in an exact-witness ACK domain.
            item.session_account_evidence = Some(crate::snapshots::SessionAccountEvidence {
                provider: "openai",
                account_identifier_hash: Some("b".repeat(64)),
                provider_workspace_hash: Some("c".repeat(64)),
                identity_hash_scheme: "provider-sha256:v1",
                evidence_source: "codex_creator_header:v1",
                identity_disposition: None,
                source_created_at: Some("2026-09-30T10:00:00Z".into()),
            });
            item.snapshot_fingerprint =
                crate::snapshots::snapshot_fingerprint(SnapshotSource::Codex, &item);
            item
        })
        .collect()
}

/// A hash-neutral change to a witnessed leaf: same entity, different body.
pub(super) fn change_witnessed_body(item: &mut SnapshotItem) {
    item.tool_usage
        .get_or_insert_with(Vec::new)
        .push(crate::snapshots::SnapshotToolUsage {
            name: "Read".into(),
            count: 1,
        });
}

fn request<T: std::borrow::Borrow<SnapshotItem>>(items: Vec<T>) -> SnapshotBatchRequest<T> {
    SnapshotBatchRequest {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        source: "codex".into(),
        machine_id: "synthetic".into(),
        collector_version: None,
        snapshots: items,
        upload_policy: SnapshotUploadPolicy::default(),
        client_report: crate::client_report::ClientReport::empty(),
    }
}

fn reference(item: &SnapshotItem) -> SnapshotEntityRef {
    let version = crate::snapshots::snapshot_upload_body_witness_version(item).map(|v| match v {
        9 => 3,
        10 => 4,
        15 => 13,
        16 => 14,
        21 | 23 => {
            if item.cache_observations.is_some() {
                13
            } else {
                7
            }
        }
        22 | 24 => {
            if item.cache_observations.is_some() {
                14
            } else {
                8
            }
        }
        other => other,
    });
    SnapshotEntityRef {
        source_session_id: item.source_session_id.clone(),
        snapshot_fingerprint: item.snapshot_fingerprint.clone(),
        occurrence_count: 1,
        body_witness_version: version,
        body_witness_digest: version.map(|_| snapshot_upload_body_witness(item)),
        head_etag: None,
        head_challenge: None,
        unchanged_basis: None,
        cache_observations_state: None,
    }
}

fn response(
    items: &[impl std::borrow::Borrow<SnapshotItem>],
    rejected: usize,
) -> SnapshotBatchResponse {
    response_with_reason(items, rejected, "usage_accounting_authority_downgrade")
}

fn response_with_reason(
    items: &[impl std::borrow::Borrow<SnapshotItem>],
    rejected: usize,
    reason: &str,
) -> SnapshotBatchResponse {
    let items = items
        .iter()
        .map(std::borrow::Borrow::borrow)
        .collect::<Vec<&SnapshotItem>>();
    let mut refs = items[..items.len() - rejected]
        .iter()
        .map(|item| reference(item))
        .collect::<Vec<_>>();
    refs.reverse(); // Response order is independent of request order.
    let unchanged = if refs.is_empty() {
        Vec::new()
    } else {
        vec![refs.remove(0)]
    };
    SnapshotBatchResponse {
        conflict_rescans: Default::default(),
        accepted: (items.len() - rejected) as u64,
        disabled: false,
        disabled_reason: None,
        entity_ack_contract: Some(crate::snapshots::SNAPSHOT_ENTITY_ACK_CONTRACT.into()),
        accepted_entities: refs,
        unchanged_entities: unchanged,
        conflict_entities: Vec::new(),
        rejected_entities: items[items.len() - rejected..]
            .iter()
            .map(|item| SnapshotEntityRejection {
                source_session_id: item.source_session_id.clone(),
                snapshot_fingerprint: item.snapshot_fingerprint.clone(),
                reason: reason.into(),
                detail: "not logged".into(),
                permanent: true,
                occurrence_count: 1,
            })
            .collect(),
    }
}

/// Give every accepted and unchanged reference the head `head` names for its
/// session.
fn set_head_etags(ack: &mut SnapshotBatchResponse, head: impl Fn(&str) -> String) {
    for reference in ack
        .accepted_entities
        .iter_mut()
        .chain(&mut ack.unchanged_entities)
    {
        reference.head_etag = Some(head(reference.source_session_id.as_str()));
    }
}

fn progress() -> SnapshotUploadProgress {
    SnapshotUploadProgress::new(
        "a".repeat(64),
        snapshot_quarantine_witness(SnapshotSource::Codex),
    )
}

/// A fresh native Codex route in `dir`: its empty committed graph owns
/// `ledger` on the canonical progress path, as the daemon owns progress.
fn routed_ledger(
    dir: &Path,
    ledger: SnapshotUploadProgress,
) -> (ScanIndex, PathBuf, PathBuf, SnapshotUploadProgress) {
    let index_path = dir.canonicalize().unwrap().join("codex-route-index.json");
    let mut index = ScanIndex::default();
    index
        .save_fixture_for_source(&index_path, SnapshotSource::Codex)
        .unwrap();
    let (path, ledger) = super::tests::routed_progress(&index, &index_path, ledger);
    (index, index_path, path, ledger)
}

/// The route's ledger, as a restarted daemon loads it.
fn reload_ledger(index_path: &Path, witness: SnapshotQuarantineWitness) -> SnapshotUploadProgress {
    let index = ScanIndex::load(index_path).unwrap();
    super::tests::load_routed_progress(&index, index_path, &"a".repeat(64), witness)
}

#[test]
#[serial_test::serial(client_report)]
fn mixed_50_43_exact_ack_restart_holds_only_rejected_bodies() {
    let _guard = SNAPSHOT_SYNC_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let items = items(50);
    let mut ledger = progress();
    let mut accepted = 0;
    let outcome = upload_resumable_batches_with_body_witness(
        &items,
        "codex",
        &mut ledger,
        &mut accepted,
        |i| i.snapshot_fingerprint.as_str(),
        snapshot_upload_body_witness,
        |batch| {
            let ack = response(batch, 7);
            ack.validate_entity_ack(&request(batch.to_vec()))?;
            Ok(ack)
        },
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(outcome, ResumableUploadResult::Rejected { count: 7 });
    assert_eq!(accepted, 43);
    assert_eq!(ledger.accepted_fingerprints.len(), 43);
    assert_eq!(ledger.quarantined_fingerprints.len(), 7);
    // The same serialized ledger used on restart retains exact body identities.
    let mut restarted: SnapshotUploadProgress =
        serde_json::from_slice(&serde_json::to_vec(&ledger).unwrap()).unwrap();
    restarted.active_quarantine_witness = ledger.active_quarantine_witness.clone();
    assert!(!restarted.prepare_quarantine_retries(&BTreeMap::new()));
    let outcome = upload_resumable_batches_with_body_witness(
        &items,
        "codex",
        &mut restarted,
        &mut accepted,
        |i| i.snapshot_fingerprint.as_str(),
        snapshot_upload_body_witness,
        |_| panic!("neither accepted siblings nor not-yet-due rejections may resend"),
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(outcome, ResumableUploadResult::Rejected { count: 7 });
    assert_eq!(accepted, 43);
    for fp in restarted.quarantined_fingerprints.keys() {
        let i = items
            .iter()
            .find(|i| &i.snapshot_fingerprint == fp)
            .unwrap();
        assert!(restarted.contains_body(fp, &snapshot_upload_body_witness(i)));
        assert!(snapshot_quarantine_deadline_is_bounded(
            &restarted.quarantined_fingerprints[fp]
        ));
    }
}

#[test]
#[serial_test::serial(client_report)]
fn missing_malformed_unknown_or_wrong_body_ack_never_certifies_a_page() {
    let _guard = SNAPSHOT_SYNC_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    for case in ["missing", "malformed", "unknown", "count", "overlap"] {
        let items = items(3);
        let mut ledger = progress();
        let mut accepted = 0;
        let error = upload_resumable_batches_with_body_witness(
            &items,
            "codex",
            &mut ledger,
            &mut accepted,
            |i| i.snapshot_fingerprint.as_str(),
            snapshot_upload_body_witness,
            |batch| {
                let mut ack = response(batch, 1);
                match case {
                    "missing" => {
                        ack.rejected_entities.clear();
                    }
                    "malformed" => {
                        ack.accepted_entities[0].snapshot_fingerprint = "bad".into();
                    }
                    "unknown" => {
                        ack.entity_ack_contract = Some("future:v9".into());
                    }
                    "count" => {
                        ack.accepted = 3;
                    }
                    "overlap" => {
                        ack.conflict_entities = ack.unchanged_entities.clone();
                    }
                    _ => unreachable!(),
                }
                ack.validate_entity_ack(&request(batch.to_vec()))?;
                Ok(ack)
            },
            |_| panic!("invalid ACK must not checkpoint"),
        )
        .unwrap_err();
        assert_eq!(
            snapshot_upload_error_class(&error),
            Some(SnapshotUploadErrorClass::BackendResponse),
            "{case}"
        );
        assert!(upload_failure_diagnostic(&error).starts_with("kind=backend_response"));
        assert_eq!(accepted, 0);
        assert!(ledger.accepted_body_witnesses.is_empty());
        assert!(ledger.quarantined_fingerprints.is_empty());
    }
    // A wrong body witness names its own ref: only that body is set aside,
    // never certified, and its siblings settle from their own exact ACK.
    let items = items(3);
    let mut ledger = progress();
    let mut accepted = 0;
    let mut sends = 0;
    let mut refused = None;
    let outcome = upload_resumable_batches_with_body_witness(
        &items,
        "codex",
        &mut ledger,
        &mut accepted,
        |i| i.snapshot_fingerprint.as_str(),
        snapshot_upload_body_witness,
        |batch| {
            sends += 1;
            let mut ack = response(batch, 0);
            if sends == 1 {
                // `response` reverses order: accepted_entities[0] is batch[1].
                ack.accepted_entities[0].body_witness_digest = Some("0".repeat(64));
                refused = Some(batch[1].clone());
            }
            ack.validate_entity_ack(&request(batch.to_vec()))?;
            Ok(ack)
        },
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(outcome, ResumableUploadResult::deferred(1, 0));
    assert_eq!(sends, 2);
    assert_eq!(accepted, 2);
    let refused = refused.unwrap().snapshot_fingerprint;
    assert!(!ledger.accepted_body_witnesses.contains_key(&refused));
    assert_eq!(
        ledger.quarantined_fingerprints[&refused].disposition,
        SnapshotQuarantineDisposition::RetryPending
    );
    assert_eq!(ledger.quarantined_fingerprints.len(), 1);
    for item in items.iter().filter(|i| i.snapshot_fingerprint != refused) {
        assert_eq!(
            ledger
                .accepted_body_witnesses
                .get(&item.snapshot_fingerprint),
            Some(&snapshot_upload_body_witness(item))
        );
    }
}

#[test]
#[serial_test::serial(client_report)]
fn exact_ack_survives_later_timeout_and_changed_body_stays_owed() {
    let _guard = SNAPSHOT_SYNC_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut items = items(51);
    let mut ledger = progress();
    let mut accepted = 0;
    let mut pages = 0;
    let error = upload_resumable_batches_with_body_witness(
        &items,
        "codex",
        &mut ledger,
        &mut accepted,
        |i| i.snapshot_fingerprint.as_str(),
        snapshot_upload_body_witness,
        |batch| {
            pages += 1;
            if pages == 2 {
                return Err(anyhow!("synthetic timeout before ACK"));
            }
            let ack = response(batch, 0);
            ack.validate_entity_ack(&request(batch.to_vec()))?;
            Ok(ack)
        },
        |_| Ok(()),
    )
    .unwrap_err();
    assert!(error.to_string().contains("synthetic timeout"));
    assert_eq!(accepted, 50);
    assert_eq!(ledger.accepted_body_witnesses.len(), 50);
    let settled = items
        .iter_mut()
        .find(|i| {
            ledger
                .accepted_fingerprints
                .contains(&i.snapshot_fingerprint)
        })
        .unwrap();
    let old = snapshot_upload_body_witness(settled);
    // A hash-neutral body change must not inherit another body's ACK.
    change_witnessed_body(settled);
    assert_ne!(snapshot_upload_body_witness(settled), old);
    assert!(!ledger.contains_body(
        &settled.snapshot_fingerprint,
        &snapshot_upload_body_witness(settled)
    ));
}

#[test]
#[serial_test::serial(client_report)]
fn reason_vocabulary_never_echoes_response_detail_or_unknown_reason() {
    let _guard = SNAPSHOT_SYNC_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let items = items(1);
    let mut ack = response(&items, 1);
    assert_eq!(
        ack.rejected_entities[0].safe_reason(),
        "usage_accounting_authority_downgrade"
    );
    ack.rejected_entities[0].reason = "secret /customer/path".into();
    assert_eq!(ack.rejected_entities[0].safe_reason(), "other");
}

#[test]
#[serial_test::serial(client_report)]
fn terminal_partial_reports_exact_progress_without_a_clean_success_clock() {
    let _guard = SNAPSHOT_SYNC_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let counts = SyncCounts {
        uploaded_count: 43,
        ..SyncCounts::default()
    };
    let partial = collector_status_request(
        "h357-synthetic-only",
        CollectorStatus {
            source: SnapshotSource::Codex,
            machine_id: "synthetic",
            scan_started_at: "2026-10-12T00:00:00Z",
            counts,
            state: deferred_entity_state(false),
        },
        false,
    )
    .unwrap();
    assert_eq!(partial.last_uploaded_count, 43);
    assert_eq!(partial.last_error_code.as_deref(), Some("server_error"));
    assert!(partial.last_success_at.is_none());
    assert!(partial.last_scan_finished_at.is_some());
    let clean = collector_status_request(
        "h357-synthetic-only",
        CollectorStatus {
            source: SnapshotSource::Codex,
            machine_id: "synthetic",
            scan_started_at: "2026-10-12T00:00:00Z",
            counts: SyncCounts {
                census_complete: true,
                ..SyncCounts::default()
            },
            state: CollectorState::Success,
        },
        false,
    )
    .unwrap();
    assert!(clean.last_error_code.is_none());
    assert_eq!(clean.last_success_at, clean.last_scan_finished_at);
}

/// [regress] Server-permanent exact bodies cannot resend after restart,
/// even when version-only witness normalization needs a diagnostic save.
#[test]
#[serial_test::serial(client_report)]
fn permanent_exact_body_survives_retirement_epoch_restart_and_premature_timer() {
    let _guard = SNAPSHOT_SYNC_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let items = items(1);
    let item = &items[0];
    let fp = item.snapshot_fingerprint.clone();
    let body = snapshot_upload_body_witness(item);
    let mut ledger = progress();
    ledger.quarantine_permanent_body(&fp, &body, "usage_accounting_authority_downgrade");
    assert!(!ledger.accepted_fingerprints.contains(&fp));
    assert_eq!(
        ledger.quarantined_fingerprints[&fp].disposition,
        SnapshotQuarantineDisposition::UnprovenTerminal
    );
    let dir = std::env::temp_dir().join(format!(
        "ottto-h359-{}-{}",
        std::process::id(),
        current_unix_seconds()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (_route, index_path, path, mut ledger) = routed_ledger(&dir, ledger);
    ledger.save(&path).unwrap();
    ledger.finish_cycle(&path).unwrap();
    let mut witness = snapshot_quarantine_witness(SnapshotSource::Codex);
    witness.collector_version = "synthetic-new-parser-release".into();
    let mut restarted = reload_ledger(&index_path, witness.clone());
    assert!(restarted.contains_body(&fp, &body));
    restarted.prepare_historical_replay("synthetic-next-replay");
    let mut stale = crate::snapshots::snapshot_quarantine_record(SnapshotSource::Codex);
    stale.upload_body_witness = Some(body.clone());
    stale.retry_after_unix_seconds = 0; // Earlier deadline cannot revoke server permanence.
    let stale_index = BTreeMap::from([(fp.clone(), stale)]);
    assert!(restarted.prepare_quarantine_retries(&stale_index));
    assert!(restarted.active_quarantine_retries.is_empty());
    assert_eq!(restarted.quarantined_fingerprints[&fp].witness, witness);
    assert_eq!(
        restarted.quarantined_fingerprints[&fp].failed_reconstruction_count,
        MAX_SNAPSHOT_RECONSTRUCTION_FAILURES
    );
    assert_eq!(
        restarted.quarantined_fingerprints[&fp].retry_after_unix_seconds,
        0
    );
    assert!(!restarted.prepare_quarantine_retries(&stale_index));
    // A replay can also have no surviving index quarantine to normalize.
    restarted.quarantined_fingerprints.clear();
    let mut accepted = 0;
    let outcome = upload_resumable_batches_with_body_witness(
        &items,
        "codex",
        &mut restarted,
        &mut accepted,
        |i| i.snapshot_fingerprint.as_str(),
        snapshot_upload_body_witness,
        |_| panic!("server-permanent exact body cannot resend"),
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(outcome, ResumableUploadResult::Rejected { count: 1 });
    assert_eq!(accepted, 0);
    assert_eq!(
        restarted.quarantined_fingerprints[&fp].disposition,
        SnapshotQuarantineDisposition::UnprovenTerminal
    );
    assert_eq!(
        restarted.quarantined_fingerprints[&fp]
            .upload_body_witness
            .as_deref(),
        Some(body.as_str())
    );
    let mut changed = item.clone();
    change_witnessed_body(&mut changed);
    let outcome = upload_resumable_batches_with_body_witness(
        &[changed],
        "codex",
        &mut restarted,
        &mut accepted,
        |i| i.snapshot_fingerprint.as_str(),
        snapshot_upload_body_witness,
        |batch| {
            let ack = response(batch, 0);
            ack.validate_entity_ack(&request(batch.to_vec()))?;
            Ok(ack)
        },
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(outcome, ResumableUploadResult::Completed);
    assert_eq!(accepted, 1);
    assert!(restarted.permanent_rejections.is_empty());
    // Same on-disk file cannot suppress another destination/account's candidate.
    let another = super::tests::load_routed_progress(
        &ScanIndex::load(&index_path).unwrap(),
        &index_path,
        &"b".repeat(64),
        witness,
    );
    assert!(!another.contains_body(&fp, &body));
    std::fs::remove_dir_all(dir).unwrap();
}

/// Refuse every body of a two-item page with `reason` through the real upload.
fn h359_all_rejected(reason: &str) -> (SnapshotUploadProgress, ResumableUploadResult, u64) {
    let items = items(2);
    let mut ledger = progress();
    let mut accepted = 0;
    let outcome = upload_resumable_batches_with_body_witness(
        &items,
        "codex",
        &mut ledger,
        &mut accepted,
        |i| i.snapshot_fingerprint.as_str(),
        snapshot_upload_body_witness,
        |batch| {
            let ack = response_with_reason(batch, 2, reason);
            ack.validate_entity_ack(&request(batch.to_vec()))?;
            Ok(ack)
        },
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(outcome, ResumableUploadResult::Rejected { count: 2 });
    assert_eq!(accepted, 0);
    assert!(ledger.accepted_fingerprints.is_empty());
    (ledger, outcome, accepted)
}

/// A non-dominated refusal pins the error path through the production
/// chooser; the dominated twin is below.
#[test]
#[serial_test::serial(client_report)]
fn all_rejected_is_finished_transport_with_incomplete_health_and_no_success_clock() {
    let _guard = SNAPSHOT_SYNC_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let (ledger, _, accepted) = h359_all_rejected("invalid");
    let now = Instant::now();
    let mut cadence = SourceCadence::new(CadenceConfig::cost_first(SNAPSHOT_SYNC_INTERVAL));
    for _ in 0..8 {
        cadence.record_scan_failure(now);
    }
    // Finish records every finished cycle this way (pinned end to end by the
    // real-finish entity-conflict test).
    cadence.record_scan_success(now, accepted);
    assert_eq!(cadence.state(), ottto_protocol::LocalCollectorState::Idle);
    let status = collector_status_request(
        "h359-synthetic",
        CollectorStatus {
            source: SnapshotSource::Codex,
            machine_id: "synthetic",
            scan_started_at: "2026-10-12T00:00:00Z",
            counts: SyncCounts::default(),
            state: refused_entity_state(true, PermanentRefusalCounts::of(&ledger), true),
        },
        true,
    )
    .unwrap();
    assert_eq!(status.last_uploaded_count, 0);
    assert!(status.last_success_at.is_none());
    assert_eq!(
        status.last_error_code.as_deref(),
        Some("backend_validation_error")
    );
}

/// Twin of the test above: the same all-refused page with a dominated reason
/// goes through the settled-residue chooser instead of the error path.
#[test]
#[serial_test::serial(client_report)]
fn all_dominated_rejected_reports_the_settled_residue_state() {
    let _guard = SNAPSHOT_SYNC_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let (ledger, _, _) = h359_all_rejected(DOMINATED_DOWNGRADE);
    let refusals = PermanentRefusalCounts::of(&ledger);
    assert_eq!(
        refusals,
        PermanentRefusalCounts {
            total: 2,
            dominated: 2,
            ..PermanentRefusalCounts::default()
        }
    );
    assert_eq!(
        reported_code(refused_entity_state(true, refusals, true)),
        None
    );
    assert_eq!(
        reported_code(refused_entity_state(true, refusals, false)),
        Some("backend_validation_error"),
        "an unsettled cycle keeps the error path"
    );
}

#[test]
#[serial_test::serial(client_report)]
fn unrelated_refusal_never_blocks_a_healthy_exact_probe_page() {
    let _guard = SNAPSHOT_SYNC_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let all = items(2);
    let mut ledger = progress();
    ledger.quarantine_permanent_body(
        &all[0].snapshot_fingerprint,
        &snapshot_upload_body_witness(&all[0]),
        "usage_accounting_authority_downgrade",
    );
    let mut accepted = 0;
    let outcome = upload_resumable_batches_with_body_witness(
        &all[1..],
        "codex",
        &mut ledger,
        &mut accepted,
        |i| i.snapshot_fingerprint.as_str(),
        snapshot_upload_body_witness,
        |batch| {
            let ack = response(batch, 0);
            ack.validate_entity_ack(&request(batch.to_vec()))?;
            Ok(ack)
        },
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(outcome, ResumableUploadResult::Completed);
    assert_eq!(accepted, 1);
    assert_eq!(ledger.permanent_rejections.len(), 1);
}

/// A loopback receiver answering `attempts` POSTs with `body`; it returns the
/// request bodies it received.
fn serve_batch_reply(
    body: String,
    attempts: usize,
) -> (String, std::thread::JoinHandle<Vec<Vec<u8>>>) {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        let mut posts = Vec::new();
        for _ in 0..attempts {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = BufReader::new(&mut stream);
            let mut line = String::new();
            let mut length = 0;
            loop {
                line.clear();
                assert_ne!(request.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    length = value.trim().parse::<u64>().unwrap();
                }
            }
            let mut post = Vec::new();
            assert_eq!(
                request.take(length).read_to_end(&mut post).unwrap() as u64,
                length
            );
            posts.push(post);
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
        posts
    });
    (url, server)
}

#[test]
#[serial_test::serial(client_report)]
fn malformed_http200_is_typed_backend_response_not_network_failure() {
    let _guard = SNAPSHOT_SYNC_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let (url, server) = serve_batch_reply(r#"{"accepted":"secret /customer/path"}"#.into(), 1);
    let client = SnapshotApiClient::new(url);
    let error = client
        .upload_batch("synthetic-only", &request(items(1)), false)
        .unwrap_err();
    server.join().unwrap();
    assert!(!format!("{error:#}").contains("secret"));
    assert!(!format!("{error:?}").contains("/customer/path"));
    assert_eq!(
        snapshot_upload_error_class(&error),
        Some(SnapshotUploadErrorClass::BackendResponse)
    );
    assert_eq!(
        upload_failure_diagnostic(&error),
        "kind=backend_response, detail=snapshot batch response could not be decoded"
    );
}

/// [behaviour] A decoded reply needs a valid ACK to return success, and a
/// successful page needs a durable save to resume without reoffering its bodies.
#[test]
#[serial_test::serial(client_report)]
fn batch_ack_boundary_keeps_receipts_and_credits_only_saved_exact_bodies() {
    use crate::snapshots::start_verdict_store;
    use crate::upload_receipts::{private_rows_for_test, read};
    use ottto_protocol::UploadReceiptOutcomeV1::{Partial, Rejected};
    use serde_json::{json, Value};

    let _guard = SNAPSHOT_SYNC_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let offered = items(3);
    let mixed = response(&offered, 1);
    let entity_json = |entity: &SnapshotEntityRef| {
        json!({
            "source_session_id": entity.source_session_id,
            "snapshot_fingerprint": entity.snapshot_fingerprint,
            "body_witness_version": entity.body_witness_version,
            "body_witness_digest": entity.body_witness_digest,
        })
    };
    let rejected = &mixed.rejected_entities[0];
    let mixed_json = json!({
        "accepted": mixed.accepted,
        "disabled": false,
        "entity_ack_contract": mixed.entity_ack_contract,
        "accepted_entities": [entity_json(&mixed.accepted_entities[0])],
        "unchanged_entities": [entity_json(&mixed.unchanged_entities[0])],
        "rejected_entities": [{
            "source_session_id": rejected.source_session_id,
            "snapshot_fingerprint": rejected.snapshot_fingerprint,
            "reason": rejected.reason,
            "detail": rejected.detail,
            "permanent": rejected.permanent,
        }],
    });
    let mut wrong_witness = mixed_json.clone();
    wrong_witness["unchanged_entities"][0]["body_witness_digest"] = json!("0".repeat(64));
    let empty_disabled = json!({"accepted": 0, "disabled": true});
    let mut disabled_with_outcomes = empty_disabled.clone();
    disabled_with_outcomes["unchanged_entities"] = mixed_json["unchanged_entities"].clone();
    let expected_credit = offered[..2]
        .iter()
        .map(|item| {
            (
                item.snapshot_fingerprint.clone(),
                snapshot_upload_body_witness(item),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let no_credit = BTreeMap::new();
    let machine_id = request(Vec::<SnapshotItem>::new()).machine_id;
    let poison_scope = crate::test_scratch::unique_name("exact-ack-boundary");

    for (case, body, receipt_outcome) in [
        ("malformed", "{".into(), Rejected),
        ("wrong witness", wrong_witness.to_string(), Partial),
        ("mixed", mixed_json.to_string(), Partial),
        ("disabled", empty_disabled.to_string(), Rejected),
        (
            "disabled with outcomes",
            disabled_with_outcomes.to_string(),
            Rejected,
        ),
        ("failed save", mixed_json.to_string(), Partial),
    ] {
        let dir = crate::test_scratch::ScratchDir::canonical("exact-ack-boundary");
        let (_route, index_path, path, mut ledger) = routed_ledger(&dir, progress());
        ledger.save(&path).unwrap();
        let namespace = ledger.destination_namespace_hash.clone();
        let attempts = if case == "failed save" { 2 } else { 1 };
        let (url, server) = serve_batch_reply(body, attempts);
        let destination = start_verdict_store::destination(&namespace, &url, &machine_id);
        let client = SnapshotApiClient::new(url)
            .with_receipt_state_dir(dir.to_path_buf())
            .with_receipt_destination_namespace(namespace);
        let mut accepted = 0;
        let valid_mixed = matches!(case, "mixed" | "failed save");

        for attempt in 1..=attempts {
            let fail_save = case == "failed save" && attempt == 1;
            crate::snapshot_client::BODY_WITNESS_REFUSALS.with(|lines| lines.borrow_mut().clear());
            // Settle one page so the retry driver's isolation of named items
            // cannot turn the original failed ACK into a successful retry.
            let outcome = attempt_snapshot_page(
                &offered,
                &[0, 1, 2],
                &poison_scope,
                &mut ledger,
                &mut accepted,
                &|item| item.snapshot_fingerprint.as_str(),
                &snapshot_upload_body_witness,
                &|item| Some(item.source_session_id.as_str()),
                &mut |batch| client.upload_batch("synthetic-only", &request(batch.to_vec()), false),
                &mut |state| {
                    if fail_save {
                        Err(anyhow!("synthetic checkpoint save failure"))
                    } else {
                        state.save(&path)
                    }
                },
            );
            if fail_save {
                let error = outcome.unwrap_err();
                assert_eq!(
                    error
                        .downcast_ref::<SnapshotLocalStateRejected>()
                        .map(|error| error.operation),
                    Some("save upload checkpoint")
                );
            } else if valid_mixed {
                assert!(
                    matches!(outcome, Ok(SnapshotPageOutcome::Settled { .. })),
                    "{case}: {outcome:?}"
                );
            } else if case == "disabled" {
                assert!(
                    matches!(outcome, Ok(SnapshotPageOutcome::Disabled(None))),
                    "{outcome:?}"
                );
            } else {
                let error = outcome.expect_err(case);
                let rejected = error
                    .downcast_ref::<SnapshotAckRejected>()
                    .unwrap_or_else(|| panic!("{case}: {error:?}"));
                match case {
                    "malformed" => assert_eq!(
                        rejected.reason,
                        "snapshot batch response could not be decoded"
                    ),
                    "disabled with outcomes" => assert_eq!(
                        rejected.reason,
                        "disabled snapshot response contains entity outcomes"
                    ),
                    _ => {}
                }
                assert_eq!(
                    error
                        .downcast_ref::<RefusedSnapshotIndexes>()
                        .map(|named| named.0.as_slice()),
                    (case == "wrong witness").then_some(&[1][..]),
                    "{case}"
                );
                // One validation: one diagnostic for the one refused witness.
                assert_eq!(
                    crate::snapshot_client::BODY_WITNESS_REFUSALS
                        .with(|lines| lines.borrow().len()),
                    usize::from(case == "wrong witness"),
                    "{case}"
                );
            }

            let public = read(&dir, 10, None, None).unwrap();
            assert_eq!(public.receipts.len(), attempt, "{case}");
            assert_eq!(public.receipts[0].outcome, receipt_outcome, "{case}");
            assert_eq!(public.receipts[0].http_status, Some(200), "{case}");
            let private = private_rows_for_test(&dir);
            assert_eq!(private.len(), attempt, "{case}");
            assert_eq!(
                private
                    .last()
                    .unwrap()
                    .get("validated_evidence")
                    .is_some_and(Value::is_object),
                valid_mixed,
                "{case}"
            );
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            let verdicts = start_verdict_store::load(&dir, &destination, now);
            for (index, item) in offered.iter().enumerate() {
                assert_eq!(
                    verdicts
                        .lookup("codex", &item.source_session_id, now)
                        .is_some(),
                    valid_mixed && index < 2,
                    "{case}, item {index}"
                );
            }

            ledger = reload_ledger(
                &index_path,
                snapshot_quarantine_witness(SnapshotSource::Codex),
            );
            let settled = valid_mixed && !fail_save;
            assert_eq!(accepted, if settled { mixed.accepted } else { 0 }, "{case}");
            assert_eq!(
                &ledger.accepted_body_witnesses,
                if settled {
                    &expected_credit
                } else {
                    &no_credit
                },
                "{case}"
            );
            // The saved permanent refusal also suppresses a reoffer.
            for item in &offered {
                assert_eq!(
                    ledger.contains_body(
                        &item.snapshot_fingerprint,
                        &snapshot_upload_body_witness(item)
                    ),
                    settled,
                    "{case}"
                );
            }
            if fail_save {
                // The owed page is selected again from the reloaded ledger.
                let mut offered_again = Vec::new();
                let _ = upload_resumable_batches_with_body_witness(
                    &offered,
                    &crate::test_scratch::unique_name("exact-ack-boundary-probe"),
                    &mut ledger.clone(),
                    &mut 0,
                    |item| item.snapshot_fingerprint.as_str(),
                    snapshot_upload_body_witness,
                    |batch| {
                        offered_again
                            .extend(batch.iter().map(|item| item.snapshot_fingerprint.clone()));
                        Err(anyhow!("selection probe"))
                    },
                    |_| Ok(()),
                );
                // The uploader orders bodies by batch class; the set is what counts.
                let mut expected = offered
                    .iter()
                    .map(|item| item.snapshot_fingerprint.clone())
                    .collect::<Vec<_>>();
                expected.sort();
                offered_again.sort();
                assert_eq!(offered_again, expected);
            }
        }
        if case == "failed save" {
            let outcome = upload_resumable_batches_with_body_witness(
                &offered,
                &poison_scope,
                &mut ledger,
                &mut accepted,
                |item| item.snapshot_fingerprint.as_str(),
                snapshot_upload_body_witness,
                |_| panic!("the saved page must not be offered again"),
                |state| state.save(&path),
            )
            .unwrap();
            assert_eq!(outcome, ResumableUploadResult::Rejected { count: 1 });
            assert_eq!(accepted, mixed.accepted);
        }
        let posts = server.join().unwrap();
        if case == "failed save" {
            assert_eq!(posts[0], posts[1], "the owed page is resent byte for byte");
        }
    }
    retain_counted_poison_fingerprints(&poison_scope, &BTreeSet::new());
    assert_receipt_residue_does_not_change_exact_ack_or_restart();
}

fn assert_receipt_residue_does_not_change_exact_ack_or_restart() {
    use crate::snapshots::{
        e2_pipeline_scan_fixture::E2ScanFixture, finalize_scan_after_policy,
        sampled_scan::transition_fixture as oracle, scan_index_persistence::Source,
        StateV2ColdSession,
    };
    use crate::upload_receipts::{self, LEGACY_RECEIPT_JSON};
    use serde_json::json;

    const SOURCE: SnapshotSource = SnapshotSource::Codex;
    let root = crate::test_scratch::ScratchDir::canonical("exact-ack-transcripts");
    // Use the same physical transcript in both arms so the initial POSTs can
    // be compared byte for byte.
    let roots = [root.to_path_buf()];
    std::fs::write(
        root.join("rollout-2026-10-27T07-00-00-019e5a00-0000-7000-8000-00000000000a.jsonl"),
        concat!(
            r#"{"timestamp":"2026-10-27T07:00:00Z","type":"session_meta","payload":{"id":"019e5a00-0000-7000-8000-00000000000a","timestamp":"2026-10-27T06:59:00Z","creator_user_id":"synthetic-user","creator_account_id":"synthetic-workspace"}}"#,
            "\n",
            r#"{"timestamp":"2026-10-27T07:30:00Z","type":"event_msg","payload":{"type":"token_count","info":{"model":"gpt-5.2","total_token_usage":{"input_tokens":100,"cached_input_tokens":50,"output_tokens":10},"last_token_usage":{"input_tokens":100,"cached_input_tokens":50,"output_tokens":10}}}}"#,
            "\n",
        ),
    )
    .unwrap();

    let [(clean_posts, clean_credit, clean_quiet), (ring_posts, ring_credit, ring_quiet)] =
        [false, true].map(|legacy_ring| {
            let dir = crate::test_scratch::ScratchDir::canonical("exact-ack-restart");
            let legacy = dir.join("snapshot_upload_receipts.json");
            if legacy_ring {
                std::fs::write(&legacy, LEGACY_RECEIPT_JSON).unwrap();
            }
            assert!(!upload_receipts::upload_history_path(&dir).exists());
            let page = |prior| {
                let (mut index, mut scan, modes) =
                    E2ScanFixture::default().scan_other(SOURCE, &roots, &dir, prior, true);
                index.bind_session_accounts(SOURCE, "synthetic", &mut scan.snapshots, &[]);
                apply_upload_policy(SOURCE, &mut scan.snapshots, SnapshotUploadPolicy::default());
                finalize_scan_after_policy(SOURCE, &mut scan, &mut index);
                scan.finish_codex_capture_boundary(&mut index);
                (index, scan, modes)
            };
            let (session, prior) =
                StateV2ColdSession::publish(Source::Codex, &ScanIndex::default(), &dir);
            let (path, mut ledger) =
                super::tests::routed_progress(&prior, session.path(), progress());
            let (mut index, scan, _) = page(prior);
            let offered = scan.snapshots;
            assert_eq!(offered.len(), 1);
            let entity = reference(&offered[0]);
            assert!(entity.body_witness_digest.is_some());
            let (url, server) = serve_batch_reply(
                json!({
                    "accepted": 1,
                    "disabled": false,
                    "entity_ack_contract": crate::snapshots::SNAPSHOT_ENTITY_ACK_CONTRACT,
                    "accepted_entities": [{
                        "source_session_id": entity.source_session_id,
                        "snapshot_fingerprint": entity.snapshot_fingerprint,
                        "body_witness_version": entity.body_witness_version,
                        "body_witness_digest": entity.body_witness_digest,
                        "head_etag": "e".repeat(64),
                    }],
                })
                .to_string(),
                1,
            );
            let client = SnapshotApiClient::new(url)
                .with_receipt_state_dir(dir.to_path_buf())
                .with_receipt_destination_namespace(ledger.destination_namespace_hash.clone());
            let scope = crate::test_scratch::unique_name("exact-ack-restart");
            let mut accepted = 0;
            let outcome = upload_resumable_batches_with_body_witness(
                &offered,
                &scope,
                &mut ledger,
                &mut accepted,
                |item| item.snapshot_fingerprint.as_str(),
                snapshot_upload_body_witness,
                |batch| client.upload_batch("synthetic-only", &request(batch.to_vec()), false),
                |state| state.save(&path),
            )
            .unwrap();
            assert_eq!(outcome, ResumableUploadResult::Completed);
            assert_eq!(accepted, 1);
            let posts = server.join().unwrap();
            let receipts = upload_receipts::read(&dir, 10, None, None).unwrap();
            assert_eq!(receipts.receipts.len(), 1);
            if legacy_ring {
                assert_eq!(std::fs::read(&legacy).unwrap(), LEGACY_RECEIPT_JSON);
            }

            index.record_accepted_snapshot_fingerprints(&ledger.accepted_fingerprints);
            // Cold reload of a settled singleton.
            let prior = session.save_reload(&mut index);
            let mut saved = reload_ledger(session.path(), snapshot_quarantine_witness(SOURCE));
            assert_eq!(
                saved.destination_namespace_hash,
                ledger.destination_namespace_hash
            );
            assert!(saved.contains_body(
                &offered[0].snapshot_fingerprint,
                &snapshot_upload_body_witness(&offered[0])
            ));
            assert_eq!(
                saved.accepted_body_witnesses,
                ledger.accepted_body_witnesses
            );
            let (((_, quiet, modes), io), rows) =
                crate::local_resource_diagnostics::capture(|| {
                    oracle::observe_codex_quiet(|| page(prior.clone()))
                });
            assert!(
                quiet.census_complete,
                "quiet restart must complete the census"
            );
            // A singleton's metadata-only no-op is counted as a selection Skip.
            let counts = &rows
                .iter()
                .find(|row| row["stage"] == "native_collection_page")
                .unwrap()["counts"];
            assert_eq!(counts["page_selection"]["skipped"], 1);

            let mut result = oracle::scan_money(SOURCE, &prior, &quiet);
            result.mode = oracle::Mode::Restart;
            result.modes = modes;
            result.io = io;
            let outcome = upload_resumable_batches_with_body_witness(
                &quiet.snapshots,
                &scope,
                &mut saved,
                &mut accepted,
                |item| item.snapshot_fingerprint.as_str(),
                snapshot_upload_body_witness,
                |_| panic!("quiet restart offered another body"),
                |_| panic!("quiet restart wrote upload progress"),
            )
            .unwrap();
            assert_eq!(outcome, ResumableUploadResult::Completed);
            assert_eq!(accepted, 1);
            (posts, saved.accepted_body_witnesses, result)
        });
    assert_eq!(ring_posts, clean_posts);
    assert_eq!(ring_credit, clean_credit);
    // The settled Codex singleton reuses its physical stamp with zero samples.
    assert_eq!(
        ring_quiet.io.identity_sample_calls,
        clean_quiet.io.identity_sample_calls
    );
    assert_eq!(clean_quiet.io.identity_sample_calls, Some(0));
    for quiet in [&clean_quiet, &ring_quiet] {
        oracle::money_oracle::assert_quiet_restart_zero_bytes(quiet);
    }
}

#[test]
#[serial_test::serial(client_report)]
fn refused_cache_probe_settles_without_head_and_healthy_sibling_continues() {
    let _guard = SNAPSHOT_SYNC_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let probes = items(2);
    let mut snapshots = probes.clone();
    for item in &mut snapshots {
        item.cache_observations = Some(crate::snapshots::cache_observations::CacheObservations {
            schema_version: 1,
            operations: Vec::new(),
            coverage: "complete".into(),
            omitted_observation_count: None,
            full_replacement: false,
        });
    }
    let mut ledger = progress();
    let rejected_fp = probes[1].snapshot_fingerprint.clone();
    let mut calls = Vec::new();
    bootstrap_cache_heads(
        &probes,
        "h359-probes",
        &mut ledger,
        |batch, cas| {
            calls.push((batch.len(), cas));
            let rejected = batch
                .iter()
                .filter(|i| i.snapshot_fingerprint == rejected_fp)
                .count();
            // `response` rejects the batch tail; batch order follows the
            // fingerprints, so put the refused probe last explicitly.
            let mut ordered = batch.to_vec();
            ordered.sort_by_key(|i| i.snapshot_fingerprint == rejected_fp);
            let mut ack = response(&ordered, rejected);
            if cas {
                set_head_etags(&mut ack, |_| "e".repeat(64));
            }
            ack.validate_entity_ack_with_head_cas(&request(batch.to_vec()), cas)?;
            Ok(ack)
        },
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(calls, [(2, false), (1, true)]);
    assert!(!ledger
        .accepted_cache_heads
        .contains_key(&cache_session_key(&probes[1].source_session_id)));
    apply_bootstrapped_cache_heads("codex", &mut snapshots, &ledger).unwrap();
    assert!(snapshots[0].cache_observations.is_some());
    assert_eq!(snapshots[0].cache_base_head_etag, Some("e".repeat(64)));
    assert!(snapshots[1].cache_observations.is_none());
    assert!(snapshots[1].cache_base_head_etag.is_none());
    assert_eq!(
        snapshot_upload_body_witness(&snapshots[1]),
        snapshot_upload_body_witness(&probes[1])
    );
    let mut accepted = 0;
    let outcome = upload_resumable_batches_with_body_witness(
        &snapshots,
        "h359-probes",
        &mut ledger,
        &mut accepted,
        |i| i.snapshot_fingerprint.as_str(),
        snapshot_upload_body_witness,
        |batch| {
            assert_eq!(batch.len(), 1);
            assert_ne!(batch[0].snapshot_fingerprint, rejected_fp);
            let mut ack = response(batch, 0);
            set_head_etags(&mut ack, |_| "e".repeat(64));
            ack.validate_entity_ack_with_head_cas(&request(batch.to_vec()), true)?;
            Ok(ack)
        },
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(outcome, ResumableUploadResult::Rejected { count: 1 });
    assert_eq!(accepted, 1);
    let mut restarted: SnapshotUploadProgress =
        serde_json::from_slice(&serde_json::to_vec(&ledger).unwrap()).unwrap();
    // Same refused probe completes without a request even after restart.
    bootstrap_cache_heads(
        &probes[1..],
        "h359-probes",
        &mut restarted,
        |_, _| panic!("unchanged refused probe cannot resend"),
        |_| Ok(()),
    )
    .unwrap();
    let mut changed = probes[1].clone();
    change_witnessed_body(&mut changed);
    assert!(!restarted.contains_body(&rejected_fp, &snapshot_upload_body_witness(&changed)));
    // Missing proof without an exact refusal still fails closed.
    let mut missing = snapshots[0].clone();
    missing.cache_base_head_etag = None;
    assert!(apply_bootstrapped_cache_heads("codex", &mut [missing], &progress()).is_err());
}

/// The same entity with an additive cache patch that needs a predecessor head.
fn with_cache(item: &SnapshotItem) -> SnapshotItem {
    let mut item = item.clone();
    item.cache_observations = Some(crate::snapshots::cache_observations::CacheObservations {
        schema_version: 1,
        operations: Vec::new(),
        coverage: "complete".into(),
        omitted_observation_count: None,
        full_replacement: false,
    });
    item
}

fn index_entry(source_file_fingerprint: &str) -> crate::snapshots::ScanIndexEntry {
    crate::snapshots::ScanIndexEntry {
        codex_fragment: None,
        size_bytes: 1,
        modified_unix_seconds: 1,
        modified_unix_nanos: Some(1),
        source_file_fingerprint: source_file_fingerprint.into(),
        last_snapshot_fingerprint: Some("3".repeat(64)),
        last_upload_body_witness: None,
        scan_identity_version: None,
        codex_joined_member_set: None,
        codex_captured_joined_member_set: None,
        codex_sent_counts: None,
        codex_protected_owner: None,
        codex_applied_tier_receipt: None,
        codex_applied_tier_receipt_required: false,
        codex_captured_tier_receipt: None,
        codex_captured_tier_receipt_required: false,
        codex_captured_uncommitted: false,
        codex_counting_v2: false,
        codex_counting_owner: None,
        effective_upload_body_witness_revision: 0,
        opened_changed_nanos: 0,
        opened_birth_nanos: 0,
        upload_context_receipt: None,
        withheld: false,
    }
}

#[test]
#[serial_test::serial(client_report)]
fn quarantined_probe_carries_exact_held_body_without_request() {
    let _guard = SNAPSHOT_SYNC_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    for disposition in [
        SnapshotQuarantineDisposition::RetryPending,
        SnapshotQuarantineDisposition::SupersededTerminal,
        SnapshotQuarantineDisposition::UnprovenTerminal,
    ] {
        let probes = items(1);
        let fp = probes[0].snapshot_fingerprint.clone();
        let body = snapshot_upload_body_witness(&probes[0]);
        let mut ledger = progress();
        ledger.quarantine_retryable_body(&fp, &body, quarantine_retry_after(&fp));
        let record = ledger.quarantined_fingerprints.get_mut(&fp).unwrap();
        record.disposition = disposition;
        if disposition != SnapshotQuarantineDisposition::RetryPending {
            record.retry_after_unix_seconds = 0;
        }
        if disposition == SnapshotQuarantineDisposition::UnprovenTerminal {
            record.failed_reconstruction_count = MAX_SNAPSHOT_RECONSTRUCTION_FAILURES;
        }
        assert!(snapshot_quarantine_deadline_is_bounded(
            &ledger.quarantined_fingerprints[&fp]
        ));
        assert!(
            cache_head_probe_held(&ledger, &probes[0]),
            "{disposition:?}"
        );
        let deferred = bootstrap_cache_heads(
            &probes,
            "h360-held",
            &mut ledger,
            |_, _| panic!("an exactly held probe body cannot resend"),
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(deferred, 0, "{disposition:?}");
        assert!(ledger.accepted_cache_heads.is_empty());
        let mut snapshots = probes.iter().map(with_cache).collect::<Vec<_>>();
        assert_eq!(
            apply_bootstrapped_cache_heads("codex", &mut snapshots, &ledger)
                .unwrap()
                .len(),
            1,
            "{disposition:?}"
        );
        assert!(snapshots[0].cache_observations.is_none());
        assert!(snapshots[0].cache_base_head_etag.is_none());
        assert_eq!(snapshot_upload_body_witness(&snapshots[0]), body);
        assert!(ledger.contains_body(&fp, &body));
        // The carried body settles through the ordinary uploader's suppression.
        let mut accepted = 0;
        let outcome = upload_resumable_batches_with_body_witness(
            &snapshots,
            "h360-held",
            &mut ledger,
            &mut accepted,
            |i| i.snapshot_fingerprint.as_str(),
            snapshot_upload_body_witness,
            |_| panic!("an exactly held body cannot resend"),
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(outcome, ResumableUploadResult::Completed, "{disposition:?}");
        assert_eq!(accepted, 0);
        assert_eq!(
            ledger.quarantined_fingerprints[&fp].disposition,
            disposition
        );
        assert_eq!(
            ledger.quarantined_fingerprints[&fp]
                .upload_body_witness
                .as_deref(),
            Some(body.as_str())
        );
    }
    // Server permanence of the exact probe bytes dominates a runtime lease.
    let probes = items(1);
    let mut permanent = progress();
    permanent.quarantine_permanent_body(
        &probes[0].snapshot_fingerprint,
        &snapshot_upload_body_witness(&probes[0]),
        "usage_accounting_authority_downgrade",
    );
    permanent
        .active_quarantine_retries
        .insert(probes[0].snapshot_fingerprint.clone());
    assert!(cache_head_probe_held(&permanent, &probes[0]));
}

#[test]
#[serial_test::serial(client_report)]
fn mixed_siblings_held_probe_does_not_block_healthy_head_or_unrelated_page() {
    let _guard = SNAPSHOT_SYNC_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let base = items(2);
    let session = base[0].source_session_id.clone();
    // Same session, a different semantic entity, and different additive bytes.
    let mut held = base[0].clone();
    held.output_tokens += 1;
    change_witnessed_body(&mut held);
    held.snapshot_fingerprint =
        crate::snapshots::snapshot_fingerprint(SnapshotSource::Codex, &held);
    let mut probes = vec![held, base[0].clone(), base[1].clone()];
    probes[0].source_file_fingerprint = Some("1".repeat(64));
    probes[1].source_file_fingerprint = Some("1".repeat(64));
    probes[2].source_file_fingerprint = Some("2".repeat(64));
    let held_fp = probes[0].snapshot_fingerprint.clone();
    let held_body = snapshot_upload_body_witness(&probes[0]);
    assert_eq!(probes[1].source_session_id, session);
    assert_ne!(held_fp, probes[1].snapshot_fingerprint);
    assert_ne!(held_body, snapshot_upload_body_witness(&probes[1]));
    let head_for = |session_id: &str| {
        if session_id == session {
            "1".repeat(64)
        } else {
            "2".repeat(64)
        }
    };
    let dir = std::env::temp_dir().join(format!(
        "ottto-h360-mixed-{}-{}",
        std::process::id(),
        current_unix_seconds()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mut ledger = progress();
    ledger.quarantine_retryable_body(&held_fp, &held_body, quarantine_retry_after(&held_fp));
    let (route, index_path, progress_path, mut ledger) = routed_ledger(&dir, ledger);
    let mut calls = Vec::new();
    let deferred = bootstrap_cache_heads(
        &probes,
        "h360-mixed",
        &mut ledger,
        |batch, cas| {
            assert!(
                batch
                    .iter()
                    .all(|item| item.snapshot_fingerprint != held_fp),
                "held probe bytes never resend"
            );
            calls.push((batch.len(), cas));
            let mut ack = response(batch, 0);
            if cas {
                set_head_etags(&mut ack, head_for);
            }
            ack.validate_entity_ack_with_head_cas(&request(batch.to_vec()), cas)?;
            Ok(ack)
        },
        |state| state.save(&progress_path),
    )
    .unwrap();
    assert_eq!(deferred, 0);
    assert_eq!(calls, [(2, false), (2, true)]);
    assert_eq!(
        ledger
            .accepted_cache_heads
            .get(&cache_session_key(&session)),
        Some(&"1".repeat(64))
    );
    assert_eq!(
        ledger
            .accepted_cache_heads
            .get(&cache_session_key(&probes[2].source_session_id)),
        Some(&"2".repeat(64))
    );
    let mut snapshots = probes.iter().map(with_cache).collect::<Vec<_>>();
    assert_eq!(
        apply_bootstrapped_cache_heads("codex", &mut snapshots, &ledger)
            .unwrap()
            .len(),
        1
    );
    // The sibling's fresh session head never authorizes the held entity's bytes.
    assert!(snapshots[0].cache_observations.is_none());
    assert!(snapshots[0].cache_base_head_etag.is_none());
    assert_eq!(snapshot_upload_body_witness(&snapshots[0]), held_body);
    assert!(snapshots[1].cache_observations.is_some());
    assert_eq!(snapshots[1].cache_base_head_etag, Some("1".repeat(64)));
    assert!(snapshots[2].cache_observations.is_some());
    assert_eq!(snapshots[2].cache_base_head_etag, Some("2".repeat(64)));
    let mut accepted = 0;
    let outcome = upload_resumable_batches_with_body_witness(
        &snapshots,
        "h360-mixed",
        &mut ledger,
        &mut accepted,
        |i| i.snapshot_fingerprint.as_str(),
        snapshot_upload_body_witness,
        |batch| {
            assert_eq!(batch.len(), 2);
            for item in batch.iter().copied() {
                assert_ne!(item.snapshot_fingerprint, held_fp);
                assert!(item.cache_observations.is_some());
                assert_eq!(
                    item.cache_base_head_etag,
                    Some(head_for(item.source_session_id.as_str()))
                );
            }
            let mut ack = response(batch, 0);
            set_head_etags(&mut ack, head_for);
            ack.validate_entity_ack_with_head_cas(&request(batch.to_vec()), true)?;
            Ok(ack)
        },
        |state| state.save(&progress_path),
    )
    .unwrap();
    assert_eq!(outcome, ResumableUploadResult::Completed);
    assert_eq!(accepted, 2);
    assert!(ledger.contains_body(&held_fp, &held_body));
    // Session one's file owns both siblings; session two's file is unrelated.
    let mut index = route.clone();
    index
        .files
        .insert("synthetic/s1.jsonl".into(), index_entry(&"1".repeat(64)));
    index
        .files
        .insert("synthetic/s2.jsonl".into(), index_entry(&"2".repeat(64)));
    index.file_snapshot_fingerprints.insert(
        "synthetic/s1.jsonl".into(),
        BTreeSet::from([held_fp.clone(), probes[1].snapshot_fingerprint.clone()]),
    );
    index.file_snapshot_fingerprints.insert(
        "synthetic/s2.jsonl".into(),
        BTreeSet::from([probes[2].snapshot_fingerprint.clone()]),
    );
    let committed = route.clone();
    let checkpoint = checkpoint_partial_snapshot_index(
        &index,
        &committed,
        &ledger,
        &snapshots,
        None,
        &BTreeSet::new(),
        &index_path,
        &progress_path,
        || Ok(()),
    )
    .unwrap();
    assert_eq!(
        checkpoint.files.keys().cloned().collect::<Vec<_>>(),
        ["synthetic/s1.jsonl", "synthetic/s2.jsonl"]
    );
    assert_eq!(
        checkpoint
            .quarantined_snapshot_fingerprints
            .keys()
            .collect::<Vec<_>>(),
        [&held_fp]
    );
    assert_eq!(
        checkpoint.quarantined_snapshot_fingerprints[&held_fp]
            .upload_body_witness
            .as_deref(),
        Some(held_body.as_str())
    );
    // Without exact carriage only the file owning the unsettled bytes waits.
    let mut uncarried = snapshots.clone();
    uncarried[0] = with_cache(&probes[0]);
    // Its own install: the same durable ledger over the same empty graph.
    let other_dir = dir.join("uncarried");
    std::fs::create_dir_all(&other_dir).unwrap();
    let (other, other_index_path, other_progress_path, mut other_ledger) =
        routed_ledger(&other_dir, ledger.clone());
    other_ledger.save(&other_progress_path).unwrap();
    let mut other_index = other.clone();
    other_index.files = index.files.clone();
    other_index.file_snapshot_fingerprints = index.file_snapshot_fingerprints.clone();
    let held_back = checkpoint_partial_snapshot_index(
        &other_index,
        &other,
        &other_ledger,
        &uncarried,
        None,
        &BTreeSet::new(),
        &other_index_path,
        &other_progress_path,
        || Ok(()),
    )
    .unwrap();
    assert_eq!(
        held_back.files.keys().cloned().collect::<Vec<_>>(),
        ["synthetic/s2.jsonl"]
    );
    assert!(held_back.quarantined_snapshot_fingerprints.is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
#[serial_test::serial(client_report)]
fn preflight_rejected_probe_self_quarantines_then_settles_as_held() {
    let _guard = SNAPSHOT_SYNC_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let probes = items(2);
    let oversize_fp = probes[0].snapshot_fingerprint.clone();
    let oversize_body = snapshot_upload_body_witness(&probes[0]);
    let dir = std::env::temp_dir().join(format!(
        "ottto-h360-preflight-{}-{}",
        std::process::id(),
        current_unix_seconds()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (_route, index_path, path, mut ledger) = routed_ledger(&dir, progress());
    let mut calls = Vec::new();
    let deferred = bootstrap_cache_heads(
        &probes,
        "h360-preflight",
        &mut ledger,
        |batch, cas| {
            calls.push((batch.len(), cas));
            if let Some(position) = batch
                .iter()
                .position(|item| item.snapshot_fingerprint == oversize_fp)
            {
                return Err(anyhow::Error::new(SnapshotBatchPreflightRejected {
                    reason: format!("snapshot[{position}] wire body exceeds the item byte limit"),
                }));
            }
            let mut ack = response(batch, 0);
            if cas {
                set_head_etags(&mut ack, |_| "e".repeat(64));
            }
            ack.validate_entity_ack_with_head_cas(&request(batch.to_vec()), cas)?;
            Ok(ack)
        },
        |state| state.save(&path),
    )
    .unwrap();
    assert_eq!(
        deferred, 0,
        "a local preflight hold is not a backend conflict"
    );
    assert_eq!(calls, [(2, false), (1, false), (1, true)]);
    // The self-quarantine is durable before any later cycle relies on it.
    let mut ledger = reload_ledger(
        &index_path,
        snapshot_quarantine_witness(SnapshotSource::Codex),
    );
    assert_eq!(
        ledger.quarantined_fingerprints[&oversize_fp]
            .upload_body_witness
            .as_deref(),
        Some(oversize_body.as_str())
    );
    assert!(cache_head_probe_held(&ledger, &probes[0]));
    let mut snapshots = probes.iter().map(with_cache).collect::<Vec<_>>();
    assert_eq!(
        apply_bootstrapped_cache_heads("codex", &mut snapshots, &ledger)
            .unwrap()
            .len(),
        1
    );
    assert!(snapshots[0].cache_observations.is_none());
    assert_eq!(snapshots[1].cache_base_head_etag, Some("e".repeat(64)));
    // Not yet due: the next cycle spends no request on the held probe.
    let deferred = bootstrap_cache_heads(
        &probes[..1],
        "h360-preflight",
        &mut ledger,
        |_, _| panic!("a not-yet-due local hold cannot resend"),
        |state| state.save(&path),
    )
    .unwrap();
    assert_eq!(deferred, 0);
    // Due: the lease sends the probe once; a repeat preflight failure re-holds it.
    ledger
        .quarantined_fingerprints
        .get_mut(&oversize_fp)
        .unwrap()
        .retry_after_unix_seconds = 0;
    assert!(ledger.prepare_quarantine_retries(&BTreeMap::new()));
    assert!(!cache_head_probe_held(&ledger, &probes[0]));
    let mut retries = 0;
    let deferred = bootstrap_cache_heads(
        &probes[..1],
        "h360-preflight",
        &mut ledger,
        |_, _| {
            retries += 1;
            Err(anyhow::Error::new(SnapshotBatchPreflightRejected {
                reason: "snapshot[0] wire body exceeds the item byte limit".into(),
            }))
        },
        |state| state.save(&path),
    )
    .unwrap();
    assert_eq!((deferred, retries), (0, 1));
    assert!(cache_head_probe_held(&ledger, &probes[0]));
    let mut snapshots = vec![with_cache(&probes[0])];
    assert_eq!(
        apply_bootstrapped_cache_heads("codex", &mut snapshots, &ledger)
            .unwrap()
            .len(),
        1
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
#[serial_test::serial(client_report)]
fn probe_conflict_defers_without_source_abort_and_merges_count() {
    let _guard = SNAPSHOT_SYNC_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let probes = items(2);
    let conflict_fp = probes[0].snapshot_fingerprint.clone();
    let mut ledger = progress();
    let mut calls = Vec::new();
    let deferred = bootstrap_cache_heads(
        &probes,
        "h360-conflict",
        &mut ledger,
        |batch, cas| {
            calls.push((batch.len(), cas));
            let mut ack = response(batch, 0);
            if cas {
                set_head_etags(&mut ack, |_| "e".repeat(64));
                ack.conflict_entities = ack
                    .accepted_entities
                    .iter()
                    .chain(&ack.unchanged_entities)
                    .filter(|reference| reference.snapshot_fingerprint == conflict_fp)
                    .cloned()
                    .collect();
                ack.accepted_entities
                    .retain(|reference| reference.snapshot_fingerprint != conflict_fp);
                ack.unchanged_entities
                    .retain(|reference| reference.snapshot_fingerprint != conflict_fp);
                for reference in &mut ack.conflict_entities {
                    reference.head_etag = None;
                    reference.head_challenge = Some("c".repeat(64));
                }
                ack.accepted -= ack.conflict_entities.len() as u64;
            }
            ack.validate_entity_ack_with_head_cas(&request(batch.to_vec()), cas)?;
            Ok(ack)
        },
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(
        deferred, 0,
        "an isolated conflict keeps custody without pass deferral"
    );
    assert_eq!(calls, [(2, false), (2, true)]);
    assert_eq!(
        ledger.quarantined_fingerprints[&conflict_fp].disposition,
        SnapshotQuarantineDisposition::RetryPending
    );
    assert!(!ledger
        .accepted_cache_heads
        .contains_key(&cache_session_key(&probes[0].source_session_id)));
    let mut snapshots = probes.iter().map(with_cache).collect::<Vec<_>>();
    assert_eq!(
        apply_bootstrapped_cache_heads("codex", &mut snapshots, &ledger)
            .unwrap()
            .len(),
        1
    );
    assert!(snapshots[0].cache_observations.is_none());
    assert_eq!(snapshots[1].cache_base_head_etag, Some("e".repeat(64)));
    let mut accepted = 0;
    let outcome = upload_resumable_batches_with_body_witness(
        &snapshots,
        "h360-conflict",
        &mut ledger,
        &mut accepted,
        |i| i.snapshot_fingerprint.as_str(),
        snapshot_upload_body_witness,
        |batch| {
            assert_eq!(batch.len(), 1);
            assert_ne!(batch[0].snapshot_fingerprint, conflict_fp);
            let mut ack = response(batch, 0);
            set_head_etags(&mut ack, |_| "e".repeat(64));
            ack.validate_entity_ack_with_head_cas(&request(batch.to_vec()), true)?;
            Ok(ack)
        },
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(outcome, ResumableUploadResult::Completed);
    assert_eq!(accepted, 1);
    assert_eq!(
        with_bootstrap_deferred(outcome, deferred),
        ResumableUploadResult::Completed
    );
    // Deferred dominates refusal as in the partitioned uploader.
    assert_eq!(
        with_bootstrap_deferred(ResumableUploadResult::Rejected { count: 2 }, 1),
        ResumableUploadResult::deferred(1, 0)
    );
    assert_eq!(
        with_bootstrap_deferred(ResumableUploadResult::deferred(2, 0), 1),
        ResumableUploadResult::deferred(3, 0)
    );
    // A true deferral beside an isolated refusal still defers the pass.
    assert_eq!(
        with_bootstrap_deferred(ResumableUploadResult::deferred(1, 1), 1),
        ResumableUploadResult::deferred(2, 1)
    );
    assert_eq!(
        with_bootstrap_deferred(ResumableUploadResult::Rejected { count: 2 }, 0),
        ResumableUploadResult::Rejected { count: 2 }
    );
    assert_eq!(
        with_bootstrap_deferred(ResumableUploadResult::Completed, 0),
        ResumableUploadResult::Completed
    );
    assert_eq!(
        with_bootstrap_deferred(
            ResumableUploadResult::Shed {
                retry_after: Some(Duration::from_secs(7))
            },
            1
        ),
        ResumableUploadResult::Shed {
            retry_after: Some(Duration::from_secs(7))
        }
    );
    assert_eq!(
        with_bootstrap_deferred(ResumableUploadResult::Disabled(None), 1),
        ResumableUploadResult::Disabled(None)
    );
    // A probe refused as ordinary mixed usage is held alone and does not
    // defer the pass; the main upload carries its exact quarantined body.
    let mut mixed = progress();
    let deferred = bootstrap_cache_heads(
        &probes,
        "h360-mixed",
        &mut mixed,
        |batch, cas| {
            let mut ack = response(batch, 0);
            if cas {
                set_head_etags(&mut ack, |_| "e".repeat(64));
                ack.accepted_entities
                    .retain(|reference| reference.snapshot_fingerprint != conflict_fp);
                ack.unchanged_entities
                    .retain(|reference| reference.snapshot_fingerprint != conflict_fp);
                ack.accepted -= 1;
                ack.rejected_entities.push(SnapshotEntityRejection {
                    source_session_id: probes[0].source_session_id.clone(),
                    snapshot_fingerprint: conflict_fp.clone(),
                    reason: "accepted_log_stale_older_mixed".into(),
                    detail: "not logged".into(),
                    permanent: false,
                    occurrence_count: 1,
                });
            }
            ack.validate_entity_ack_with_head_cas(&request(batch.to_vec()), cas)?;
            Ok(ack)
        },
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(deferred, 0);
    assert_eq!(
        mixed.quarantined_fingerprints[&conflict_fp].disposition,
        SnapshotQuarantineDisposition::RetryPending
    );
    assert!(cache_head_probe_held(&mixed, &probes[0]));
    // A shed or disabled probe stage still aborts before any main upload.
    crate::client_report::reset_for_test();
    for case in ["shed", "disabled"] {
        let mut ledger = progress();
        let error = bootstrap_cache_heads(
            &probes,
            "h360-conflict",
            &mut ledger,
            |_, _| match case {
                "shed" => Err(anyhow::Error::new(UploadShed {
                    status: 429,
                    retry_after: None,
                    code: None,
                })),
                _ => Ok(SnapshotBatchResponse {
                    conflict_rescans: Default::default(),
                    accepted: 0,
                    disabled: true,
                    disabled_reason: None,
                    entity_ack_contract: None,
                    accepted_entities: Vec::new(),
                    unchanged_entities: Vec::new(),
                    rejected_entities: Vec::new(),
                    conflict_entities: Vec::new(),
                }),
            },
            |_| Ok(()),
        )
        .unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<SnapshotAckRejected>()
                .map(|rejected| rejected.reason),
            Some("cache head probe did not settle exact predecessor evidence"),
            "{case}"
        );
        assert!(ledger.accepted_cache_heads.is_empty());
    }
    crate::client_report::reset_for_test();
}

#[test]
#[serial_test::serial(client_report)]
fn unexact_leased_or_accepted_probe_refuses_held_fallback() {
    let _guard = SNAPSHOT_SYNC_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let probe = items(1).remove(0);
    let fp = probe.snapshot_fingerprint.clone();
    let body = snapshot_upload_body_witness(&probe);
    let cache_bearing = with_cache(&probe);
    let mut older = probe.clone();
    change_witnessed_body(&mut older);
    assert_eq!(
        crate::snapshots::snapshot_fingerprint(SnapshotSource::Codex, &older),
        fp
    );
    for case in [
        "cache_bearing_body",
        "older_body",
        "witnessless",
        "leased",
        "accepted",
        "never_attempted",
    ] {
        let mut ledger = progress();
        match case {
            "cache_bearing_body" => ledger.quarantine_retryable_body(
                &fp,
                &snapshot_upload_body_witness(&cache_bearing),
                quarantine_retry_after(&fp),
            ),
            "older_body" => ledger.quarantine_retryable_body(
                &fp,
                &snapshot_upload_body_witness(&older),
                quarantine_retry_after(&fp),
            ),
            "witnessless" => {
                ledger.quarantine_retryable_body(&fp, &body, quarantine_retry_after(&fp));
                ledger
                    .quarantined_fingerprints
                    .get_mut(&fp)
                    .unwrap()
                    .upload_body_witness = None;
            }
            "leased" => {
                ledger.quarantine_retryable_body(&fp, &body, quarantine_retry_after(&fp));
                ledger
                    .quarantined_fingerprints
                    .get_mut(&fp)
                    .unwrap()
                    .retry_after_unix_seconds = 0;
                assert!(ledger.prepare_quarantine_retries(&BTreeMap::new()));
            }
            "accepted" => ledger.record_body(&fp, &body),
            "never_attempted" => {}
            _ => unreachable!(),
        }
        assert!(!cache_head_probe_held(&ledger, &probe), "{case}");
        let mut snapshots = vec![cache_bearing.clone()];
        let error = apply_bootstrapped_cache_heads("codex", &mut snapshots, &ledger).unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<SnapshotAckRejected>()
                .map(|rejected| rejected.reason),
            Some("cache head probe lacks accepted predecessor token"),
            "{case}"
        );
        assert!(snapshots[0].cache_observations.is_some(), "{case}");
        assert!(snapshots[0].cache_base_head_etag.is_none(), "{case}");
    }
}

#[test]
#[serial_test::serial(client_report)]
fn body_witness_mismatch_in_cas_stage_mints_no_head() {
    let _guard = SNAPSHOT_SYNC_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let probes = items(1);
    let mut ledger = progress();
    let saves = std::cell::Cell::new(0usize);
    let saves_before_cas = std::cell::Cell::new(None);
    let mut refusals = Vec::new();
    let deferred = bootstrap_cache_heads(
        &probes,
        "h360-witness",
        &mut ledger,
        |batch, cas| {
            let mut ack = response(batch, 0);
            if cas {
                saves_before_cas.set(Some(saves.get()));
                for reference in ack
                    .accepted_entities
                    .iter_mut()
                    .chain(&mut ack.unchanged_entities)
                {
                    reference.head_etag = Some("e".repeat(64));
                    reference.body_witness_digest = Some("0".repeat(64));
                }
            }
            let checked = ack.validate_entity_ack_with_head_cas(&request(batch.to_vec()), cas);
            if let Err(error) = &checked {
                assert_eq!(
                    snapshot_upload_error_class(error),
                    Some(SnapshotUploadErrorClass::BackendResponse)
                );
                refusals.push(upload_failure_diagnostic(error));
            }
            checked.map(|()| ack)
        },
        |_| {
            saves.set(saves.get() + 1);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        refusals,
        ["kind=backend_response, detail=snapshot ACK lacks exact durable context curve body witness proof"]
    );
    // The refused probe names its own ref: it is set aside under its bounded
    // retry with one save, and no head is minted.
    assert_eq!(deferred, 1);
    assert_eq!(
        saves_before_cas.get().map(|saved| saved + 1),
        Some(saves.get())
    );
    assert!(ledger.accepted_cache_heads.is_empty());
    assert!(cache_head_probe_held(&ledger, &probes[0]));
}

#[test]
#[serial_test::serial(client_report)]
fn persist_failure_after_cas_ack_certifies_nothing_and_resumes_cas_only() {
    let _guard = SNAPSHOT_SYNC_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let probes = items(1);
    let dir = std::env::temp_dir().join(format!(
        "ottto-h360-persist-{}-{}",
        std::process::id(),
        current_unix_seconds()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (_route, index_path, path, mut ledger) = routed_ledger(&dir, progress());
    let cas_stage = std::cell::Cell::new(false);
    let error = bootstrap_cache_heads(
        &probes,
        "h360-persist",
        &mut ledger,
        |batch, cas| {
            cas_stage.set(cas);
            let mut ack = response(batch, 0);
            if cas {
                set_head_etags(&mut ack, |_| "e".repeat(64));
            }
            ack.validate_entity_ack_with_head_cas(&request(batch.to_vec()), cas)?;
            Ok(ack)
        },
        |state| {
            if cas_stage.get() {
                Err(anyhow!("synthetic disk full"))
            } else {
                state.save(&path)
            }
        },
    )
    .unwrap_err();
    assert_eq!(
        snapshot_upload_error_class(&error),
        Some(SnapshotUploadErrorClass::LocalState)
    );
    assert_eq!(
        upload_failure_diagnostic(&error),
        "kind=local_state, operation=save upload checkpoint"
    );
    let mut restarted = reload_ledger(
        &index_path,
        snapshot_quarantine_witness(SnapshotSource::Codex),
    );
    assert!(restarted.accepted_cache_heads.is_empty());
    assert!(!cache_head_probe_held(&restarted, &probes[0]));
    assert!(
        apply_bootstrapped_cache_heads("codex", &mut [with_cache(&probes[0])], &restarted).is_err()
    );
    // The durable ordinary ACK skips stage one; only the CAS repeat is resent.
    let mut calls = Vec::new();
    let deferred = bootstrap_cache_heads(
        &probes,
        "h360-persist",
        &mut restarted,
        |batch, cas| {
            calls.push((batch.len(), cas));
            let mut ack = response(batch, 0);
            set_head_etags(&mut ack, |_| "e".repeat(64));
            ack.validate_entity_ack_with_head_cas(&request(batch.to_vec()), cas)?;
            Ok(ack)
        },
        |state| state.save(&path),
    )
    .unwrap();
    assert_eq!(deferred, 0);
    assert_eq!(calls, [(1, true)]);
    let mut snapshots = vec![with_cache(&probes[0])];
    assert_eq!(
        apply_bootstrapped_cache_heads("codex", &mut snapshots, &restarted)
            .unwrap()
            .len(),
        0
    );
    assert_eq!(snapshots[0].cache_base_head_etag, Some("e".repeat(64)));
    std::fs::remove_dir_all(dir).unwrap();
}

/// [regress] A held probe body never retires a pending cache head, across a
/// restart, even beside a sibling-minted session head.
#[test]
#[serial_test::serial(client_report)]
fn held_body_never_retires_pending_head_across_restart() {
    let _guard = SNAPSHOT_SYNC_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let probe = items(1).remove(0);
    let item = with_cache(&probe);
    let mut index = ScanIndex::default();
    index.files.insert(
        "synthetic/held.jsonl".into(),
        index_entry(item.source_file_fingerprint.as_deref().unwrap()),
    );
    index.file_snapshot_fingerprints.insert(
        "synthetic/held.jsonl".into(),
        BTreeSet::from([item.snapshot_fingerprint.clone()]),
    );
    let mut ledger = progress();
    assert!(ledger.record_pending_cache_head(&item, &cache_head_file_groups(&index), true));
    let dir = std::env::temp_dir().join(format!(
        "ottto-h360-held-{}-{}",
        std::process::id(),
        current_unix_seconds()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (_route, index_path, path, mut ledger) = routed_ledger(&dir, ledger);
    ledger.save(&path).unwrap();
    ledger.finish_cycle(&path).unwrap();
    let mut restarted = reload_ledger(
        &index_path,
        snapshot_quarantine_witness(SnapshotSource::Codex),
    );
    assert_eq!(restarted.pending_cache_heads.len(), 1);
    // A sibling-minted session head plus an exactly held probe is not enrichment.
    restarted
        .accepted_cache_heads
        .insert(cache_session_key(&probe.source_session_id), "e".repeat(64));
    restarted.quarantine_retryable_body(
        &probe.snapshot_fingerprint,
        &snapshot_upload_body_witness(&probe),
        quarantine_retry_after(&probe.snapshot_fingerprint),
    );
    let mut carried = vec![item];
    assert_eq!(
        apply_bootstrapped_cache_heads("codex", &mut carried, &restarted)
            .unwrap()
            .len(),
        1
    );
    assert!(carried[0].cache_base_head_etag.is_none());
    let witnesses = restarted.pending_cache_head_file_witnesses(&index);
    restarted.retire_pending_cache_heads(&index, &carried, &BTreeSet::new(), true, &witnesses);
    assert_eq!(restarted.pending_cache_heads.len(), 1);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
#[serial_test::serial(client_report)]
fn restart_restores_held_probe_quarantine_from_index_and_retries_when_due() {
    let _guard = SNAPSHOT_SYNC_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let probes = items(1);
    let fp = probes[0].snapshot_fingerprint.clone();
    let body = snapshot_upload_body_witness(&probes[0]);
    let dir = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "ottto-h360-restore-{}-{}",
        std::process::id(),
        current_unix_seconds()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let index_path = dir.join("index.json");
    let mut ledger = progress();
    ledger.quarantine_retryable_body(&fp, &body, quarantine_retry_after(&fp));
    // Completed-cycle commit: the index keeps the exact record, the ledger retires.
    let mut index = ScanIndex::default();
    index
        .file_snapshot_fingerprints
        .insert("synthetic/held.jsonl".into(), BTreeSet::from([fp.clone()]));
    index.retain_quarantined_fingerprints(&ledger.quarantined_fingerprints);
    index
        .save_fixture_for_source(&index_path, SnapshotSource::Codex)
        .unwrap();
    let (progress_path, mut ledger) = super::tests::routed_progress(&index, &index_path, ledger);
    ledger.save(&progress_path).unwrap();
    ledger.finish_cycle(&progress_path).unwrap();
    let loaded = ScanIndex::load(&index_path).unwrap();
    assert_eq!(
        loaded.quarantined_snapshot_fingerprints[&fp]
            .upload_body_witness
            .as_deref(),
        Some(body.as_str())
    );
    let witness = snapshot_quarantine_witness(SnapshotSource::Codex);
    let mut restarted = reload_ledger(&index_path, witness.clone());
    assert!(!restarted.contains_body(&fp, &body));
    assert!(!restarted.prepare_quarantine_retries(&loaded.quarantined_snapshot_fingerprints));
    assert!(cache_head_probe_held(&restarted, &probes[0]));
    let deferred = bootstrap_cache_heads(
        &probes,
        "h360-restore",
        &mut restarted,
        |_, _| panic!("a restored, not-yet-due hold cannot resend"),
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(deferred, 0);
    let mut snapshots = probes.iter().map(with_cache).collect::<Vec<_>>();
    assert_eq!(
        apply_bootstrapped_cache_heads("codex", &mut snapshots, &restarted)
            .unwrap()
            .len(),
        1
    );
    // Once the committed record is due, the lease sends exactly that probe.
    let mut due = loaded.quarantined_snapshot_fingerprints.clone();
    due.get_mut(&fp).unwrap().retry_after_unix_seconds = 0;
    let mut retry = reload_ledger(&index_path, witness);
    assert!(retry.prepare_quarantine_retries(&due));
    assert!(!cache_head_probe_held(&retry, &probes[0]));
    let mut calls = Vec::new();
    let deferred = bootstrap_cache_heads(
        &probes,
        "h360-restore",
        &mut retry,
        |batch, cas| {
            assert_eq!(batch[0].snapshot_fingerprint, fp);
            calls.push((batch.len(), cas));
            let mut ack = response(batch, 0);
            if cas {
                set_head_etags(&mut ack, |_| "e".repeat(64));
            }
            ack.validate_entity_ack_with_head_cas(&request(batch.to_vec()), cas)?;
            Ok(ack)
        },
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(deferred, 0);
    assert_eq!(calls, [(1, false), (1, true)]);
    let mut snapshots = probes.iter().map(with_cache).collect::<Vec<_>>();
    assert_eq!(
        apply_bootstrapped_cache_heads("codex", &mut snapshots, &retry)
            .unwrap()
            .len(),
        0
    );
    assert!(snapshots[0].cache_observations.is_some());
    assert_eq!(snapshots[0].cache_base_head_etag, Some("e".repeat(64)));
    std::fs::remove_dir_all(dir).unwrap();
}

const DOMINATED_DOWNGRADE: &str = "usage_accounting_authority_downgrade";
const DOMINATED_STALE: &str = "accepted_log_stale_older_upload";

/// Refuse `count` synthetic bodies with `reason` through the real ledger path.
fn refuse(ledger: &mut SnapshotUploadProgress, reason: &str, count: usize) {
    let start = ledger.permanent_rejections.len();
    for i in start..start + count {
        ledger.quarantine_permanent_body(&format!("{i:064x}"), &format!("body-{i}"), reason);
    }
}

fn reported_code(state: CollectorState<'static>) -> Option<&'static str> {
    match state {
        CollectorState::Success => None,
        CollectorState::Error { code, .. } => Some(code),
        other => panic!("unexpected refused-entity state {other:?}"),
    }
}

/// T3: dominated refusals plus a local hold stay unsettled, and the reported
/// code is unchanged.
#[test]
#[serial_test::serial(source_manifests)]
fn dominated_refusals_beside_a_local_hold_keep_unsettled_behavior() {
    let mut ledger = progress();
    refuse(&mut ledger, DOMINATED_DOWNGRADE, 2);
    let holds = LocalHoldSettlement {
        held_entity_count: 1,
        held_fingerprints: BTreeSet::from(["f".repeat(64)]),
        account_deferred_fingerprints: BTreeSet::new(),
        progress_blocking: false,
    };
    let settlement = settle_checkpointed_upload(
        ScanIndex::default(),
        &ScanIndex::default(),
        &ledger,
        &holds,
        true,
        UnsettledUploadCause::DeferredConflict,
    );
    assert!(!settlement.fully_settled);
    let refusals = PermanentRefusalCounts::of(&ledger);
    assert_eq!(
        reported_code(refused_entity_state(
            true,
            refusals,
            settlement.fully_settled
        )),
        Some("backend_validation_error")
    );
}

/// A retryable deferral stays `server_error`, whatever the ledger holds.
#[test]
fn retryable_deferrals_stay_server_error_beside_dominated_refusals() {
    let mut ledger = progress();
    refuse(&mut ledger, DOMINATED_STALE, 3);
    let refusals = PermanentRefusalCounts::of(&ledger);
    for settled in [true, false] {
        assert_eq!(
            reported_code(refused_entity_state(false, refusals, settled)),
            Some("server_error")
        );
    }
}

/// A newer body of a refused entity with a retryable conflict owes its own
/// outcome. The older dominated refusal is no longer the entity's terminal
/// record, so it cannot make the cycle a settled success.
#[test]
fn a_pending_newer_body_unbinds_its_dominated_refusal() {
    let mut ledger = progress();
    refuse(&mut ledger, DOMINATED_DOWNGRADE, 2);
    ledger.quarantine_retryable_body(
        &format!("{:064x}", 0),
        "newer-body-0",
        quarantine_retry_after(&format!("{:064x}", 0)),
    );
    let refusals = PermanentRefusalCounts::of(&ledger);
    assert_eq!(
        refusals,
        PermanentRefusalCounts {
            total: 2,
            dominated: 1,
            ..PermanentRefusalCounts::default()
        }
    );
    assert_eq!(
        reported_code(refused_entity_state(true, refusals, true)),
        Some("backend_validation_error")
    );
    assert!(ledger.accepted_fingerprints.is_empty(), "never an ACK");

    // A refused body whose entity left the census keeps a terminal record for
    // that same body, so it still counts as dominated.
    let mut ledger = progress();
    refuse(&mut ledger, DOMINATED_DOWNGRADE, 2);
    ledger.retain_current_quarantines(&BTreeSet::new(), &ScanIndex::default());
    assert_eq!(
        PermanentRefusalCounts::of(&ledger),
        PermanentRefusalCounts {
            total: 2,
            dominated: 2,
            ..PermanentRefusalCounts::default()
        }
    );
}

// --- In-place resend budget across the cache-head bootstrap stages ---

/// Held probes disclose only short hashes and whether another body saved a head.
#[test]
fn held_probe_diagnostics_use_hash8_without_identifiers_or_paths() {
    for source in ["claude_code", "codex", "pi"] {
        for saved_head in [false, true] {
            let probe = items(1).remove(0);
            let witness = snapshot_upload_body_witness(&probe);
            let mut ledger = progress();
            ledger.quarantine_retryable_body(&probe.snapshot_fingerprint, &witness, u64::MAX);
            if saved_head {
                ledger
                    .accepted_cache_heads
                    .insert(cache_session_key(&probe.source_session_id), "e".repeat(64));
            }
            let mut snapshots = vec![with_cache(&probe)];
            let (held, records) = crate::local_resource_diagnostics::capture(|| {
                apply_bootstrapped_cache_heads(source, &mut snapshots, &ledger)
                    .unwrap()
                    .len()
            });
            assert_eq!(held, 1);
            assert_eq!(records.len(), 1);
            let record = &records[0];
            assert_eq!(record["stage"], "held_cache_head_probe");
            assert_eq!(record["source"], source);
            assert_eq!(
                record["counts"],
                serde_json::json!({
                    "fingerprint_hash8": format!("{:x}", Sha256::digest(probe.snapshot_fingerprint.as_bytes()))[..8],
                    "body_witness_hash8": witness[..8], "saved_head_present": saved_head
                })
            );
            let text = record.to_string();
            for private in [
                &probe.source_session_id,
                &probe.snapshot_fingerprint,
                &witness,
            ] {
                assert!(!text.contains(private));
            }
            assert!(snapshots[0].cache_base_head_etag.is_none());
            assert_eq!(snapshot_upload_body_witness(&snapshots[0]), witness);
        }
    }
}

#[test]
fn effective_witness_is_probe_only_while_probe_held() {
    let item = with_cache(&items(1)[0]);
    let mut permanent = progress();
    let fp = &item.snapshot_fingerprint;
    let probe = cache_head_probe(&item);
    let p = snapshot_upload_body_witness(&probe);
    let witness = |ledger: &SnapshotUploadProgress, enabled| {
        effective_snapshot_upload_body_witness(&item, ledger, enabled, &Default::default())
    };
    let w = witness(&permanent, true);
    assert_ne!(w, p);
    permanent.quarantine_permanent_body(fp, &p, "accepted_log_stale_older_upload");
    assert_eq!(witness(&permanent, true), p);
    let mut leased = permanent.clone();
    leased.active_reason_reoffers.insert(fp.clone(), p.clone());
    assert_eq!(witness(&leased, true), w);
    let mut retry = progress();
    retry.quarantine_retryable_body(fp, &p, quarantine_retry_after(fp));
    retry.active_quarantine_retries.insert(fp.clone());
    assert_eq!(witness(&retry, true), w);
    let mut headed = permanent.clone();
    headed
        .accepted_cache_heads
        .insert(cache_session_key(&item.source_session_id), "e".repeat(64));
    let mut projected = item.clone();
    prepare_snapshot_cache_for_upload(&mut projected, &headed, true);
    assert_eq!(
        witness(&headed, true),
        snapshot_upload_body_witness(&projected)
    );
    assert!(projected.cache_base_head_etag.is_some());
    let mut stripped = item.clone();
    prepare_snapshot_cache_for_upload(&mut stripped, &permanent, false);
    assert_eq!(
        witness(&permanent, false),
        snapshot_upload_body_witness(&stripped)
    );
}
