// The continuation-local prepare and the cached
// same-cycle inputs, on synthetic fixtures. Nothing here opens a socket: the
// receipt client names an offline address and is never called, and the
// attribution key is a synthetic sentinel, never printed.

/// A destination namespace hash: a snapshot fingerprint (64 lowercase hex),
/// or the upload-progress load quarantines the file as invalid.
const CONTINUATION_NAMESPACE: &str =
    "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3";
/// The synthetic attribution key (a sentinel, not a real key).
const CONTINUATION_SENTINEL_KEY: [u8; 32] = [0x5a; 32];

fn continuation_sentinel_key() -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(CONTINUATION_SENTINEL_KEY)
}

/// An attribution-enabled hint; `with_key` leaves the raw key in it, as the
/// hint is before the ordinary prepare takes the key out.
fn continuation_hint(with_key: bool) -> crate::snapshot_client::ActivityHintResponse {
    let mut hint = serde_json::json!({
        "source": SnapshotSource::Codex.api_slug(),
        "server_time": "2026-10-24T00:00:00Z",
        "last_data_at": null,
        "record_count_15m": 0,
        "record_count_24h": 0,
        "local_usage_reconciliation_enabled": true,
        "backfill_window_days": 30,
        "recommended_scan_after": "2026-10-24T00:05:00Z",
        "session_attribution_enabled": true,
        "session_attribution_hmac_key_version":
            crate::session_attribution::SESSION_ATTRIBUTION_HMAC_KEY_VERSION,
    });
    if with_key {
        hint["session_attribution_hmac_key"] =
            serde_json::Value::String(continuation_sentinel_key());
    }
    serde_json::from_value(hint).unwrap()
}

/// A destination on disk whose ordinary prepare already ran and saved
/// (backfilled, ledger migrated, upload progress claimed), with the curve
/// off: quiescent, so a continuation page may prepare on it.
struct ContinuationFixture {
    home: PathBuf,
    support_dir: PathBuf,
    index_path: PathBuf,
    upload_progress_path: PathBuf,
}

impl ContinuationFixture {
    fn quiescent(name: &str) -> Self {
        let root = test_dir(name);
        let index_path = root
            .join("snapshots/destinations")
            .join(CONTINUATION_NAMESPACE)
            .join("codex-index.json");
        let fixture = Self {
            home: root.join("home"),
            support_dir: root.join("support"),
            upload_progress_path: snapshot_upload_progress_path(&index_path),
            index_path,
        };
        std::fs::create_dir_all(&fixture.home).unwrap();
        std::fs::create_dir_all(&fixture.support_dir).unwrap();
        let mut backfill = crate::backfill::BackfillState::default();
        crate::backfill::mark_backfill_complete_for_destination(
            &mut backfill,
            SnapshotSource::Codex,
            CONTINUATION_NAMESPACE,
        );
        crate::backfill::save_backfill_state(&fixture.support_dir, &backfill).unwrap();
        fixture.ordinary_prepare_saves();
        fixture
    }

    fn load(&self) -> (SnapshotUploadProgress, ScanIndex) {
        let source = SnapshotSource::Codex;
        let (index, _) =
            ScanIndex::load_for_snapshot_source_with_origin(&self.index_path, source).unwrap();
        let progress = SnapshotUploadProgress::load_for_index(
            &index,
            &self.index_path,
            &self.upload_progress_path,
            CONTINUATION_NAMESPACE,
            snapshot_quarantine_witness(source),
        )
        .unwrap();
        (progress, index)
    }

    /// The ordinary prepare's mutating steps (admission re-offer,
    /// upload-progress claim) and their saves, as the minting cycle ran them.
    fn ordinary_prepare_saves(&self) {
        let source = SnapshotSource::Codex;
        let (mut progress, mut index) = self.load();
        let _ = index.prepare_snapshot_admission_reoffer(SNAPSHOT_QUARANTINE_RETRY_LIMIT_PER_CYCLE);
        let generation = cycle_replay_generation(source, CONTINUATION_NAMESPACE);
        let now = reason_reoffer::now_unix_seconds();
        let _ = prepare_upload_progress_for_cycle_with_reoffer(
            &mut progress,
            &index,
            &generation,
            false,
            Some(&reason_reoffer::Scope {
                index: &index,
                now,
                window_start_unix_seconds: now.saturating_sub(30 * 86_400),
            }),
        );
        index.save_fixture(&self.index_path).unwrap();
        progress.save(&self.upload_progress_path).unwrap();
    }

    /// Every file a prepare could save: the fence, database, WAL, upload
    /// progress and saved backfill.
    fn disk_paths(&self) -> [PathBuf; 5] {
        [
            self.index_path.clone(),
            self.index_path.with_extension("json.v2.sqlite"),
            self.index_path.with_extension("json.v2.sqlite-wal"),
            self.upload_progress_path.clone(),
            crate::backfill::backfill_state_path(&self.support_dir),
        ]
    }

    /// Every file a prepare could save, byte for byte.
    fn disk(&self) -> Vec<Option<Vec<u8>>> {
        self.disk_paths()
            .iter()
            .map(|path| std::fs::read(path).ok())
            .collect()
    }

    /// `disk`, where the fence, database and saved backfill must read and
    /// only the WAL and upload progress file may be missing (native progress
    /// lives in the database).
    fn disk_required(&self) -> Vec<Option<Vec<u8>>> {
        let paths = self.disk_paths();
        let read = |(n, path): (usize, &PathBuf)| match std::fs::read(path) {
            Ok(bytes) => Some(bytes),
            Err(error) if matches!(n, 2 | 3) && error.kind() == std::io::ErrorKind::NotFound => {
                None
            }
            Err(error) => panic!("{}: {error}", path.display()),
        };
        paths.iter().enumerate().map(read).collect()
    }

    /// An ordinary Codex preparation of this destination (its scan already
    /// consumed), as the minting finish holds it.
    fn preparation(&self, attribution: bool) -> SourcePreparation {
        let status = test_agent_status(SourceKind::Codex);
        SourcePreparation {
            task_grant: None,
            source: SnapshotSource::Codex,
            claude_scan_roots: None,
            account_witness: [3; 32],
            scan_started_at: "2026-10-24T00:00:00Z".into(),
            activity_hint: continuation_hint(true),
            receipt_window_days: 30,
            cache_observations_enabled: false,
            scan_agent_status_collection: Some(std::sync::Arc::new(AgentStatusCollection {
                codex_status_counts: None,
                snapshots: vec![status.clone()],
                source_health_snapshot: status,
                codex_scan_homes: vec![],
                codex_home_bindings: vec![],
                setup_snapshot_index: None,
            })),
            attribution_context: attribution.then(|| {
                SessionAttributionContext::from_activity_hint(
                    SnapshotSource::Codex,
                    &self.home,
                    true,
                    Some(&continuation_sentinel_key()),
                    Some(crate::session_attribution::SESSION_ATTRIBUTION_HMAC_KEY_VERSION),
                )
                .expect("a synthetic 32-byte key")
            }),
            upload_policy: SnapshotUploadPolicy {
                session_attribution_enabled: attribution,
                ..SnapshotUploadPolicy::default()
            },
            upload_destination_namespace: CONTINUATION_NAMESPACE.into(),
            receipt_client: SnapshotApiClient::new("http://offline.invalid"),
            index_path: self.index_path.clone(),
            upload_progress_path: self.upload_progress_path.clone(),
            upload_progress: test_upload_progress(),
            committed_index: ScanIndex::default(),
            backfill_state: Default::default(),
            backfill_pending: false,
            scan: None,
            state_v2_pass: Default::default(),
            walk_idle_pass: None,
        }
    }

    fn prepare(
        &self,
        inputs: &mut ContinuationInputs,
    ) -> std::result::Result<SourcePreparation, ContinuationRefusal> {
        let cache = std::sync::Arc::new(crate::snapshots::sampled_scan::SharedCache::default());
        self.prepare_on(&cache, inputs)
    }

    fn prepare_on(
        &self,
        cache: &std::sync::Arc<crate::snapshots::sampled_scan::SharedCache>,
        inputs: &mut ContinuationInputs,
    ) -> std::result::Result<SourcePreparation, ContinuationRefusal> {
        prepare_continuation_source(
            &self.home,
            &self.support_dir,
            cache,
            inputs,
            Some(Duration::from_secs(300)),
            Instant::now() + Duration::from_secs(20),
        )
        .unwrap()
    }

    /// A refused continuation prepare: the refusal, no save and the context
    /// still cached.
    fn assert_refused(&self, refusal: ContinuationRefusal) {
        let cache = std::sync::Arc::new(crate::snapshots::sampled_scan::SharedCache::default());
        let mut minted = self.preparation(true);
        let mut inputs = take_continuation_inputs(
            &mut minted,
            &std::sync::Arc::default(),
            std::sync::Arc::new(crate::snapshots::codex_version::CodexVersionFeed::new(None)),
        );
        let before = self.disk();
        assert_eq!(self.prepare_on(&cache, &mut inputs).err(), Some(refusal));
        assert_eq!(self.disk(), before, "no save, no claim, no reset");
        assert!(inputs.holds_attribution(), "a refusal keeps it cached");
    }
}

#[cfg(target_os = "macos")]
pub(super) fn continuation_preparation_for_test() -> SourcePreparation {
    ContinuationFixture::quiescent("continuation-mint-finish").preparation(true)
}

/// An ordinary preparation at a real machine's size: its status collection
/// alone exceeds a ticket's walk, with five scan homes and 120 schedules.
pub(super) fn continuation_realistic_preparation_for_test() -> SourcePreparation {
    let fixture = ContinuationFixture::quiescent("continuation-mint-realistic");
    for n in 0..120 {
        let schedule = fixture
            .home
            .join(format!(".codex/automations/schedule-{n}"));
        std::fs::create_dir_all(&schedule).unwrap();
        std::fs::write(
            schedule.join("automation.toml"),
            format!(
                "id = \"schedule-{n}\"\nname = \"Synthetic\"\n\
                 prompt = \"Inspect the landing queue and report safe results {n}.\"\n\
                 rrule = \"FREQ=HOURLY\"\nstatus = \"ACTIVE\"\n"
            ),
        )
        .unwrap();
    }
    let mut preparation = fixture.preparation(true);
    let status = test_agent_status(SourceKind::Codex);
    preparation.scan_agent_status_collection = Some(std::sync::Arc::new(AgentStatusCollection {
        codex_status_counts: None,
        snapshots: vec![status.clone(); 1_000],
        source_health_snapshot: status,
        codex_scan_homes: (0..5)
            .map(|n| fixture.home.join(format!("scan-home-{n}")))
            .collect(),
        codex_home_bindings: vec![],
        setup_snapshot_index: None,
    }));
    preparation
}

/// Cached inputs for the continuation tests, with a drop sentinel (the
/// prelude feed's `Arc`, whose count falls back to one when the inputs, and
/// the context with them, are dropped).
pub(super) fn continuation_inputs_for_test(
    attribution: bool,
) -> (
    ContinuationInputs,
    std::sync::Arc<crate::codex_prelude_footprint::CodexPreludeFeed>,
) {
    let fixture = ContinuationFixture::quiescent("continuation-inputs-for-test");
    let mut preparation = fixture.preparation(attribution);
    let sentinel = std::sync::Arc::default();
    let inputs = take_continuation_inputs(
        &mut preparation,
        &sentinel,
        std::sync::Arc::new(crate::snapshots::codex_version::CodexVersionFeed::new(None)),
    );
    drop(preparation);
    (inputs, sentinel)
}

#[test]
fn continuation_inputs_move_the_context_and_cache_no_raw_key() {
    let fixture = ContinuationFixture::quiescent("continuation-inputs-move");
    let mut preparation = fixture.preparation(true);
    assert!(preparation.attribution_context.is_some());
    assert!(preparation
        .activity_hint
        .session_attribution_hmac_key
        .is_some());
    let hint = &mut preparation.activity_hint;
    hint.workspace_labels_enabled = true;
    hint.workspace_labels_explicit = Some(true);
    hint.session_titles_enabled = true;
    hint.session_attribution_labels_enabled = true;
    hint.session_attribution_scheduler_labels = true;
    hint.task_epoch = Some(1);
    hint.launchd_schedule = true;
    preparation.task_grant = crate::context_footprint::task_worker::observe(
        &Default::default(),
        &fixture.support_dir,
        SnapshotSource::Codex,
        hint,
        ("machine-a", preparation.account_witness),
        std::time::Instant::now(),
        || [1; 32],
    );
    let sentinel = std::sync::Arc::default();
    let inputs = take_continuation_inputs(
        &mut preparation,
        &sentinel,
        std::sync::Arc::new(crate::snapshots::codex_version::CodexVersionFeed::new(None)),
    );
    assert!(
        preparation.attribution_context.is_none(),
        "moved out, not copied"
    );
    assert!(inputs.holds_attribution());
    assert!(preparation.task_grant.is_some());
    assert!(
        inputs.activity_hint.session_attribution_hmac_key.is_none(),
        "the cached hint holds no raw key"
    );
    assert_eq!(std::sync::Arc::strong_count(&sentinel), 2);
    drop(inputs);
    assert_eq!(
        std::sync::Arc::strong_count(&sentinel),
        1,
        "dropped, with its context"
    );
}

/// The scan clock of the seeded parity scenario (2026-11-01T10:00:00Z).
const CONTINUATION_NOW: u64 = 1_793_527_200;

/// What one prepare armed on its frame, read before the first step.
#[derive(Debug)]
struct ArmedSelection {
    /// The working index's cooldowns: (fingerprint, body witness, input
    /// change only).
    working_cooldowns: Vec<(String, String, bool)>,
    committed_cooldowns: Vec<(String, String, bool)>,
    counts: reason_reoffer::ReofferCounts,
    /// Active re-offer and quarantine-retry leases.
    leases: usize,
    /// The cache head file's saved (snapshot, body) witnesses, if indexed.
    committed_witnesses: Option<(Option<String>, Option<String>)>,
    working_witnesses: Option<(Option<String>, Option<String>)>,
}

impl ArmedSelection {
    fn of(frame: &SourcePreparation, head_key: &str) -> Self {
        let working = frame.scan.as_ref().expect("an unstepped scan");
        let working = working.index_for_test();
        let witnesses = |index: &ScanIndex| {
            let entry = index.files.get(head_key)?;
            let saved = &entry.last_snapshot_fingerprint;
            Some((saved.clone(), entry.last_upload_body_witness.clone()))
        };
        let progress = &frame.upload_progress;
        Self {
            working_cooldowns: working.reason_reoffer_cooldowns_for_test(),
            committed_cooldowns: frame.committed_index.reason_reoffer_cooldowns_for_test(),
            counts: progress.reason_reoffer_counts,
            leases: progress.active_reason_reoffers.len()
                + progress.active_quarantine_retries.len(),
            committed_witnesses: witnesses(&frame.committed_index),
            working_witnesses: witnesses(working),
        }
    }
}

/// Both prepares' armed selections on one seeded destination, and whether
/// the continuation prepare left every saved file byte for byte.
struct ContinuationParity {
    continuation: ArmedSelection,
    ordinary: ArmedSelection,
    disk_unchanged: bool,
}

/// The same-cycle inputs a continuation preparation reuses from the
/// ordinary one, as one comparable value.
fn cached_inputs(frame: &SourcePreparation, homes: &[PathBuf]) -> String {
    let hint = &frame.activity_hint;
    format!(
        "{:?}",
        (
            (
                frame.source,
                frame.account_witness,
                frame.receipt_window_days
            ),
            (frame.cache_observations_enabled, homes),
            (frame.attribution_context.is_some(), frame.upload_policy),
            (&frame.upload_destination_namespace, &frame.receipt_client),
            (&frame.index_path, &frame.upload_progress_path),
            (
                hint.session_attribution_hmac_key.is_some(),
                hint.backfill_window_days
            ),
        )
    )
}

/// The parity scenario on a production-sized worker. The scoped status,
/// watcher queue and scan clock are this thread's own.
fn continuation_parity(name: &str) -> ContinuationParity {
    run_on_scan_worker_stack(|| {
        let status = test_agent_status(SourceKind::Codex);
        let collection = AgentStatusCollection {
            codex_status_counts: None,
            snapshots: vec![status.clone()],
            source_health_snapshot: status,
            codex_scan_homes: vec![],
            codex_home_bindings: vec![],
            setup_snapshot_index: None,
        };
        crate::snapshot_watcher::with_own_pending(|| {
            crate::agent_status_refresh::with_test_collection(collection, || {
                crate::snapshots::sampled_scan::transition_fixture::with_scan_clock(
                    CONTINUATION_NOW,
                    || continuation_parity_on_worker(name),
                )
            })
        })
    })
}

/// One real ordinary prepare warms a Codex destination (cache observations
/// v1 and attribution negotiated); its frame supplies the cached inputs and
/// its committed baseline is saved with the seeds: an accepted cache head
/// whose indexed file keeps both saved witnesses, an owed stale-refusal
/// cooldown, and a due refusal re-offer bound to its exact terminal record
/// whose activity is one second before the receipt window. Then the real
/// continuation prepare runs, and after it a fresh due real ordinary
/// prepare. Both frames arm the same selection; the continuation saves
/// nothing.
fn continuation_parity_on_worker(name: &str) -> ContinuationParity {
    let source = SnapshotSource::Codex;
    let root = test_dir(name);
    let (home, support) = (root.join("home"), root.join("support"));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&support).unwrap();
    let _support = EnvVarGuard::set_path("OTTTO_LOCAL_PLATFORM_SUPPORT_DIR", &support);
    let cadence = IdentityPipelineCadence::for_source("codex");
    let extra: &'static str = Box::leak(
        format!(
            r#","session_cache_observations_contract":"session_cache_observations:v1","session_attribution_enabled":true,"session_attribution_hmac_key":"{}","session_attribution_hmac_key_version":"{}""#,
            continuation_sentinel_key(),
            crate::session_attribution::SESSION_ATTRIBUTION_HMAC_KEY_VERSION,
        )
        .into_boxed_str(),
    );
    // One hint for the warm pass, one for the comparison pass.
    let server = snapshot_status_server_with_hint_extras(Arc::default(), vec![(30, extra); 2]);
    let client = SnapshotApiClient::new(server);
    let device = report_kind_test_device();
    let namespace = snapshot_upload_destination_namespace(&device, "device-secret");
    let mut backfill = crate::backfill::BackfillState::default();
    crate::backfill::mark_backfill_complete_for_destination(&mut backfill, source, &namespace);
    crate::backfill::save_backfill_state(&support, &backfill).unwrap();
    let daemon = test_daemon("otm_test");
    let mut transport = crate::net_resilience::TransportCycleOutcome::default();
    let mut prepare = || {
        prepare_sync_source(
            &client,
            &device,
            "device-secret",
            source,
            "otm_test",
            &home,
            &support,
            &daemon,
            &mut transport,
            daemon.snapshot_scan_account_witness().unwrap(),
        )
        .unwrap()
        .expect("a due Codex pass")
    };

    let mut warm = prepare();
    assert!(warm.cache_observations_enabled, "cache observations v1");
    let mut inputs = take_continuation_inputs(
        &mut warm,
        &std::sync::Arc::default(),
        std::sync::Arc::new(crate::snapshots::codex_version::CodexVersionFeed::new(None)),
    );
    let witness = warm
        .upload_progress
        .active_quarantine_witness
        .clone()
        .unwrap();
    let fixture = ContinuationFixture {
        home: home.clone(),
        support_dir: support.clone(),
        index_path: warm.index_path.clone(),
        upload_progress_path: warm.upload_progress_path.clone(),
    };
    let mut index = warm.committed_index.clone();
    drop(warm);

    let (head_index, item) = pending_head_index_item();
    let (head_key, head_entry) = head_index.files.iter().next().unwrap();
    index.files.insert(head_key.clone(), head_entry.clone());
    let head_entities = BTreeSet::from([item.snapshot_fingerprint.clone()]);
    index
        .file_snapshot_fingerprints
        .insert(head_key.clone(), head_entities);
    let (stale, stale_body) = ("5".repeat(64), "6".repeat(64));
    let (outside, outside_body) = ("7".repeat(64), "8".repeat(64));
    for (key, fingerprint) in [
        ("/synthetic/stale.jsonl", &stale),
        ("/synthetic/outside.jsonl", &outside),
    ] {
        index
            .file_snapshot_fingerprints
            .insert(key.into(), BTreeSet::from([fingerprint.clone()]));
    }
    index.quarantined_snapshot_fingerprints.insert(
        outside.clone(),
        SnapshotQuarantineRecord {
            witness: witness.clone(),
            retry_after_unix_seconds: 0,
            upload_body_witness: Some(outside_body.clone()),
            failed_reconstruction_count: MAX_SNAPSHOT_RECONSTRUCTION_FAILURES,
            disposition: SnapshotQuarantineDisposition::UnprovenTerminal,
        },
    );
    // CONTINUATION_NOW - 30 * 86_400 - 1: one second before the window.
    index
        .snapshot_activity_at
        .insert(outside.clone(), Some("2026-10-02T09:59:59Z".into()));
    index.save_fixture(&fixture.index_path).unwrap();
    let (index, _) =
        ScanIndex::load_for_snapshot_source_with_origin(&fixture.index_path, source).unwrap();
    let mut progress = SnapshotUploadProgress::load_for_index(
        &index,
        &fixture.index_path,
        &fixture.upload_progress_path,
        &namespace,
        witness,
    )
    .unwrap();
    let session = cache_session_key(&item.source_session_id);
    progress
        .accepted_cache_heads
        .insert(session, "e".repeat(64));
    assert!(progress.record_pending_cache_head(&item, &cache_head_file_groups(&index), true));
    use crate::upload_receipts::RejectedUsageReason;
    let original_pair = reason_reoffer::RefusalReoffer::OriginalPair {
        retry_after_unix_seconds: 0,
    };
    for (fingerprint, body_witness, reason, reoffer) in [
        (
            &stale,
            &stale_body,
            RejectedUsageReason::AcceptedLogStaleOlderUpload,
            None,
        ),
        (
            &outside,
            &outside_body,
            RejectedUsageReason::Other,
            Some(original_pair),
        ),
    ] {
        progress.permanent_rejections.insert(
            fingerprint.clone(),
            PermanentSnapshotRejection {
                exposure: None,
                revisions: BTreeMap::new(),
                body_witness: body_witness.clone(),
                reason,
                reoffer,
            },
        );
    }
    progress.save(&fixture.upload_progress_path).unwrap();
    drop((index, progress));

    // The continuation first: an ordinary pass cannot save a deadline
    // before the continuation reads the destination.
    let before = fixture.disk_required();
    let prepared = fixture
        .prepare(&mut inputs)
        .unwrap_or_else(|refusal| panic!("refused: {}", refusal.label()));
    assert!(!inputs.holds_attribution(), "moved into the preparation");
    assert!(prepared.attribution_context.is_some());
    // A continuation page never finishes: its scan roots came from the homes.
    assert!(prepared.scan_agent_status_collection.is_none());
    // The documented SKIPs.
    assert!(!prepared.backfill_pending);
    assert!(prepared.claude_scan_roots.is_none());
    assert_eq!(
        serde_json::to_value(&prepared.backfill_state).unwrap(),
        serde_json::to_value(load_backfill_state(&support)).unwrap()
    );
    let cached = cached_inputs(&prepared, &inputs.codex_scan_homes);
    let continuation = ArmedSelection::of(&prepared, head_key);
    drop(prepared);
    let after = fixture.disk_required();
    assert_eq!(after, before, "no save, no claim, no reset");

    cadence.next_due_cycle();
    let ordinary_frame = prepare();
    let status = ordinary_frame
        .scan_agent_status_collection
        .as_ref()
        .unwrap();
    assert_eq!(
        cached,
        cached_inputs(&ordinary_frame, &status.codex_scan_homes),
        "the cached same-cycle inputs"
    );
    let ordinary = ArmedSelection::of(&ordinary_frame, head_key);
    drop(ordinary_frame);

    let cooldown = (stale, stale_body, true);
    let seeded = Some((
        head_entry.last_snapshot_fingerprint.clone(),
        head_entry.last_upload_body_witness.clone(),
    ));
    assert!(seeded
        .as_ref()
        .is_some_and(|(s, b)| s.is_some() && b.is_some()));
    for (frame, armed) in [("continuation", &continuation), ("ordinary", &ordinary)] {
        assert!(
            armed.working_cooldowns.contains(&cooldown),
            "{frame}: {armed:?}"
        );
        assert!(
            !armed.committed_cooldowns.contains(&cooldown),
            "{frame}: {armed:?}"
        );
        assert_eq!(armed.counts.outside_policy_window, 1, "{frame}: {armed:?}");
        assert_eq!(armed.leases, 0, "{frame}: {armed:?}");
        assert_eq!(armed.committed_witnesses, seeded, "{frame}: {armed:?}");
        assert_eq!(
            armed.working_witnesses,
            Some((None, None)),
            "{frame}: {armed:?}"
        );
    }
    assert_eq!(continuation.counts, ordinary.counts, "the claim counts");
    ContinuationParity {
        continuation,
        ordinary,
        disk_unchanged: after == before,
    }
}

/// On a seeded quiescent destination the real continuation prepare arms the
/// selection the real ordinary prepare arms (the stale cooldown, the
/// receipt-window skip, no lease, the cache head's reselection) and carries
/// the same cached inputs, except the documented SKIPs; and it saves
/// nothing.
#[test]
#[serial]
#[serial(source_cadences, source_manifests)]
fn the_continuation_prepare_matches_the_ordinary_tail_on_a_quiescent_fixture() {
    continuation_parity("continuation-prepare-parity");
}

/// A continuation page loads the upload ledger afresh and mirrors its open
/// head-CAS challenges of sessions holding a saved base into the page's
/// index, as the ordinary prepare does, so a session that owes an answer
/// never continues from Tail state there.
#[test]
fn a_continuation_page_mirrors_an_open_head_conflict() {
    let fixture = ContinuationFixture::quiescent("continuation-head-conflict");
    let key = cache_session_key("synthetic-conflicted-session");
    let (mut progress, _) = fixture.load();
    progress
        .accepted_cache_heads
        .insert(key.clone(), "e".repeat(64));
    progress.head_conflict_challenges.insert(
        key.clone(),
        HeadConflictChallenge {
            challenge: "c".repeat(64),
            stale_revision_v2_hash: "d".repeat(64),
            answer_attempts: 1,
            last_answer_unix: 1,
        },
    );
    progress
        .save_fixture(&fixture.upload_progress_path)
        .unwrap();
    let mut minted = fixture.preparation(true);
    let mut inputs = take_continuation_inputs(
        &mut minted,
        &std::sync::Arc::default(),
        std::sync::Arc::new(crate::snapshots::codex_version::CodexVersionFeed::new(None)),
    );
    let prepared = fixture
        .prepare(&mut inputs)
        .unwrap_or_else(|refusal| panic!("refused: {}", refusal.label()));
    assert!(prepared.committed_index.head_conflict_owed(&key));
    assert!(!prepared
        .committed_index
        .head_conflict_owed(&cache_session_key("synthetic-other-session")));
}

/// A destination with a historical replay pending refuses before any
/// read, saves nothing and keeps the context in the cached inputs.
#[test]
fn a_pending_historical_replay_refuses_the_continuation_prepare() {
    let fixture = ContinuationFixture::quiescent("continuation-prepare-replay");
    crate::backfill::save_backfill_state(
        &fixture.support_dir,
        &crate::backfill::BackfillState::default(),
    )
    .unwrap();
    let mut minted = fixture.preparation(true);
    let mut inputs = take_continuation_inputs(
        &mut minted,
        &std::sync::Arc::default(),
        std::sync::Arc::new(crate::snapshots::codex_version::CodexVersionFeed::new(None)),
    );
    let before = fixture.disk();
    assert_eq!(
        fixture.prepare(&mut inputs).err(),
        Some(ContinuationRefusal::HistoricalReplay)
    );
    assert_eq!(fixture.disk(), before);
    assert!(inputs.holds_attribution(), "a refusal keeps it cached");
}

/// Contract-5 cutover, byte-stable keys: a Claude cycle's sampled
/// scope keeps the permit-era permitted `:request_identity` suffix for good,
/// and a Codex cycle keeps its suffix-free bytes, so durable records and
/// retained parsers written before the cutover still bind after it. Golden
/// digests of the pre-cutover scope strings.
#[test]
fn the_always_on_sampled_scope_keeps_the_permit_era_bytes() {
    use crate::snapshots::claude_request_identity::captures;
    let witness = [3u8; 32];
    let index_path = Path::new("/tmp/ottto-continuation-scope-index.json");
    // The retired curve flag stays in the scope as a literal `false`.
    for (source, golden) in [
        (
            SnapshotSource::ClaudeCode,
            "c58cf74dc52ebcdb56cce301dde881fac71e0045ddf127d0137ed7d16b80ae55",
        ),
        (
            SnapshotSource::Codex,
            "26648c9996bbbd2102f21bab2bd0a6c2fc6a522bb3b159ba6869d5c645d9df04",
        ),
    ] {
        let scope = cycle_sampled_scope(
            &witness,
            CONTINUATION_NAMESPACE,
            index_path,
            captures(source),
        );
        assert_eq!(scope.0, golden, "{source:?}");
    }
}

/// No serialized output of a continuation preparation carries the
/// context's key.
#[test]
fn no_continuation_output_serializes_the_attribution_key() {
    let fixture = ContinuationFixture::quiescent("continuation-no-key-output");
    let mut minted = fixture.preparation(true);
    let mut inputs = take_continuation_inputs(
        &mut minted,
        &std::sync::Arc::default(),
        std::sync::Arc::new(crate::snapshots::codex_version::CodexVersionFeed::new(None)),
    );
    let prepared = fixture
        .prepare(&mut inputs)
        .unwrap_or_else(|refusal| panic!("refused: {}", refusal.label()));
    let encoded = continuation_sentinel_key();
    let hex = CONTINUATION_SENTINEL_KEY
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    for (name, output) in [
        (
            "committed index",
            serde_json::to_string(&prepared.committed_index).unwrap(),
        ),
        (
            "upload progress",
            serde_json::to_string(&prepared.upload_progress).unwrap(),
        ),
        (
            "backfill state",
            serde_json::to_string(&prepared.backfill_state).unwrap(),
        ),
        (
            "upload policy",
            serde_json::to_string(&prepared.upload_policy).unwrap(),
        ),
    ] {
        assert!(!output.contains(&encoded), "{name}");
        assert!(!output.contains(&hex), "{name}");
    }
}

/// A destination whose ordinary prepare armed an
/// admission re-offer refuses before any read.
#[test]
fn a_pending_admission_reoffer_refuses_the_continuation_prepare() {
    let fixture = ContinuationFixture::quiescent("continuation-prepare-admission");
    let (_, mut index) = fixture.load();
    let fingerprint = "e".repeat(64);
    index.file_snapshot_fingerprints.insert(
        "/synthetic/admission.jsonl".into(),
        BTreeSet::from([fingerprint.clone()]),
    );
    // A refusal under a smaller item limit, as before a reviewed admission
    // increase.
    index.quarantined_snapshot_fingerprints.insert(
        fingerprint,
        SnapshotQuarantineRecord {
            witness: SnapshotQuarantineWitness {
                item_wire_byte_limit: 128 * 1024,
                ..snapshot_quarantine_witness(SnapshotSource::Codex)
            },
            retry_after_unix_seconds: 0,
            upload_body_witness: None,
            failed_reconstruction_count: MAX_SNAPSHOT_RECONSTRUCTION_FAILURES,
            disposition: SnapshotQuarantineDisposition::UnprovenTerminal,
        },
    );
    // The ordinary prepare's arming and save.
    assert!(index.prepare_snapshot_admission_reoffer(SNAPSHOT_QUARANTINE_RETRY_LIMIT_PER_CYCLE));
    index.save_fixture(&fixture.index_path).unwrap();
    assert!(fixture.load().1.snapshot_admission_reoffer_pending());
    fixture.assert_refused(ContinuationRefusal::AdmissionReoffer);
}

/// A due quarantine retry the ordinary selection would
/// lease (and save) refuses at the pure probe.
#[test]
fn a_due_quarantine_retry_refuses_the_continuation_prepare() {
    let fixture = ContinuationFixture::quiescent("continuation-prepare-claim");
    let (mut progress, _) = fixture.load();
    progress.quarantined_fingerprints.insert(
        "f".repeat(64),
        SnapshotQuarantineRecord {
            witness: snapshot_quarantine_witness(SnapshotSource::Codex),
            retry_after_unix_seconds: 0,
            upload_body_witness: None,
            failed_reconstruction_count: 1,
            disposition: SnapshotQuarantineDisposition::RetryPending,
        },
    );
    progress
        .save_fixture(&fixture.upload_progress_path)
        .unwrap();
    fixture.assert_refused(ContinuationRefusal::UploadClaim);
}

/// A due, exactly bound reason re-offer. The ordinary
/// selection that activates a re-offer always reports a claim, so the page
/// refuses at the pure probe (UploadClaim); the post-claim
/// ReasonReoffer arm stays the backstop and is not reachable from disk.
#[test]
fn a_due_reason_reoffer_refuses_the_continuation_prepare() {
    let fixture = ContinuationFixture::quiescent("continuation-prepare-reoffer");
    let fingerprint = "d".repeat(64);
    let body = "b".repeat(64);
    let (mut progress, mut index) = fixture.load();
    index.file_snapshot_fingerprints.insert(
        "/synthetic/reoffer.jsonl".into(),
        BTreeSet::from([fingerprint.clone()]),
    );
    index.quarantined_snapshot_fingerprints.insert(
        fingerprint.clone(),
        SnapshotQuarantineRecord {
            witness: snapshot_quarantine_witness(SnapshotSource::Codex),
            retry_after_unix_seconds: 0,
            upload_body_witness: Some(body.clone()),
            failed_reconstruction_count: MAX_SNAPSHOT_RECONSTRUCTION_FAILURES,
            disposition: SnapshotQuarantineDisposition::UnprovenTerminal,
        },
    );
    progress.permanent_rejections.insert(
        fingerprint,
        PermanentSnapshotRejection {
            exposure: None,
            revisions: BTreeMap::new(),
            body_witness: body,
            reason: crate::upload_receipts::RejectedUsageReason::Other,
            reoffer: Some(reason_reoffer::RefusalReoffer::OriginalPair {
                retry_after_unix_seconds: 0,
            }),
        },
    );
    index.save_fixture(&fixture.index_path).unwrap();
    progress.save(&fixture.upload_progress_path).unwrap();
    let (progress, index) = fixture.load();
    assert!(!index.snapshot_admission_reoffer_pending());
    let now = reason_reoffer::now_unix_seconds();
    let mut selected = progress.clone();
    assert!(prepare_upload_progress_for_cycle_with_reoffer(
        &mut selected,
        &index,
        &cycle_replay_generation(SnapshotSource::Codex, CONTINUATION_NAMESPACE),
        false,
        Some(&reason_reoffer::Scope {
            index: &index,
            now,
            window_start_unix_seconds: now.saturating_sub(30 * 86_400),
        }),
    ));
    assert_eq!(
        selected.active_reason_reoffers.len(),
        1,
        "a claimed re-offer"
    );
    fixture.assert_refused(ContinuationRefusal::UploadClaim);
}
