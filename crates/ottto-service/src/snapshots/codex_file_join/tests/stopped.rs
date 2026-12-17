//! Stored owner protection survives a change in transcript admission.
use super::*;
use crate::snapshot_roots::confirmed::{Registry, Scope};
use crate::snapshots::e2_pipeline_scan_fixture::{attach_raw_for_test, seed_index_for_test};
use crate::snapshots::lenient_decode_tests::raw_slot;

const ORIGINAL: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const UNRELATED: &str = "ffffffff-1111-4111-8111-ffffffffffff";
const SOURCE: SnapshotSource = SnapshotSource::Codex;
const FIRST: &str = "2026-10-06T23:00:00Z";
const LATER: &str = "2026-10-07T23:00:00Z";

thread_local! {
    static STOPPED: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

pub(in crate::snapshots) fn deny_probes(root: Option<PathBuf>) {
    STOPPED.set(root);
}

pub(in crate::snapshots) fn check_probe(path: &Path) {
    STOPPED.with_borrow(|root| {
        assert!(
            !root.as_ref().is_some_and(|root| path.starts_with(root)),
            "stopped transcript probe"
        );
    });
}

fn write(root: &Path, name: &str, rows: Vec<Value>, compressed: bool) -> PathBuf {
    let sessions = root.join("sessions");
    fs::create_dir_all(&sessions).unwrap();
    let body = rows
        .into_iter()
        .map(|r| r.to_string() + "\n")
        .collect::<String>();
    let path = sessions.join(format!("{name}.jsonl"));
    if compressed {
        let archive = path.with_extension("jsonl.zst");
        fs::write(
            &archive,
            zstd::stream::encode_all(body.as_bytes(), 1).unwrap(),
        )
        .unwrap();
        archive
    } else {
        fs::write(&path, body).unwrap();
        path
    }
}

fn stop(base: &Path) -> String {
    let old = base.join("old");
    let mut registry = Registry::load(base).unwrap();
    let id = registry.add(base, SOURCE, &old).unwrap().id;
    registry.remove(SOURCE, &id).unwrap();
    registry.save(base).unwrap();
    STOPPED.set(Some(old));
    id
}

fn readd(base: &Path, previous: &str) {
    STOPPED.set(None);
    let mut registry = Registry::load(base).unwrap();
    let row = registry.add(base, SOURCE, &base.join("old")).unwrap();
    assert_ne!(row.id, previous);
    registry.save(base).unwrap();
}

fn page(base: &Path, mut prior: ScanIndex, at: &str) -> (ScanIndex, SourceScanResult) {
    let mut roots = vec![base.join("live/sessions")];
    let scope = Scope::capture(base, base, SOURCE).unwrap();
    prior.admit_folders(SOURCE, &scope, &mut roots);
    // Archive recognition and decoding require a funded scan, even for a
    // single small file. Hold the same decoder lock as the archive oracle.
    let _decoder = sampled_scan::transition_fixture::codex_decoder_test_lock();
    let owned = OwnedSourceScan::new(SOURCE, &roots, prior, at, 7, 5, None, &[], false)
        .with_sampled_acquisition(
            Arc::new(sampled_scan::SharedCache::default()),
            crate::transcript_acquisition::Scope("stopped-owner".into()),
        );
    let (mut next, mut result) = finish_scan(owned);
    finalize_scan_after_policy(SOURCE, &mut result, &mut next);
    result.finish_codex_capture_boundary(&mut next);
    (next, result)
}

fn restart(index: &ScanIndex, path: &Path) -> ScanIndex {
    let mut saved = seed_index_for_test(index, path);
    saved.save(path).unwrap();
    drop(saved);
    ScanIndex::load(path).unwrap()
}

fn live_pair(base: &Path, compressed: bool) -> PathBuf {
    let live = base.join("live");
    write(
        &live,
        "other",
        member(UNRELATED, "other", 100, 100),
        compressed,
    );
    write(
        &live,
        "match",
        member(ORIGINAL, "match", 100, 100),
        compressed,
    )
}

fn held_page(base: &Path, prior: &ScanIndex, opaque: bool) -> ScanIndex {
    let (next, result) = page(base, prior.clone(), FIRST);
    assert_eq!(result.snapshots.len(), usize::from(!opaque));
    assert!(result
        .snapshots
        .iter()
        .all(|s| s.source_session_id == UNRELATED && s.input_tokens == 100));
    assert_eq!(
        result.ownership_incomplete_file_count,
        if opaque { 2 } else { 1 }
    );
    let before = all_transcript_opens_for_test();
    let (quiet, retry) = page(base, next.clone(), FIRST);
    assert_eq!(retry.scanned_file_count, 0);
    assert!(retry.snapshots.is_empty());
    assert_eq!(all_transcript_opens_for_test(), before);
    assert_eq!(
        quiet
            .traversal
            .as_ref()
            .unwrap()
            .unhealthy_retry_not_before_unix_seconds,
        next.traversal
            .as_ref()
            .unwrap()
            .unhealthy_retry_not_before_unix_seconds
    );
    next.committable_subset(prior, &BTreeSet::new(), &BTreeMap::new())
}

#[test]
fn damaged_record_keeps_owner_or_wildcard_and_ack_across_partial_save_and_readd() {
    for compressed in [false, true] {
        for opaque in [false, true] {
            let base = crate::test_scratch::ScratchDir::canonical("stopped-raw-owner");
            let old = base.join("old");
            let key = local_index_key(&write(
                &old,
                "previous",
                member(ORIGINAL, "previous", 300, 300),
                false,
            ));
            live_pair(&base, compressed);
            let id = stop(&base);
            let mut seed = ScanIndex::default();
            let owner = if opaque {
                "invalid".to_string()
            } else {
                codex_protected_owner(ORIGINAL)
            };
            let raw = json!({"size_bytes":[],"codex_protected_owner":owner}).to_string();
            attach_raw_for_test(&mut seed, "files", &key, &raw);
            let ack = "a".repeat(64);
            seed.accepted_snapshot_fingerprints.insert(ack.clone());
            let path = base.join("codex-index.json");
            let prior = restart(&seed, &path);
            let partial = held_page(&base, &prior, opaque);
            let restarted = restart(&partial, &path);
            let check = |index: &ScanIndex| {
                assert!(index.decode_holds_file(&key));
                assert_eq!(
                    raw_slot(&serde_json::to_vec(index).unwrap(), "files", &key),
                    raw
                );
                assert_eq!(index.accepted_snapshot_fingerprints.len(), 1);
                assert!(index.accepted_snapshot_fingerprints.contains(&ack));
            };
            check(&restarted);
            let (after, retry) = page(&base, restarted, LATER);
            assert!(retry
                .snapshots
                .iter()
                .all(|s| !opaque && s.source_session_id == UNRELATED));
            check(&after);
            readd(&base, &id);
            let (again, scan) = page(&base, after, "2026-10-08T23:00:00Z");
            assert!(scan
                .snapshots
                .iter()
                .all(|s| !opaque && s.source_session_id == UNRELATED));
            check(&restart(&again, &path));
        }
    }
}

#[test]
fn typed_history_recovers_through_matching_inventory_only() {
    for compressed in [false, true] {
        let base = crate::test_scratch::ScratchDir::canonical("stopped-typed-owner");
        let old = base.join("old");
        write(&old, "a", member(ORIGINAL, "r-a", 100, 100), false);
        write(&old, "b", member(ORIGINAL, "r-b", 200, 300), false);
        let (mut working, mut initial) = scan(&old, ScanIndex::default(), 3);
        finalize_scan_after_policy(SOURCE, &mut initial, &mut working);
        initial.finish_codex_capture_boundary(&mut working);
        assert_eq!(initial.snapshots.len(), 2, "one alias per group member");
        assert!(initial
            .snapshots
            .iter()
            .all(|item| item.input_tokens == 300));
        let accepted: BTreeSet<_> = initial
            .snapshots
            .iter()
            .map(|item| item.snapshot_fingerprint.clone())
            .collect();
        let previous =
            working.committable_subset(&ScanIndex::default(), &accepted, &BTreeMap::new());
        let path = base.join("codex-index.json");
        let prior = restart(&previous, &path);
        let duplicate = live_pair(&base, compressed);
        let id = stop(&base);
        let mut seeded = prior.clone();
        let gone = local_index_key(&base.join("live/sessions/deleted.jsonl"));
        seeded.files.insert(
            gone.clone(),
            crate::snapshots::tests::manifest_index_entry(None),
        );
        let (next, result) = page(&base, seeded, FIRST);
        assert_eq!(result.unreadable_path_count, 0);
        assert_eq!(result.ownership_incomplete_file_count, 0);
        assert!(result.census_complete);
        assert!(!next.files.contains_key(&gone));
        assert!(next.parked(&local_index_key(&duplicate)));
        assert_eq!(result.snapshots.len(), 1);
        assert_eq!(result.snapshots[0].source_session_id, UNRELATED);
        assert_eq!(result.snapshots[0].input_tokens, 100);
        let partial = next.committable_subset(&prior, &BTreeSet::new(), &BTreeMap::new());
        let restarted = restart(&partial, &path);
        assert_eq!(&*restarted.accepted_snapshot_fingerprints, &accepted);
        for (key, entry) in &prior.files {
            assert_eq!(
                serde_json::to_value(&restarted.files[key]).unwrap(),
                serde_json::to_value(entry).unwrap()
            );
        }
        // The smaller live copy departs. Only the original home now
        // supplies this owner's members, with one new increment.
        fs::remove_file(duplicate).unwrap();
        let mut grown = member(ORIGINAL, "r-b", 200, 300);
        grown.extend(member(ORIGINAL, "r-c", 100, 400).into_iter().skip(1));
        write(&old, "b", grown, false);
        readd(&base, &id);
        let (recovered, caught_up) = page(&base, restarted.clone(), LATER);
        assert!(!recovered.parked_history());
        let offered: Vec<_> = caught_up
            .snapshots
            .iter()
            .filter(|s| s.source_session_id == ORIGINAL)
            .map(|s| s.input_tokens)
            .collect();
        assert_eq!(offered, [400, 400], "same recovered total on both aliases");
        let acknowledged = caught_up
            .snapshots
            .iter()
            .map(|s| s.snapshot_fingerprint.clone())
            .collect();
        let saved = recovered.committable_subset(&restarted, &acknowledged, &BTreeMap::new());
        let (_, quiet) = page(&base, restart(&saved, &path), "2026-10-08T23:00:00Z");
        assert!(!quiet
            .snapshots
            .iter()
            .any(|s| s.source_session_id == ORIGINAL));
    }
}

#[cfg(unix)]
#[test]
fn matching_locator_under_stopped_tree_is_rejected_before_resolution() {
    let base = crate::test_scratch::ScratchDir::canonical("saved-locator");
    let old = base.join("old");
    fs::create_dir_all(&old).unwrap();
    let live = base.join(format!("rollout-2026-10-07T10-00-00-{ORIGINAL}.jsonl"));
    fs::write(&live, b"{}\n").unwrap();
    let locator = old.join("alias.jsonl");
    std::os::unix::fs::symlink(&live, &locator).unwrap();
    let mut metadata = CodexTitleMetadata::default();
    metadata.state_threads.insert(
        ORIGINAL.into(),
        CodexStateThread {
            rollout_path: Some(local_index_key(&locator)),
            ..Default::default()
        }
        .into(),
    );
    let matches = |metadata: &CodexTitleMetadata| {
        let mut acc = SnapshotAccumulator::new(SOURCE);
        acc.seed_codex_sidecar_parent(&live, &fs::metadata(&live).unwrap(), metadata);
        acc.codex_path_sidecar_candidates
            .iter()
            .find(|candidate| candidate.identity == ORIGINAL)
            .expect("timestamp-stripped identity with the recorded locator")
            .rollout_file_matches
    };
    assert!(matches(&metadata));
    metadata
        .admission
        .get_or_insert_with(Default::default)
        .stop_for_test(&old);
    assert!(!matches(&metadata));
}
