use super::tests::manifest_index_entry;
use super::*;

/// Every source reaches the same admission gate with the same retry records.
const SOURCES: [SnapshotSource; 3] = [
    SnapshotSource::ClaudeCode,
    SnapshotSource::Codex,
    SnapshotSource::Pi,
];

fn fixture(source: SnapshotSource) -> (crate::test_scratch::ScratchDir, ScanIndex) {
    fixture_with(source, "entity")
}

fn fixture_with(
    source: SnapshotSource,
    entity: &str,
) -> (crate::test_scratch::ScratchDir, ScanIndex) {
    let scratch = crate::test_scratch::ScratchDir::new(&format!(
        "admission-reoffer-window-{}",
        source.api_slug()
    ));
    let member = scratch.join("member.jsonl");
    fs::write(&member, b"").unwrap();
    // Comfortably inside the 183-day window.
    set_age(&member, 30 * DAY);
    let key = local_index_key(&member);
    let mut index = ScanIndex::default();
    let mut entry = manifest_index_entry(Some(entity));
    entry.modified_unix_seconds = unix_seconds(SystemTime::now()).unwrap();
    index.files.insert(key.clone(), entry);
    index
        .file_snapshot_fingerprints
        .insert(key, BTreeSet::from([entity.into()]));
    index
        .quarantined_snapshot_fingerprints
        .insert(entity.into(), snapshot_quarantine_record(source));
    (scratch, index)
}

// Same boolean-to-range composition as the scan caller. The existing replay
// window suite owns scan_request_window_days; these pin its changed input and
// the real traversal-context hash, without copying the old pending predicate.
fn window_and_context(index: &ScanIndex, source: SnapshotSource) -> (u64, String) {
    let window = if index.snapshot_admission_reoffer_pending_for_scan(source, 183) {
        u64::MAX
    } else {
        183
    };
    (
        window,
        scan_traversal_context_fingerprint(source, &[], window),
    )
}

const DAY: u64 = 24 * 60 * 60;

fn set_age(path: &Path, seconds: u64) {
    fs::File::open(path)
        .unwrap()
        .set_times(
            fs::FileTimes::new()
                .set_modified(SystemTime::now() - std::time::Duration::from_secs(seconds)),
        )
        .unwrap();
}

fn age_out(path: &Path) {
    fs::File::open(path)
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(UNIX_EPOCH))
        .unwrap();
}

/// [regress] Any in-window current-limit hold must not flip the context twice,
/// for every source.
#[test]
fn admission_window_in_window_holds_keep_window_and_context() {
    for source in SOURCES {
        let (_support, mut index) = fixture(source);
        let ordinary = index
            .quarantined_snapshot_fingerprints
            .remove("entity")
            .unwrap();
        let before = window_and_context(&index, source);
        assert_eq!(before.0, 183, "{source:?}");
        for origin in ["ordinary", "legacy", "admission"] {
            let mut record = ordinary.clone();
            match origin {
                "legacy" => {
                    record.failed_reconstruction_count = 0;
                    record.retry_after_unix_seconds = 0;
                    // A stored record may still carry this contract string.
                    record.witness.contract = "snapshot_unproven_retry:v1".into();
                }
                "admission" => record.witness.item_wire_byte_limit = 128 * 1024,
                _ => {}
            }
            index
                .quarantined_snapshot_fingerprints
                .insert("entity".into(), record);
            assert_eq!(
                index.prepare_snapshot_admission_reoffer(50),
                origin == "admission"
            );
            assert_eq!(
                window_and_context(&index, source),
                before,
                "{source:?} {origin}"
            );
            index
                .quarantined_snapshot_fingerprints
                .get_mut("entity")
                .unwrap()
                .disposition = SnapshotQuarantineDisposition::SupersededTerminal;
            assert_eq!(
                window_and_context(&index, source),
                before,
                "{source:?} {origin} settled"
            );
        }
    }
}

/// [money] Outside or unknown current-limit retry incidences always stay wide,
/// for every source.
#[test]
fn admission_window_outside_or_unknown_holds_stay_wide() {
    for source in SOURCES {
        let (support, mut index) = fixture(source);
        let member = support.join("member.jsonl");
        assert_eq!(window_and_context(&index, source).0, 183, "{source:?}");
        // Within a day of the edge widens: a clock step or the gate-to-walk
        // gap cannot age it out of a narrow walk.
        set_age(&member, 183 * DAY - DAY / 2);
        assert_eq!(
            window_and_context(&index, source).0,
            u64::MAX,
            "{source:?} edge margin"
        );
        age_out(&member);
        // A recent committed mtime cannot conceal an aged-out current file.
        assert_eq!(window_and_context(&index, source).0, u64::MAX, "{source:?}");
        fs::remove_file(&member).unwrap();
        assert_eq!(
            window_and_context(&index, source).0,
            u64::MAX,
            "{source:?} stat error"
        );
        fs::create_dir(&member).unwrap();
        assert_eq!(
            window_and_context(&index, source).0,
            u64::MAX,
            "{source:?} non-file"
        );
        fs::remove_dir(&member).unwrap();
        fs::write(&member, b"").unwrap();
        index.file_snapshot_fingerprints.clear();
        assert_eq!(
            window_and_context(&index, source).0,
            u64::MAX,
            "{source:?} missing incidence"
        );
    }
}

/// [money] A resumed or forked Codex session joins several rollout files, and
/// every member's index key records the joined entity. A retry whose owner
/// file is inside the window but whose member file aged out stays wide.
#[test]
fn admission_window_codex_join_member_outside_stays_wide() {
    let source = SnapshotSource::Codex;
    let (support, mut index) = fixture(source);
    let member = support.join("forked-member.jsonl");
    fs::write(&member, b"").unwrap();
    let key = local_index_key(&member);
    index
        .files
        .insert(key.clone(), manifest_index_entry(Some("entity")));
    index
        .file_snapshot_fingerprints
        .insert(key, BTreeSet::from(["entity".into()]));
    assert_eq!(window_and_context(&index, source).0, 183, "both inside");
    age_out(&member);
    assert_eq!(
        window_and_context(&index, source).0,
        u64::MAX,
        "owner inside, member outside"
    );
}

/// [money] A persisted retry is seen on the first cycle after a reload, and an
/// empty incidence map after a reload widens and never narrows.
#[test]
fn admission_window_persisted_retry_is_seen_after_reload() {
    let entity = "e".repeat(64);
    for source in SOURCES {
        let (support, mut index) = fixture_with(source, &entity);
        let member = support.join("member.jsonl");
        for entry in index.files.values_mut() {
            entry.scan_identity_version = Some(LOCAL_SCAN_INDEX_IDENTITY_VERSION.to_string());
            entry.source_file_fingerprint = "1".repeat(64);
        }
        let path = support.join(format!("{}-scan-index-v3.json", source.api_slug()));
        let reload = |index: &mut ScanIndex| {
            index.save_fixture(&path).unwrap();
            ScanIndex::load_for_snapshot_source(&path, source).unwrap()
        };
        let loaded = reload(&mut index);
        assert_eq!(
            loaded.quarantined_snapshot_fingerprints[&entity].disposition,
            SnapshotQuarantineDisposition::RetryPending,
            "{source:?}"
        );
        assert_eq!(window_and_context(&loaded, source).0, 183, "{source:?}");
        age_out(&member);
        assert_eq!(
            window_and_context(&loaded, source).0,
            u64::MAX,
            "{source:?} reloaded retry is counted"
        );
        fs::write(&member, b"").unwrap();
        index.file_snapshot_fingerprints.clear();
        let loaded = reload(&mut index);
        assert!(loaded.file_snapshot_fingerprints.is_empty(), "{source:?}");
        assert!(
            loaded
                .quarantined_snapshot_fingerprints
                .contains_key(&entity),
            "{source:?}"
        );
        assert_eq!(
            window_and_context(&loaded, source).0,
            u64::MAX,
            "{source:?} empty incidence after reload"
        );
    }
}

#[test]
fn stopped_retry_remains_unknown_and_missing_empty_record_stays_owed() {
    let source = SnapshotSource::ClaudeCode;
    let (dir, mut index) = fixture(source);
    let path = dir.join("member.jsonl");
    let key = local_index_key(&path);
    assert!(!index.snapshot_admission_reoffer_pending_for_scan(source, 183));
    index.admission.stop_for_test(dir.as_ref());
    assert!(index.snapshot_admission_reoffer_pending_for_scan(source, 183));
    fs::remove_file(&path).unwrap();
    index.confirmed_empty_files.insert(key);
    index.activate_file_upload_context(source, "test-context".into());
    let owed = index.upload_context_owed_counts(source);
    assert_eq!((owed.empty_files, owed.owed_files), (0, 1));
    index.admission = Default::default();
    assert_eq!(index.upload_context_owed_counts(source).empty_files, 1);
}

#[test]
fn no_exclusions_skip_the_queue_and_removed_key_walks() {
    use scan_index::admission::{FILTER_CALLS, FILTER_WALKS};
    let dir = crate::test_scratch::ScratchDir::canonical("queue-guards");
    for excluded in [false, true] {
        let mut index = ScanIndex::default();
        if excluded {
            index.admission.stop_for_test(&dir.join("stopped"));
        }
        FILTER_CALLS.set(0);
        FILTER_WALKS.set(0);
        let scan = scan_source_roots(
            SnapshotSource::ClaudeCode,
            &[dir.to_path_buf()],
            &mut index,
            "2026-10-07T12:02:00Z",
            30,
        )
        .unwrap();
        assert!(scan.census_complete);
        assert_eq!(
            FILTER_CALLS.get(),
            2,
            "both selection and close must guard their walks"
        );
        assert_eq!(FILTER_WALKS.get(), if excluded { 2 } else { 0 });
    }
}

#[test]
fn first_load_filters_queued_and_orphaned_keys_before_recovery_probes() {
    use crate::snapshot_roots::confirmed::{Registry, Scope};
    use codex_file_join::tests::stopped::deny_probes;
    let dir = crate::test_scratch::ScratchDir::canonical("first-load");
    let source = SnapshotSource::ClaudeCode;
    let old = dir.join("old");
    let tree = old.join("projects");
    let live = dir.join("live");
    let mut walk = super::tests::terminal_unhealthy_traversal(String::new());
    walk.counts = Default::default();
    walk.scan_roots = vec![tree.clone(), live.clone()];
    for root in [&tree, &live] {
        fs::create_dir_all(root).unwrap();
        for name in ["queued.jsonl", "orphan.jsonl"] {
            let path = root.join(name);
            fs::write(&path, b"{}\n").unwrap();
            let key = local_index_key(&path);
            walk.observed_index_keys.insert(key.clone());
            if name == "queued.jsonl" {
                discovery::traversal::requeue_observed_keys(source, &mut walk, vec![key], "load");
            }
        }
    }
    assert_eq!(walk.pending_candidates.len(), 2);
    let path = dir.join("index.json");
    e2_pipeline_scan_fixture::bind_source_for_test(&path, source);
    let index = ScanIndex {
        traversal: Some(walk),
        ..Default::default()
    };
    state_v2::money_test_support::write_index_fixture(&index, &path, &Default::default(), 0);
    let mut registry = Registry::load(&dir).unwrap();
    let id = registry.add(&dir, source, &old).unwrap().id;
    registry.remove(source, &id).unwrap();
    registry.save(&dir).unwrap();
    let scope = Scope::capture(&dir, &dir, source).unwrap();
    deny_probes(Some(tree));
    for expected in [2, 1] {
        let (loaded, _) = ScanIndex::load_admitted(&path, source, None, |index| {
            index.admit_folders(source, &scope, &mut vec![live.clone()])
        })
        .unwrap();
        let queue = loaded.traversal.unwrap().pending_candidates;
        assert_eq!(queue.len(), expected);
        assert!(queue
            .iter()
            .all(|candidate| candidate.path.starts_with(&live)));
    }
    deny_probes(None);
}

#[test]
fn parked_twin_allows_independent_two_walk_deletion() {
    use crate::snapshot_roots::confirmed::{Registry, Scope};
    let source = SnapshotSource::ClaudeCode;
    use crate::snapshots::scan::lines::delivery::tests::next_walk;
    const NOW: &str = "2026-10-07T12:00:00Z";
    const SESSION: &str = "5e551011-0000-4000-8000-00000000d1d1";
    let root = crate::test_scratch::ScratchDir::canonical("parked-absence");
    let projects = root.join("projects");
    fs::create_dir_all(&projects).unwrap();
    let extra = root.join("extra");
    let tree = extra.join("projects");
    fs::create_dir_all(&tree).unwrap();
    let mut registry = Registry::load(&root).unwrap();
    let id = registry.add(&root, source, &extra).unwrap().id;
    registry.remove(source, &id).unwrap();
    registry.save(&root).unwrap();
    let scope = Scope::capture(&root, &root, source).unwrap();
    let mut index = ScanIndex::default();
    let gone = projects.join("unrelated.jsonl");
    let original = tree.join(format!("{SESSION}.jsonl"));
    let twin = projects.join(format!("{SESSION}.jsonl"));
    fs::write(&twin, b"{}\n").unwrap();
    fs::write(&original, b"{}\n").unwrap();
    for path in [&original, &gone] {
        index.files.insert(
            local_index_key(path),
            crate::snapshots::tests::manifest_index_entry(None),
        );
    }
    index
        .claude_account_deferred_holds
        .insert(local_index_key(&gone), "held-source".into());
    sampled_scan::set_test_now(Some(1000));
    withheld_account::support::clock(&index.withheld_memo);
    for now in [1000, 1600, 2200, 2800] {
        sampled_scan::set_test_now(Some(now));
        let mut roots = vec![projects.clone()];
        index.admit_folders(source, &scope, &mut roots);
        assert!(index.parked(&local_index_key(&twin)));
        next_walk(&mut index, &roots, NOW, 7);
        let traversal = index.traversal.as_ref().unwrap();
        assert_eq!(traversal.counts.unreadable_path_count, 0);
        assert!(traversal.pending_candidates.is_empty());
        index.probe_absent_claude_account_deferred_holds();
        assert_eq!(
            index.claude_account_deferred_hold_count(),
            usize::from(now == 1000)
        );
        assert!(index.files.contains_key(&local_index_key(&original)));
    }
    sampled_scan::set_test_now(None);
}
