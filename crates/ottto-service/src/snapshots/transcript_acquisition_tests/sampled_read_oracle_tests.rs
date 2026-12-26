//! Sampled reads without the hourly audit: an older build's tags, growth after
//! a first read, a quiet census hold's one verifying re-read, and the hold-only
//! absence inventory that shares the absence proof.
use super::*;

/// [money] An entry an older build left with a complete sampled tag grows
/// long after the tag's deadline: each page reads only the appended bytes as
/// a Tail, its body equals the cold Full's in totals and placement, the tag
/// is gone, and no page reads Full.
#[test]
fn a_tagged_first_read_then_growth_tails_and_equals_cold_full() {
    if !crate::heap_layout_bound::layout_supported() {
        return;
    }
    for source in [SnapshotSource::ClaudeCode, SnapshotSource::Codex] {
        let fixture = ScanFixture::new(source);
        let cache = Arc::new(sampled_scan::SharedCache::default());
        fixture.file.append(&usage(source, 100, 0, "fixture-model"));
        let (mut index, _, modes) = production_scan(
            &fixture,
            source,
            ScanIndex::default(),
            Some(cache.clone()),
            "account-a",
        );
        assert_eq!(modes, (1, 0, 0), "first read {source:?}");
        let key = local_index_key(&fixture.file.0);
        index.files.get_mut(&key).unwrap().scan_identity_version = Some(format!(
            "{LOCAL_SCAN_INDEX_IDENTITY_VERSION}+sampled_unverified:v2:1:c"
        ));
        // Two hours on: past any deadline an older build stored.
        sampled_scan::set_test_now(Some(sampled_scan::now_seconds() + 7_200));
        for id in 1..3 {
            fixture
                .file
                .append(&usage(source, 100 + id as u64 * 30, id, "fixture-model"));
            let (next, scan, modes) =
                production_scan(&fixture, source, index, Some(cache.clone()), "account-a");
            assert_eq!(modes, (0, 1, 0), "growth tails {source:?} append {id}");
            let (_, cold, _) =
                production_scan(&fixture, source, ScanIndex::default(), None, "account-a");
            assert_eq!(
                production_body(source, scan),
                production_body(source, cold),
                "Tail equals cold Full {source:?} append {id}"
            );
            assert_eq!(
                next.files[&key].scan_identity_version.as_deref(),
                Some(LOCAL_SCAN_INDEX_IDENTITY_VERSION)
            );
            index = next;
        }
        sampled_scan::set_test_now(None);
    }
}

/// Writes the record a complete, non-Full, itemless parse of the entry's
/// current revision leaves: identity-incomplete and unverified, so it holds
/// its root.
fn seed_identity_incomplete_hold(index: &mut ScanIndex, path: &std::path::Path) {
    let key = local_index_key(path);
    let fingerprint = index.files[&key].source_file_fingerprint.clone();
    claude_request_census::record_claude_request_census(
        index,
        claude_request_census::ClaudeRequestCensusParse {
            path,
            index_key: &key,
            source_file_fingerprint: &fingerprint,
            census_window_end: NOW,
            complete: true,
            lossy: false,
            source_verified: false,
            continued_source: false,
            itemless_request_hashes: vec![claude_request_census::claude_request_hash("request-0")],
            opened_birth: None,
            modified_unix_seconds: 0,
        },
        &[],
    );
    assert!(
        claude_request_census::holds_for_verifying_read(index, &key),
        "precondition: the record holds its root"
    );
}

/// The Full reasons a captured page's `native_collection_page` record names.
fn page_full_reasons(records: &[Value]) -> Value {
    records
        .iter()
        .find(|record| record["stage"] == "native_collection_page")
        .map_or(Value::Null, |record| {
            record["counts"]["sampled_acquisition"]["page_events"]["full_reasons"].clone()
        })
}

/// Expected `census_hold_release_full` totals (test-thread local), with none
/// waiting.
fn hold_release_full(
    attempted: u64,
    verified: u64,
    unverifiable: u64,
) -> claude_request_census::HoldReleaseFull {
    claude_request_census::HoldReleaseFull {
        attempted,
        verified,
        unverifiable,
        waiting: 0,
    }
}

/// [money] An identity-incomplete, unverified census record on a quiet file,
/// as a complete non-Full read leaves it, holds its root while the file stays
/// unread. The pre-save queue re-arms it once for the file's state; the next
/// page reads it Full exactly once, counted as `census_verify`, which releases
/// the root with the cold Full's body. The next pre-save step counts the
/// attempt `verified`; later pages queue nothing and read nothing.
#[test]
fn a_quiet_identity_incomplete_hold_reads_full_once_and_releases_its_root() {
    if !crate::heap_layout_bound::layout_supported() {
        return;
    }
    let source = SnapshotSource::ClaudeCode;
    let fixture = ScanFixture::new(source);
    let cache = Arc::new(sampled_scan::SharedCache::default());
    let roots = [fixture.root.clone()];
    fixture.file.append(&usage(source, 100, 0, "fixture-model"));
    let (mut index, first, modes) = production_scan(
        &fixture,
        source,
        ScanIndex::default(),
        Some(cache.clone()),
        "account-a",
    );
    assert_eq!(modes, (1, 0, 0), "first read");
    let key = local_index_key(&fixture.file.0);
    seed_identity_incomplete_hold(&mut index, &fixture.file.0);
    let held = |index: &ScanIndex| claude_request_census::holds_for_verifying_read(index, &key);
    let (unread, _, modes) = production_scan(
        &fixture,
        source,
        index.clone(),
        Some(cache.clone()),
        "account-a",
    );
    assert_eq!(modes, (0, 0, 0), "a quiet file is not read on its own");
    assert!(held(&unread), "so its root stays held");

    first.queue_identity_hold_rereads(&mut index, &roots, BACKFILL_WINDOW_DAYS);
    assert!(
        index.files[&key].source_file_fingerprint.is_empty(),
        "the queue re-arms the entry"
    );
    assert_eq!(
        claude_request_census::census_hold_release_full_totals(),
        hold_release_full(1, 0, 0)
    );

    let ((mut index, reread, modes), records) = crate::local_resource_diagnostics::capture(|| {
        production_scan(&fixture, source, index, Some(cache.clone()), "account-a")
    });
    assert_eq!(modes, (1, 0, 0), "exactly one counted Full re-read");
    assert_eq!(page_full_reasons(&records), json!({"census_verify": 1}));
    assert!(!held(&index), "the loss-free Full releases the root");
    let (_, cold, _) = production_scan(&fixture, source, ScanIndex::default(), None, "account-a");
    assert_eq!(
        production_body(source, reread),
        production_body(source, cold),
        "the re-read's body equals the cold Full's"
    );

    let settled = index.files[&key].source_file_fingerprint.clone();
    assert!(!settled.is_empty());
    first.queue_identity_hold_rereads(&mut index, &roots, BACKFILL_WINDOW_DAYS);
    assert_eq!(
        index.files[&key].source_file_fingerprint, settled,
        "nothing is owed after the release"
    );
    assert_eq!(
        claude_request_census::census_hold_release_full_totals(),
        hold_release_full(1, 1, 0),
        "the attempt is counted verified once, and nothing new is queued"
    );
    first.queue_identity_hold_rereads(&mut index, &roots, BACKFILL_WINDOW_DAYS);
    assert_eq!(
        claude_request_census::census_hold_release_full_totals(),
        hold_release_full(1, 1, 0),
        "judged once"
    );
    assert_eq!(
        claude_request_census::census_hold_release_full_fields(),
        " census_hold_release_full{outcome=\"attempted\"}=1 \
         census_hold_release_full{outcome=\"verified\"}=1",
        "the census line carries only the nonzero outcomes"
    );
    let (_, _, modes) = production_scan(&fixture, source, index, Some(cache), "account-a");
    assert_eq!(modes, (0, 0, 0), "then quiet");
}

/// [money] A held file whose parse is never loss-free (a malformed line) is
/// attempted once per file state, never on a timer. Its one `census_verify`
/// Full finishes with the record still unverified, so the root stays held;
/// the next pre-save step counts it once as `unverifiable`.
/// Two more pages and a clock six hours on queue nothing and read nothing,
/// even with the record held again at the same state. An append changes the
/// file's state; past the six-hour floor after the last attempt, that allows
/// exactly one new attempt.
///
/// A lossy parse writes a `Lossy` record, not an identity-incomplete one; the
/// hold is seeded again after each read to stand for a parse that stays
/// identity-incomplete and unverified, which is what the guard must stop.
#[test]
fn an_unverifiable_identity_hold_reads_full_once_per_file_state() {
    if !crate::heap_layout_bound::layout_supported() {
        return;
    }
    let source = SnapshotSource::ClaudeCode;
    let fixture = ScanFixture::new(source);
    let cache = Arc::new(sampled_scan::SharedCache::default());
    let roots = [fixture.root.clone()];
    let append_raw = |bytes: &[u8]| {
        use std::io::Write as _;
        std::fs::OpenOptions::new()
            .append(true)
            .open(&fixture.file.0)
            .unwrap()
            .write_all(bytes)
            .unwrap();
    };
    append_raw(b"{malformed\n");
    fixture.file.append(&usage(source, 100, 0, "fixture-model"));
    let (mut index, first, modes) = production_scan(
        &fixture,
        source,
        ScanIndex::default(),
        Some(cache.clone()),
        "account-a",
    );
    assert_eq!(modes, (1, 0, 0), "first read");
    let key = local_index_key(&fixture.file.0);
    seed_identity_incomplete_hold(&mut index, &fixture.file.0);
    let queue = |index: &mut ScanIndex| {
        first.queue_identity_hold_rereads(index, &roots, BACKFILL_WINDOW_DAYS);
        claude_request_census::census_hold_release_full_totals()
    };

    assert_eq!(queue(&mut index), hold_release_full(1, 0, 0));
    let ((mut index, _, modes), records) = crate::local_resource_diagnostics::capture(|| {
        production_scan(&fixture, source, index, Some(cache.clone()), "account-a")
    });
    assert_eq!(modes, (1, 0, 0), "one Full re-read");
    assert_eq!(page_full_reasons(&records), json!({"census_verify": 1}));
    let record = index
        .claude_request_census_for_test()
        .record_for_test(&key)
        .unwrap();
    assert!(
        record.unverified_for_test(),
        "the lossy Full leaves it unverified"
    );
    assert_eq!(
        queue(&mut index),
        hold_release_full(1, 0, 1),
        "counted unverifiable once, not queued again"
    );

    let start = sampled_scan::now_seconds();
    for (pass, now) in [
        (0, start),
        (1, start),
        (2, start + crate::snapshots::LISTING_OWED_PACE_SECONDS),
    ] {
        sampled_scan::set_test_now(Some(now));
        seed_identity_incomplete_hold(&mut index, &fixture.file.0);
        let fingerprint = index.files[&key].source_file_fingerprint.clone();
        assert_eq!(
            queue(&mut index),
            hold_release_full(1, 0, 1),
            "pass {pass}: no new attempt on the same file state, counted once"
        );
        assert_eq!(index.files[&key].source_file_fingerprint, fingerprint);
        let (next, _, modes) =
            production_scan(&fixture, source, index, Some(cache.clone()), "account-a");
        assert_eq!(modes, (0, 0, 0), "pass {pass}: no Full");
        index = next;
    }

    // A new attempt needs a changed file and the floor after the last
    // attempt: the clock is past both. The watcher hints the appended file,
    // as the daemon's does; the fixture's fixed collection time never
    // re-lists a kept walk on its own.
    sampled_scan::set_test_now(Some(
        start + crate::snapshots::LISTING_OWED_PACE_SECONDS + 1,
    ));
    let size = index.files[&key].size_bytes;
    fixture.file.append(&usage(source, 130, 1, "fixture-model"));
    let (next, _, modes) = production_scan_hinted(
        &fixture,
        source,
        index,
        Some(cache.clone()),
        "account-a",
        std::slice::from_ref(&fixture.file.0),
    );
    assert_ne!(modes, (0, 0, 0), "the hinted append is read");
    assert!(
        next.files[&key].size_bytes > size,
        "the entry records the file's new state"
    );
    index = next;
    seed_identity_incomplete_hold(&mut index, &fixture.file.0);
    assert_eq!(
        queue(&mut index),
        hold_release_full(2, 0, 1),
        "a changed file allows one new attempt"
    );
    let ((_, _, modes), records) = crate::local_resource_diagnostics::capture(|| {
        production_scan(&fixture, source, index, Some(cache), "account-a")
    });
    assert_eq!(modes, (1, 0, 0), "its one Full");
    assert_eq!(page_full_reasons(&records), json!({"census_verify": 1}));
    sampled_scan::set_test_now(None);
}

/// A second session's file beside the fixture's, and one response line of it.
fn second_session(fixture: &ScanFixture) -> Fixture {
    let other = Fixture(fixture.root.join("second-session.jsonl"));
    fs::write(&other.0, "").unwrap();
    other
}

fn second_usage(n: u64, id: usize) -> Value {
    let mut line = usage(SnapshotSource::ClaudeCode, n, id, "fixture-model");
    line["sessionId"] = json!("second-session");
    line["requestId"] = json!(format!("second-req-{id}"));
    line["message"]["id"] = json!(format!("second-response-{id}"));
    line
}

/// Bodies in session order: a hinted page and a listing meet files differently.
fn bodies_by_session(scan: SourceScanResult) -> Vec<Value> {
    let mut bodies = production_body(SnapshotSource::ClaudeCode, scan)
        .as_array()
        .unwrap()
        .clone();
    bodies.sort_by_key(|body| body["source_session_id"].as_str().unwrap().to_owned());
    bodies
}

/// [money] A held file that grows between every two pages gets its queued
/// verifying Full on the next page, then only Tails until six hours after
/// that attempt, when one more is allowed. Another session that grows on the
/// same pages is read on each of them. Every page's bodies equal the cold
/// Full's.
#[test]
fn a_held_file_that_keeps_growing_reads_full_once_per_six_hours() {
    if !crate::heap_layout_bound::layout_supported() {
        return;
    }
    let source = SnapshotSource::ClaudeCode;
    let fixture = ScanFixture::new(source);
    let other = second_session(&fixture);
    let cache = Arc::new(sampled_scan::SharedCache::default());
    let roots = [fixture.root.clone()];
    let start = sampled_scan::now_seconds();
    sampled_scan::set_test_now(Some(start));
    fixture.file.append(&usage(source, 100, 0, "fixture-model"));
    other.append(&second_usage(90, 0));
    let (mut index, first, modes) = production_scan(
        &fixture,
        source,
        ScanIndex::default(),
        Some(cache.clone()),
        "account-a",
    );
    assert_eq!(modes, (2, 0, 0), "first reads");
    let key = local_index_key(&fixture.file.0);
    let pace = crate::snapshots::LISTING_OWED_PACE_SECONDS;
    let (mut attempts, mut verified) = (0, 0);
    for (step, (after, attempted)) in [(0, true), (1, false), (pace - 1, false), (pace, true)]
        .into_iter()
        .enumerate()
    {
        sampled_scan::set_test_now(Some(start + after));
        seed_identity_incomplete_hold(&mut index, &fixture.file.0);
        first.queue_identity_hold_rereads(&mut index, &roots, BACKFILL_WINDOW_DAYS);
        attempts += u64::from(attempted);
        assert_eq!(
            claude_request_census::census_hold_release_full_totals(),
            hold_release_full(attempts, verified, 0),
            "step {step}: queued at most once per six hours"
        );
        let (n, id) = (130 + step as u64 * 30, step + 1);
        fixture.file.append(&usage(source, n, id, "fixture-model"));
        other.append(&second_usage(n, id));
        let ((next, scan, modes), records) = crate::local_resource_diagnostics::capture(|| {
            production_scan_hinted(
                &fixture,
                source,
                index,
                Some(cache.clone()),
                "account-a",
                &[fixture.file.0.clone(), other.0.clone()],
            )
        });
        if attempted {
            assert_eq!(modes, (1, 1, 0), "step {step}: one Full, the other Tails");
            assert_eq!(page_full_reasons(&records), json!({"census_verify": 1}));
            assert!(
                !claude_request_census::holds_for_verifying_read(&next, &key),
                "step {step}: the loss-free Full releases the root"
            );
        } else {
            assert_eq!(modes, (0, 2, 0), "step {step}: both files Tail");
        }
        let (_, cold, _) =
            production_scan(&fixture, source, ScanIndex::default(), None, "account-a");
        let read = bodies_by_session(scan);
        assert_eq!(read.len(), 2, "step {step}: both sessions on this page");
        assert_eq!(read, bodies_by_session(cold), "step {step}");
        // The page's own pre-save step judges its finished attempt.
        index = next;
        first.queue_identity_hold_rereads(&mut index, &roots, BACKFILL_WINDOW_DAYS);
        verified += u64::from(attempted);
        assert_eq!(
            claude_request_census::census_hold_release_full_totals(),
            hold_release_full(attempts, verified, 0),
            "step {step}: the grown file's verifying read is counted"
        );
    }
    sampled_scan::set_test_now(None);
}

/// [money] While the growth pace would refuse the verifying Full, a queued
/// held file that has grown reads its appended bytes as usual instead of
/// waiting out the pace, and the file is not marked for another try.
#[test]
fn a_paced_verifying_read_tails_the_growth_instead_of_deferring_it() {
    if !crate::heap_layout_bound::layout_supported() {
        return;
    }
    let source = SnapshotSource::ClaudeCode;
    let fixture = ScanFixture::new(source);
    let cache = Arc::new(sampled_scan::SharedCache::default());
    let start = sampled_scan::now_seconds();
    sampled_scan::set_test_now(Some(start));
    fixture.file.append(&usage(source, 100, 0, "fixture-model"));
    let (mut index, _, _) = production_scan(
        &fixture,
        source,
        ScanIndex::default(),
        Some(cache.clone()),
        "account-a",
    );
    let key = local_index_key(&fixture.file.0);
    for (step, (after, expected)) in [(0, (1, 0, 0)), (60, (0, 1, 0))].into_iter().enumerate() {
        sampled_scan::set_test_now(Some(start + after));
        seed_identity_incomplete_hold(&mut index, &fixture.file.0);
        // The explicit-reparse witness, as a released account hold leaves it.
        index
            .files
            .get_mut(&key)
            .unwrap()
            .source_file_fingerprint
            .clear();
        fixture
            .file
            .append(&usage(source, 130 + after, step + 1, "fixture-model"));
        let (next, scan, modes) = production_scan_hinted(
            &fixture,
            source,
            index,
            Some(cache.clone()),
            "account-a",
            std::slice::from_ref(&fixture.file.0),
        );
        assert_eq!(modes, expected, "step {step}");
        let (_, cold, _) =
            production_scan(&fixture, source, ScanIndex::default(), None, "account-a");
        assert_eq!(
            production_body(source, scan),
            production_body(source, cold),
            "step {step}: the page carries all usage"
        );
        assert!(!next.files[&key].source_file_fingerprint.is_empty());
        index = next;
    }
    sampled_scan::set_test_now(None);
}

/// [behaviour] Hold-only removal requires stable rooted absence twice.
#[test]
fn hold_only_inventory_requires_two_secure_absence_observations() {
    use std::os::unix::fs::symlink;
    for ancestor in [
        "present",
        "missing",
        "symlink",
        "dangling",
        "file",
        "root_missing",
    ] {
        let fixture = ScanFixture::new(SnapshotSource::ClaudeCode);
        let parent = fixture.root.join("held-parent");
        fs::create_dir(&parent).unwrap();
        let path = parent.join("held-new.jsonl");
        match ancestor {
            "missing" => fs::remove_dir(&parent).unwrap(),
            "symlink" => {
                fs::remove_dir(&parent).unwrap();
                symlink(&fixture.dir, &parent).unwrap();
            }
            "dangling" => {
                fs::remove_dir(&parent).unwrap();
                symlink("unavailable-target", &parent).unwrap();
            }
            "file" => {
                fs::remove_dir(&parent).unwrap();
                fs::write(&parent, b"not a directory").unwrap();
            }
            "root_missing" => fs::remove_dir_all(&fixture.root).unwrap(),
            _ => {}
        }
        let key = local_index_key(&path);
        let mut index = ScanIndex::default();
        index
            .claude_account_deferred_holds
            .insert(key.clone(), "withheld-new-revision".into());
        ensure_bounded_traversal(
            SnapshotSource::ClaudeCode,
            std::slice::from_ref(&fixture.root),
            &mut index,
            NOW,
            BACKFILL_WINDOW_DAYS,
        );
        crate::snapshots::scan::lines::delivery::tests::walk_all(&mut index, BACKFILL_WINDOW_DAYS);
        assert!(index.files.is_empty(), "held-new has no committed entry");
        withheld_account::support::clock(&index.withheld_memo);
        sampled_scan::set_test_now(Some(1_000));
        withheld_account::support::clock(&index.withheld_memo);
        index.probe_absent_claude_account_deferred_holds();
        assert!(
            index.claude_account_deferred_holds.contains_key(&key),
            "one observation keeps custody"
        );
        crate::snapshots::scan::lines::delivery::tests::next_walk(
            &mut index,
            std::slice::from_ref(&fixture.root),
            NOW,
            BACKFILL_WINDOW_DAYS,
        );
        sampled_scan::set_test_now(Some(1_600));
        crate::local_resource_diagnostics::withheld_support::take_withheld();
        withheld_account::support::clock(&index.withheld_memo);
        index.probe_absent_claude_account_deferred_holds();
        let removed = matches!(ancestor, "present" | "missing");
        assert_eq!(
            !index.claude_account_deferred_holds.contains_key(&key),
            removed,
            "{ancestor}"
        );
        assert_eq!(
            crate::local_resource_diagnostics::withheld_support::take_withheld()[0],
            if removed {
                BTreeMap::from([("deleted", 1)])
            } else {
                BTreeMap::new()
            }
        );
        assert!(index.files.is_empty(), "no membership invented");
        sampled_scan::set_test_now(None);
    }
}

/// [behaviour] Inventory never probes an imported tail beyond the existing cap.
#[test]
fn hold_only_absence_inventory_never_exceeds_existing_4096_bound() {
    let fixture = ScanFixture::new(SnapshotSource::ClaudeCode);
    let blocked = fixture.root.join("a-unavailable");
    fs::write(&blocked, b"not a directory").unwrap();
    let eligible = local_index_key(&fixture.root.join("z-positively-missing.jsonl"));
    let mut index = ScanIndex::default();
    for n in 0..MAX_CLAUDE_ACCOUNT_DEFERRED_HOLDS {
        index.claude_account_deferred_holds.insert(
            local_index_key(&blocked.join(format!("{n:05}.jsonl"))),
            "held".into(),
        );
    }
    index
        .claude_account_deferred_holds
        .insert(eligible.clone(), "held-new".into());
    ensure_bounded_traversal(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&fixture.root),
        &mut index,
        NOW,
        BACKFILL_WINDOW_DAYS,
    );
    crate::snapshots::scan::lines::delivery::tests::walk_all(&mut index, BACKFILL_WINDOW_DAYS);
    withheld_account::support::clock(&index.withheld_memo);
    index.probe_absent_claude_account_deferred_holds();
    assert_eq!(
        index.claude_account_deferred_holds.len(),
        MAX_CLAUDE_ACCOUNT_DEFERRED_HOLDS + 1
    );
    assert!(
        index.claude_account_deferred_holds.contains_key(&eligible),
        "over-bound imported tail was not probed or dropped"
    );
    // Indexed/hint callers can name an imported tail too; the central gate
    // must keep it even with memo capacity and two spaced secure absences.
    let members = index.observed_account_members();
    for now in [1_000, 1_600] {
        sampled_scan::set_test_now(Some(now));
        assert!(!index.retire_absent_account_hold(&eligible, &members));
        assert!(index.claude_account_deferred_holds.contains_key(&eligible));
    }
    index
        .claude_account_deferred_holds
        .retain(|key, _| key == &eligible);
    withheld_account::support::clock(&index.withheld_memo);
    index.probe_absent_claude_account_deferred_holds();
    assert_eq!(index.claude_account_deferred_hold_count(), 1);
    crate::snapshots::scan::lines::delivery::tests::next_walk(
        &mut index,
        std::slice::from_ref(&fixture.root),
        NOW,
        BACKFILL_WINDOW_DAYS,
    );
    sampled_scan::set_test_now(Some(sampled_scan::now_seconds() + 600));
    withheld_account::support::clock(&index.withheld_memo);
    index.probe_absent_claude_account_deferred_holds();
    sampled_scan::set_test_now(None);
    assert!(
        index.claude_account_deferred_holds.is_empty(),
        "the next bounded inventory proves eligible absence"
    );
    // A large missing population must leave some debt unadmitted rather than
    // pin a descriptor for every key; admitted batches must still make progress.
    for n in 0..80 {
        index.claude_account_deferred_holds.insert(
            local_index_key(&fixture.root.join(format!("missing-{n}.jsonl"))),
            "held".into(),
        );
    }
    sampled_scan::set_test_now(Some(1_000));
    withheld_account::support::clock(&index.withheld_memo);
    index.probe_absent_claude_account_deferred_holds();
    crate::snapshots::scan::lines::delivery::tests::next_walk(
        &mut index,
        std::slice::from_ref(&fixture.root),
        NOW,
        BACKFILL_WINDOW_DAYS,
    );
    sampled_scan::set_test_now(Some(1_600));
    withheld_account::support::clock(&index.withheld_memo);
    index.probe_absent_claude_account_deferred_holds();
    let remaining = index.claude_account_deferred_hold_count();
    assert!(
        remaining > 0 && remaining < 80,
        "descriptor admission keeps debt and makes progress"
    );
    for step in 2..=80 {
        crate::snapshots::scan::lines::delivery::tests::next_walk(
            &mut index,
            std::slice::from_ref(&fixture.root),
            NOW,
            BACKFILL_WINDOW_DAYS,
        );
        sampled_scan::set_test_now(Some(1_000 + step * 600));
        withheld_account::support::clock(&index.withheld_memo);
        index.probe_absent_claude_account_deferred_holds();
        if index.claude_account_deferred_hold_count() == 0 {
            break;
        }
    }
    assert_eq!(index.claude_account_deferred_hold_count(), 0);
    sampled_scan::set_test_now(None);
}
