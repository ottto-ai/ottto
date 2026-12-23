//! An unavailable home releases the transient parser but keeps its earned progress.
use super::*;
use crate::snapshots::scan_index::admission::probes::deny_probes;

#[test]
fn unavailable_job_releases_slot_and_keeps_progress_and_pacing_in_one_cache() {
    if !crate::heap_layout_bound::layout_supported() {
        return;
    }
    let a = ScanRoot::new(1);
    let b = ScanRoot::with_sessions(&[(SESSION_B, 40)]);
    let cache = Arc::new(SharedCache::default());
    let key = local_index_key(&a.file(SESSION));
    let (prior, first) = page(&a, ScanIndex::default(), Some(cache.clone()));
    assert_eq!(first.snapshots.len(), 1);
    let committed = prior.files[&key].size_bytes;
    for n in 2..=80 {
        a.append(SESSION, &token_line(n));
    }
    let t0 = std::time::Instant::now();
    with_test_limits(2048, 1024, 64, || {
        let (paused, partial) =
            with_pace_clock(Some(t0), false, || page(&a, prior, Some(cache.clone())));
        assert!(partial.snapshots.is_empty());
        assert!(cache.cursor_job_owns(&key));
        let (mut index, _) = with_pace_clock(Some(t0 + secs(1)), false, || {
            continuation_page_in(
                &a.root,
                paused,
                &cache,
                "cursor-fixture",
                NOW,
                BACKFILL_WINDOW_DAYS,
                Some(secs(600)),
                |_| {},
            )
        });
        index.admission.exclude_for_test(&a.root);
        deny_probes(Some(a.root.clone()));
        let mut published = 0;
        for n in 2..66 {
            let (next, scan) = with_pace_clock(Some(t0 + secs(n)), false, || {
                page(&b, index, Some(cache.clone()))
            });
            index = next;
            assert_eq!(index.files[&key].size_bytes, committed);
            for item in scan.snapshots {
                assert_eq!(item.source_session_id, SESSION_B);
                published += 1;
            }
            if published > 0 {
                break;
            }
        }
        assert_eq!(published, 1, "{}", counters(&cache));
        assert_eq!(counter(&cache, |c| c.jobs_lost), 1);
        deny_probes(None);
        index.admission = Default::default();
        let (pending, scan) = with_pace_clock(Some(t0 + secs(70)), false, || {
            page(&a, index, Some(cache.clone()))
        });
        assert!(scan.snapshots.is_empty());
        assert!(pending_hint(&pending, &a.file(SESSION)).is_some());
        assert!(cache.cursor_slot_free());
        index = pending;
        let mut offered = vec![];
        for n in 601..665 {
            let (next, scan) = with_pace_clock(Some(t0 + secs(n)), false, || {
                page(&a, index, Some(cache.clone()))
            });
            index = next;
            offered.extend(scan.snapshots.iter().map(|s| s.input_tokens));
            if !offered.is_empty() {
                break;
            }
        }
        assert_eq!(offered, [8000]);
        assert_eq!(index.files[&key].size_bytes, a.len(SESSION));
        let (_, quiet) = with_pace_clock(Some(t0 + secs(700)), false, || {
            page(&a, index, Some(cache.clone()))
        });
        assert!(quiet.snapshots.is_empty());
    });
}

#[test]
fn a_paused_process_rollout_survives_outside_the_current_roots() {
    use crate::snapshot_roots::confirmed;
    if !crate::heap_layout_bound::layout_supported() {
        return;
    }
    let fixture = ScanRoot::new(80);
    let cache = Arc::new(SharedCache::default());
    let dir = crate::test_scratch::ScratchDir::canonical("paused-process");
    let source = SnapshotSource::Codex;
    confirmed::tests::change_roster(&dir, source);
    let scope = confirmed::Scope::capture(&dir, &dir, source).unwrap();
    with_test_limits(2048, 1024, 64, || {
        let (mut index, _) = paused_singleton(&fixture, &cache);
        index.admit_folders(source, &scope, &mut vec![dir.join("default/sessions")]);
        let resumed = cache.cursor_resume(&Scope("cursor-fixture".into()), false, |job| {
            admission::allowed(job, &index)
        });
        assert!(resumed.is_some());
        assert_eq!(counter(&cache, |c| c.jobs_lost), 0);
    });
}
