//! Logical retries reserve a revision even when no answer is saved.
use super::*;

#[test]
fn every_rise_syncs_file_and_directory_and_unchanged_clock_writes_only_the_marker() {
    use super::super::super::checkpoint::{IO_BYTES, SYNCED_DIRS};
    let now = 1_800_000_000_000_000_000;
    let dir = ScratchDir::new("clock-sync");
    for next in [now, now + 1, now + 600_000_000_000, now + 600_000_000_001] {
        SYNCED_DIRS.with(|dirs| dirs.borrow_mut().clear());
        let before = IO_BYTES.with(|io| io.get().1);
        PassClock::default().sample_clock(&dir, instant(next));
        assert_eq!(saved_mark(&dir), next);
        assert_eq!(fs::metadata(dir.join(CLOCK_FILE)).unwrap().len(), 29);
        // write_atomic credits bytes only after the temporary file sync.
        assert_eq!(
            IO_BYTES.with(|io| io.get().1) - before,
            fs::metadata(dir.join(CLOCK_FILE)).unwrap().len()
        );
        assert_eq!(SYNCED_DIRS.with(|dirs| dirs.take()), [dir.to_path_buf()]);
    }
    let mut e = Example::new(|_| {});
    hold_clock_above_passes(&e.dir);
    e.relay.status = 500;
    e.pass(true);
    let mark = saved_mark(&e.dir);
    for _ in 0..3 {
        assert_marker_only(&mut e);
        assert_eq!(saved_mark(&e.dir), mark);
    }
}

#[test]
fn counted_writes_match_atomic_bytes_on_retry_and_refresh() {
    let mut e = Example::new(|_| {});
    hold_clock_above_passes(&e.dir);
    e.relay.status = 500;
    for pass in 0..4 {
        if pass == 2 {
            e.now += time::Duration::days(8);
        }
        if pass == 3 {
            e.relay.status = 200;
        }
        if pass == 1 {
            assert_marker_only(&mut e);
            continue;
        }
        let before = super::super::super::checkpoint::IO_BYTES.with(|io| io.get().1);
        let stats = e.execute(false, Some(true)).0;
        let after = super::super::super::checkpoint::IO_BYTES.with(|io| io.get().1);
        assert_eq!(stats.state_bytes, after - before);
        assert!(stats.state_bytes > 0);
        assert_eq!(stats.session_writes.frozen_uncompressed, 0);
        assert_eq!(stats.session_writes.ack_packed > 0, pass == 3);
        assert_eq!(stats.session_writes.receipts_uncompressed > 0, pass == 3);
    }
    assert!(!e.run(false).windows.contains_key("scopes_loaded"));
}

#[test]
fn retry_resends_identical_rows_with_a_new_revision() {
    let mut e = Example::new(|r| {
        let mut s = rows(3, 5);
        s.windows[0].1[0].1 = Some("bad\nmodel".into());
        r.units.insert(10, (1, s));
    });
    e.relay
        .replies
        .push_back(json!({"accepted":true,"results":[]}));
    assert_eq!(e.run(false).windows["nulled"], 1);
    let ack = e.ack();
    assert!(ack.windows.is_empty());
    assert_eq!(e.run(false).windows["nulled"], 1);
    roll::assert_retry(&e.relay.bodies[0], &e.relay.bodies[1]);
    assert!(!e.relay.bodies[1].to_string().contains("bad"));
    assert!(e.ack().windows.values().next().unwrap().frozen.is_empty());
}

#[test]
fn split_pieces_share_revision_and_resend_whole() {
    let mut e = Example::new(|r| {
        r.units.insert(10, (7, rows(11000, 56)));
    });
    e.relay.replies.extend([
        json!({"accepted":true,"results":["stored"]}),
        json!({"accepted":true,"results":["unknown"]}),
    ]);
    assert!(e.pass(true));
    let first = std::mem::take(&mut e.relay.bodies);
    assert!(first.len() >= 2);
    let units = first
        .iter()
        .flat_map(|v| v["units"].as_array().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(units[0]["pieces"], units.len());
    assert_eq!(units[0]["rows"].as_array().unwrap().len(), 5000);
    for (i, u) in units.iter().enumerate() {
        assert_eq!(u["revision"], 7);
        assert_eq!(u["piece"], i);
        assert_eq!(u.get("pieces").is_some(), i == 0);
    }
    assert!(e.ack().windows.is_empty());
    assert!(e.pass(true));
    assert_eq!(e.relay.bodies.len(), first.len());
    for (original, retry) in first.iter().zip(&e.relay.bodies) {
        roll::assert_retry(original, retry);
    }
    assert!(!e.pass(true));
    assert_eq!(e.relay.bodies.len(), first.len());
}

#[test]
fn split_timeout_keeps_details_until_complete() {
    let mut e = Example::new(|r| {
        r.units.insert(10, (7, rows(11000, 56)));
    });
    e.relay.fail_after = Some(1);
    assert!(e.pass(true));
    assert_eq!(e.relay.bodies.len(), 1);
    assert!(e.ack().windows.is_empty());
    assert!(e.index.owed_windows.contains(SCOPE));

    // The next pass starts a fresh revision, even for the first POST
    // whose pieces reached the server before the timeout.
    e.relay.fail_after = None;
    assert!(e.pass(true));
    roll::assert_retry(&e.relay.bodies[0], &e.relay.bodies[1]);
    let pieces: Vec<_> = e.relay.bodies[1..]
        .iter()
        .flat_map(|body| body["units"].as_array().unwrap())
        .collect();
    assert!(pieces.len() > 1);
    assert_eq!(pieces[0]["pieces"], pieces.len());
    for (i, piece) in pieces.iter().enumerate() {
        assert_eq!(piece["piece"], i);
        assert_eq!(piece["revision"], pieces[0]["revision"]);
    }
    assert!(e.ack().windows.values().next().unwrap().exact(7));
    let uploads = &e.relay.compositions;
    assert!(uploads.last().unwrap().get("sessions_7d").is_some());

    let posts = e.relay.bodies.len();
    assert!(!e.pass(true));
    let uploads = &e.relay.compositions;
    assert!(uploads.last().unwrap().get("sessions_7d").is_none());
    assert_eq!(e.relay.bodies.len(), posts);
}

#[test]
fn damaged_later_shard_bounds_mask_retries_without_touching_receipts() {
    let mut e = Example::new(|_| {});
    e.relay.status = 500;
    e.pass(true);
    let path = scope_path(&e.dir, SOURCE, SCOPE);
    let ack = ack_path(&e.dir, SOURCE, SCOPE);
    let receipt = std::fs::read(&ack).unwrap();
    let mut scope = super::super::super::scope::load_scope(&path, SOURCE, SCOPE)
        .unwrap()
        .unwrap();
    let other = (0..100)
        .map(|i| format!("absent-{i}.jsonl"))
        .find(|name| shard_id(name) != shard_id(KEY))
        .unwrap();
    assert!(!e.dir.join(KEY).exists() && !e.dir.join(&other).exists());
    let id = shard_id(&other);
    let (_, state) = counted();
    scope.files.insert(other, checkpoint(&state));
    scope.save_shard(&path, id, 1, |_, _| {}).unwrap();
    save_scope(&path, SOURCE, &scope, &mut 0).unwrap();
    e.index.owed_shards.clear(); // Legacy index with no shard selection.
    let manifest = std::fs::read(&path).unwrap();
    let first = path.with_extension(format!("s{:03}.1.zst", id.min(shard_id(KEY))));
    let healthy = std::fs::read(&first).unwrap();
    let last = path.with_extension(format!("s{:03}.1.zst", id.max(shard_id(KEY))));
    std::fs::write(&last, b"damaged").unwrap();
    let files = || super::super::super::scope::scope_files(&path).len();
    let initial = files();
    e.relay.live.as_mut().unwrap().labels_on_since = None;
    for _ in 0..5 {
        let stats = e.run(false);
        assert_eq!(stats.windows["scope_failed"], 1);
        assert_eq!(files(), initial + 1);
        assert_eq!(std::fs::read(&first).unwrap(), healthy);
        assert_eq!(std::fs::read(&last).unwrap(), b"damaged");
        assert_eq!(std::fs::read(&path).unwrap(), manifest);
        assert_eq!(std::fs::read(&ack).unwrap(), receipt);
        assert_eq!(e.relay.bodies.len(), 1);
        assert!(e.index.owed_windows.contains(SCOPE));
    }
}

fn assert_marker_only(e: &mut Example) {
    use super::super::super::checkpoint::{IO_BYTES, SYNCED_DIRS};
    let marker = scope_path(&e.dir, SOURCE, SCOPE).with_extension("committed");
    let previous = read_json::<u64>(&marker).unwrap().unwrap();
    SYNCED_DIRS.with(|dirs| dirs.borrow_mut().clear());
    let before = IO_BYTES.with(|io| io.get().1);
    let stats = e.execute(false, Some(true)).0;
    let bytes = fs::metadata(&marker).unwrap().len();
    assert_eq!(stats.state_bytes, bytes);
    assert_eq!(IO_BYTES.with(|io| io.get().1) - before, bytes);
    assert_eq!(
        SYNCED_DIRS.with(|dirs| dirs.take()),
        [marker.parent().unwrap().to_path_buf()]
    );
    assert_eq!(stats.session_writes.clock, 0);
    assert_eq!(stats.session_writes.ack_packed, 0);
    assert_eq!(stats.session_writes.frozen_uncompressed, 0);
    assert_eq!(stats.session_writes.receipts_uncompressed, 0);
    let reserved = read_json::<u64>(&marker).unwrap().unwrap();
    assert!(reserved > previous);
    assert_eq!(
        e.relay.bodies.last().unwrap()["units"][0]["revision"],
        reserved
    );
}

#[test]
fn failed_post_strips_legacy_pieces_once() {
    let mut e = Example::new(|_| {});
    hold_clock_above_passes(&e.dir);
    e.relay.status = 500;
    e.pass(true);
    let file = ack_path(&e.dir, SOURCE, SCOPE);
    let mut legacy = json!(e.ack());
    let key = format!("a/{}/10", e.relay.bodies[0]["units"][0]["generation"]);
    legacy["windows"] = json!({(key): {
        "revision":1, "answered":false, "withheld":false, "shard":shard_id(KEY),
        "invalid_build":null, "folder":null, "frozen":[{"old":true}]
    }});
    write_json(&file, &legacy).unwrap();
    let stats = e.execute(false, Some(true)).0;
    assert!(stats.session_writes.ack_packed > 0);
    assert!(!read_json::<Value>(&file)
        .unwrap()
        .unwrap()
        .to_string()
        .contains("frozen"));
    assert_marker_only(&mut e);
}

#[test]
fn empty_repair_regrows_additively_and_preserves_prior_day() {
    let (mut index, mut state) = counted();
    index
        .begin_counts(&mut state, Mode::Full, 0, 0, None, 2, 101)
        .unwrap();
    let mut state = save(&mut state, 2, 0);
    index
        .begin_counts(&mut state, Mode::Forward, 0, 12, None, 3, 102)
        .unwrap();
    with_sink(|out| {
        out.compacted(&mut state, false, None, None);
        assert!(out.counter(&mut state, false).is_none());
    });
    let mut state = save(&mut state, 3, 12);
    index
        .begin_counts(&mut state, Mode::Forward, 12, 45, None, 4, 103)
        .unwrap();
    with_sink(|out| out.compacted(&mut state, false, None, None));
    request(&mut state, 12);
    let state = save(&mut state, 4, 45);
    let mut e = Example::new(|_| {});
    rewrite_scope(&mut e, SCOPE, &state);
    e.pass(true);
    assert_eq!(e.relay.bodies.len(), 2);
    let units = e
        .relay
        .bodies
        .iter()
        .map(|body| {
            let batch = body["units"].as_array().unwrap();
            assert_eq!(batch.len(), 1);
            &batch[0]
        })
        .collect::<Vec<_>>();
    assert_eq!(units[0]["start_offset"], 0);
    assert_eq!(units[1]["requests"], 1);
    assert_eq!(units[0]["day"], "1970-01-11");
    assert_eq!(units[0]["requests"], 1);
    assert_eq!(units[1]["day"], "1970-01-13");
    assert_eq!(units[1]["start_offset"], 12);
    assert!(units[1]["generation"].as_u64() > units[0]["generation"].as_u64());
}
