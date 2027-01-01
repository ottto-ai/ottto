//! Durable reservations, whole-scope loading and logical retries.
use super::*;

thread_local! {
    pub(in crate::context_composition::v2) static UPLOAD_CLOCK: Cell<Option<u64>> = const { Cell::new(None) };
    pub(in crate::context_composition::v2) static FAIL_INITIAL: Cell<bool> = const { Cell::new(false) };
    pub(in crate::context_composition::v2) static FAIL_ACK: Cell<bool> = const { Cell::new(false) };
    pub(in crate::context_composition::v2::window_upload) static FAIL_MARKER: Cell<bool> = const { Cell::new(false) };
}

pub(super) fn assert_retry(first: &Value, retry: &Value) {
    let mut normalized = retry.clone();
    for (i, unit) in normalized["units"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .enumerate()
    {
        let old = &first["units"][i]["revision"];
        assert!(unit["revision"].as_u64().unwrap() > old.as_u64().unwrap());
        unit["revision"] = old.clone();
    }
    assert_eq!(first, &normalized);
}

pub(super) fn assert_marker_only(e: &mut Example) {
    use super::super::super::checkpoint::{IO_BYTES, SYNCED_DIRS};
    let marker = scope_path(&e.dir, SOURCE, SCOPE).with_extension("committed");
    let previous = read_json::<u64>(&marker).unwrap().unwrap();
    SYNCED_DIRS.with(|dirs| dirs.borrow_mut().clear());
    let before = IO_BYTES.with(|io| io.get().1);
    let stats = e.execute(false, true).0;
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

pub(super) fn saved_record(e: &Example) -> Record {
    let path = scope_path(&e.dir, SOURCE, SCOPE);
    let mut scope = super::super::super::scope::load_scope(&path, SOURCE, SCOPE)
        .unwrap()
        .unwrap();
    scope.load_shard(&path, shard_id(KEY)).unwrap();
    scope.files.remove(KEY).unwrap().parse.counts.remove(0)
}

#[test]
fn legacy_frozen_retry_rebuilds_above_every_wire_revision_and_strips_arrays() {
    let mut e = Example::new(|r| {
        r.units.insert(10, (7, rows(11000, 56)));
    });
    let key = format!("a/{}/10", saved_record(&e).generation);
    let file = ack_path(&e.dir, SOURCE, SCOPE);
    let mut legacy = json!(UploadAck::default());
    legacy["windows"] = json!({
        (key.clone()):{"answered":false,"revision":7,"wire_revision":7,"folder":null,"withheld":false,"invalid_build":null,"frozen":[{"old":true}]},
        "a/other/11":{"answered":false,"revision":5,"wire_revision":99,"folder":null,"withheld":true,"invalid_build":"older"}
    });
    write_json(&file, &legacy).unwrap();
    let marker = scope_path(&e.dir, SOURCE, SCOPE).with_extension("committed");
    write_json(&marker, &8u64).unwrap();
    // Interrupt between the durable cache strip and the higher reservation.
    FAIL_MARKER.set(true);
    assert_eq!(e.run(false).windows["scope_failed"], 1);
    assert!(e.relay.bodies.is_empty());
    assert_eq!(read_json::<u64>(&marker).unwrap(), Some(8));
    let mut expected = legacy;
    expected["windows"][&key]
        .as_object_mut()
        .unwrap()
        .remove("frozen");
    assert_eq!(read_json::<Value>(&file).unwrap().unwrap(), expected);
    e.relay.fail_after = Some(1);
    e.run(false);
    let first = &e.relay.bodies[0]["units"][0];
    assert!(first["pieces"].as_u64().unwrap() > 1);
    assert_eq!(first["revision"], 100);
    assert_eq!(read_json::<u64>(&marker).unwrap(), Some(100));
    assert!(!read_json::<Value>(&file)
        .unwrap()
        .unwrap()
        .to_string()
        .contains("frozen"));
    e.relay.fail_after = None;
    e.run(false);
    assert_eq!(e.relay.bodies[1]["units"][0]["revision"], 101);
    assert!(e.ack().windows.values().all(|a| a.answered));
}

#[test]
fn missing_corrupt_or_exhausted_marker_stops_posts() {
    for bytes in [None, Some("{"), Some("18446744073709551615")] {
        let mut e = Example::new(|_| {});
        let path = scope_path(&e.dir, SOURCE, SCOPE).with_extension("committed");
        if let Some(value) = bytes {
            fs::write(&path, value).unwrap();
        } else {
            fs::remove_file(&path).unwrap();
        }
        assert_eq!(e.run(false).windows["scope_failed"], 1);
        assert!(e.index.owed_windows.contains(SCOPE));
        assert!(e.relay.bodies.is_empty());
    }
}

#[test]
fn marker_write_failure_keeps_debt_without_a_post() {
    let mut e = Example::new(|_| {});
    FAIL_MARKER.set(true);
    assert_eq!(e.run(false).windows["scope_failed"], 1);
    assert!(e.relay.bodies.is_empty());
    assert!(e.index.owed_windows.contains(SCOPE));
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 1);
}

#[test]
fn clock_failure_mask_survives_loss_of_the_final_ack() {
    let mut e = Example::new(|r| {
        r.units
            .get_mut(&10)
            .unwrap()
            .1
            .tools
            .push(("private_tool".into(), 7, 1))
    });
    let path = e.dir.join(CLOCK_FILE);
    let _ = fs::remove_file(&path);
    std::os::unix::fs::symlink(CLOCK_FILE, &path).unwrap();
    FAIL_ACK.set(true);
    let stats = e.run(false);
    assert_eq!(stats.windows["scope_failed"], 1);
    assert!(saved_record(&e).withheld);
    fs::remove_file(&path).unwrap();
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 2);
    for body in &e.relay.bodies {
        assert!(!body.to_string().contains("private_tool"));
        assert_eq!(body["units"][0]["names_withheld"], true);
    }
}

#[test]
fn bad_days_neither_reserve_nor_keep_settled_siblings_on_the_retry_list() {
    for (revision, duplicate) in [(0, false), (u64::MAX, false), (3, true)] {
        for healthy in [false, true] {
            let mut e = Example::new(|_| {});
            let (_, mut state) = counted();
            state.counts[0].generation = 10;
            state.counts[0].units.get_mut(&10).unwrap().0 = revision;
            if duplicate {
                // Neither copy may raise the marker or keep an invalid-build hold.
                state.counts.push(state.counts[0].clone());
            }
            if healthy {
                let mut sibling = rows(1, 1);
                sibling.day = 9;
                state.counts[0].units.insert(9, (1, sibling));
            }
            rewrite_scope(&mut e, SCOPE, &state);
            let mut prior = UploadAck::default();
            if healthy {
                prior.windows.insert(
                    "a/10/10".into(),
                    Receipt {
                        revision: 1,
                        wire_revision: Some(1),
                        withheld: true,
                        invalid_build: Some(
                            ottto_core::compiled_build_id()
                                .unwrap_or_else(ottto_core::compiled_release_version),
                        ),
                        ..Default::default()
                    },
                );
                prior.save(&ack_path(&e.dir, SOURCE, SCOPE)).unwrap();
            }
            let stats = e.run(false);
            assert_eq!(stats.windows["bad_day"], 1);
            assert!(!stats.windows.contains_key("scope_failed"));
            assert!(!e.index.owed_windows.contains(SCOPE));
            assert_eq!(e.relay.bodies.len(), usize::from(healthy));
            let ack = e.ack();
            assert_eq!(
                ack.windows.len(),
                prior.windows.len() + usize::from(healthy)
            );
            if healthy {
                let skipped = &ack.windows["a/10/10"];
                assert!(skipped.withheld);
                assert_eq!(skipped.wire_revision, Some(1));
                assert!(!skipped.answered);
                let units = e.relay.bodies[0]["units"].as_array().unwrap();
                assert_eq!(units.len(), 1);
                assert_eq!(units[0]["day"], "1970-01-10");
                assert!(ack.windows["a/10/9"].answered);
            }
            let marker = scope_path(&e.dir, SOURCE, SCOPE).with_extension("committed");
            let reserved = 1 + u64::from(healthy);
            assert_eq!(read_json::<u64>(&marker).unwrap(), Some(reserved));
            assert!(!e.run(false).windows.contains_key("scopes_loaded"));
            assert_eq!(e.relay.bodies.len(), usize::from(healthy));
            assert_eq!(read_json::<u64>(&marker).unwrap(), Some(reserved));
        }
    }

    // After a full visit, seeing just one bad key again must not schedule
    // the other shard, even when both receipts were previously unanswered.
    let (mut e, other) = shards::two_shards(10);
    let first = shard_id(KEY);
    let mut prior = UploadAck::default();
    for (id, generation) in [(first, 41), (other, 77)] {
        shards::edit_shard(&e, id, |r| r.units.get_mut(&10).unwrap().0 = 0);
        let mut saved = shards::receipt(id);
        saved.withheld = true;
        saved.invalid_build = Some("older".into());
        prior.windows.insert(format!("a/{generation}/10"), saved);
    }
    prior.save(&ack_path(&e.dir, SOURCE, SCOPE)).unwrap();
    e.index.owed_shards.clear();
    assert_eq!(e.run(false).windows["bad_day"], 2);
    assert!(!e.index.owed_windows.contains(SCOPE));
    assert!(e.relay.bodies.is_empty());
    e.index.owed_windows.insert(SCOPE.into());
    e.index
        .owed_shards
        .insert(SCOPE.into(), BTreeSet::from([first]));
    let partial = e.run(false);
    assert_eq!(partial.windows["bad_day"], 1);
    assert!(!partial.windows.contains_key("full_scan"));
    for _ in 0..3 {
        assert!(!e.index.owed_windows.contains(SCOPE));
        assert!(!e.run(false).windows.contains_key("scopes_loaded"));
    }
    assert!(e.relay.bodies.is_empty());
    let saved = e.ack();
    assert_eq!(saved.windows.len(), 2);
    assert!(saved
        .windows
        .values()
        .all(|r| r.withheld && r.wire_revision == Some(47) && !r.answered));
}

#[test]
fn failed_post_strips_legacy_pieces_once() {
    let mut e = Example::new(|_| {});
    hold_clock_above_passes(&e.dir);
    e.relay.status = 500;
    e.pass();
    let file = ack_path(&e.dir, SOURCE, SCOPE);
    let mut legacy = json!(e.ack());
    let key = format!("a/{}/10", e.relay.bodies[0]["units"][0]["generation"]);
    legacy["windows"] = json!({(key): {
        "revision":1, "answered":false, "withheld":false,
        "invalid_build":null, "folder":null, "frozen":[{"old":true}]
    }});
    write_json(&file, &legacy).unwrap();
    let stats = e.execute(false, true).0;
    assert!(stats.session_writes.ack_packed > 0);
    assert!(!read_json::<Value>(&file)
        .unwrap()
        .unwrap()
        .to_string()
        .contains("frozen"));
    assert_marker_only(&mut e);
}

#[test]
fn failed_legacy_strip_skips_only_its_scope_before_reservation() {
    let mut e = Example::new(|_| {});
    let (_, state) = counted();
    rewrite_scope(&mut e, "blocked", &state);
    let path = ack_path(&e.dir, SOURCE, "blocked");
    let mut ack = json!(UploadAck::default());
    ack["windows"] = json!({"a/1/10":{
        "revision":1,"wire_revision":12,"answered":false,"withheld":true,
        "folder":null,"invalid_build":"previous","frozen":[{"old":true}]
    }});
    write_json(&path, &ack).unwrap();
    FAIL_ACK.set(true);
    let stats = e.run(false);
    assert_eq!(stats.windows["scope_failed"], 1);
    assert_eq!(e.relay.bodies.len(), 1);
    assert!(!e.index.owed_windows.contains(SCOPE));
    assert!(e.index.owed_windows.contains("blocked"));
    let marker = scope_path(&e.dir, SOURCE, "blocked").with_extension("committed");
    assert_eq!(read_json::<u64>(&marker).unwrap(), Some(1));
    assert_eq!(read_json::<Value>(&path).unwrap().unwrap(), ack);
    e.run(false);
    assert_eq!(e.relay.bodies[1]["units"][0]["revision"], 13);
}

#[test]
fn fallback_reads_every_shard_without_totals() {
    let mut e = Example::new(|r| r.generation = 41);
    let path = scope_path(&e.dir, SOURCE, SCOPE);
    let mut scope = super::super::super::scope::load_scope(&path, SOURCE, SCOPE)
        .unwrap()
        .unwrap();
    let other = (0..100)
        .map(|i| format!("other-{i}.jsonl"))
        .find(|k| shard_id(k) != shard_id(KEY))
        .unwrap();
    let id = shard_id(&other);
    let (_, mut state) = counted();
    state.counts[0].generation = 42;
    scope.files.insert(other, checkpoint(&state));
    scope.save_shard(&path, id, 1, |_, _| {}).unwrap();
    save_scope(&path, SOURCE, &scope, &mut 0).unwrap();
    fs::remove_file(path.with_extension("totals.1.zst")).unwrap();
    e.relay.live.as_mut().unwrap().labels_on_since = None;
    assert_eq!(e.run(false).windows["full_scan"], 1);
    let units = e.relay.bodies[0]["units"].as_array().unwrap();
    assert_eq!(units.len(), 2);
    for gen_id in [41, 42] {
        assert!(units
            .iter()
            .any(|u| u["generation"] == gen_id && u["names_withheld"] == true));
    }
    assert!(!e.index.owed_windows.contains(SCOPE));
    assert!(!e.run(false).windows.contains_key("scopes_loaded"));
}

#[test]
fn previous_reader_loads_marker_and_metadata_only_receipt() {
    use crate::context_composition::v2::{aggregate::Day, checkpoint::Pin};
    #[derive(Default, Deserialize, Serialize)]
    #[serde(default)]
    struct PreviousIndex {
        #[serde(skip)]
        gate: Gate,
        last_window_ms: u64,
        #[serde(skip_serializing_if = "std::collections::BTreeSet::is_empty")]
        owed_windows: std::collections::BTreeSet<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        window_check: Option<(u64, i64)>,
        #[serde(skip_serializing_if = "Option::is_none")]
        window_check_era: Option<u64>,
        schema: u32,
        created: i64,
        last_scan_started: Option<i64>,
        files: BTreeMap<String, Pin>,
        cwd_scopes: BTreeMap<String, String>,
        scope_info: BTreeMap<String, ScopeInfo>,
        scope_generations: BTreeMap<String, u64>,
        scope_last_pinned: BTreeMap<String, Day>,
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        quarantined_scopes: BTreeMap<String, Day>,
    }

    #[derive(Deserialize, Serialize)]
    struct PreviousReceipt {
        revision: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wire_revision: Option<u64>,
        answered: bool,
        invalid_build: Option<String>,
        withheld: bool,
        folder: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        frozen: Vec<Box<RawValue>>,
    }
    #[derive(Deserialize, Serialize)]
    struct PreviousAck {
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        windows: BTreeMap<String, PreviousReceipt>,
        #[serde(default)]
        details_enabled: bool,
        #[serde(default)]
        names_enabled: Option<bool>,
        generation: u64,
        state_sha: String,
        posted_at: i64,
        destination: String,
    }

    let mut e = Example::new(|_| {});
    e.run(false);
    let path = scope_path(&e.dir, SOURCE, SCOPE).with_extension("committed");
    let reserved = read_json::<u64>(&path).unwrap().unwrap();
    let file = ack_path(&e.dir, SOURCE, SCOPE);
    let old = read_json::<PreviousAck>(&file).unwrap().unwrap();
    let a = old.windows.values().next().unwrap();
    assert!(a.answered && a.frozen.is_empty());
    assert_eq!(a.wire_revision, Some(reserved));
    assert_eq!(reserved, 2);

    // A reader without the pending-marker field still sees the scope's debt.
    e.index.initializing_windows.insert("pending".into());
    e.index.owed_windows.insert("pending".into());
    e.index
        .owed_shards
        .insert("pending".into(), BTreeSet::from([1]));
    let index = index_path(&e.dir, SOURCE);
    write_json(&index, &e.index).unwrap();
    let previous = read_json::<PreviousIndex>(&index).unwrap().unwrap();
    assert!(!previous.gate.counting());
    let mut expected = json!(e.index);
    for field in ["initializing_windows", "owed_shards", "window_masks"] {
        assert!(expected.as_object_mut().unwrap().remove(field).is_some());
    }
    assert_eq!(json!(previous), expected);

    // A receipt from the previous collector has no release field. Even
    // checking the whole scope again leaves the accepted day settled.
    write_json(&file, &old).unwrap();
    e.handed = Handed::default();
    e.index.owed_windows.insert(SCOPE.into());
    e.index.owed_shards.clear();
    assert_eq!(e.run(false).windows["full_scan"], 1);
    assert_eq!(e.relay.bodies.len(), 1);
}

#[test]
fn pending_reply_protects_only_its_own_day_across_passes() {
    let (mut index, mut state) = enabled();
    let mut ack = UploadAck::default();
    for day in 1..=6 {
        let offset = day * 30;
        if day > 1 {
            index
                .begin_counts(
                    &mut state,
                    Mode::Forward,
                    offset - 30,
                    offset,
                    None,
                    day,
                    100 + day,
                )
                .unwrap();
        }
        request(&mut state, day as i64);
        state = save(&mut state, day, offset);
        let r = &state.counts[0];
        assert!(!r.window.as_ref().unwrap().current_reply_measured());
        for (d, (revision, _)) in &r.units {
            ack.windows.insert(
                format!("a/{}/{d}", r.generation),
                Receipt {
                    revision: *revision,
                    answered: true,
                    ..Default::default()
                },
            );
        }
        index.gate.clear(&mut state.counts, &ack, true);
        let r = &state.counts[0];
        assert_eq!(r.units.len(), 1);
        assert_eq!(r.units[&(day as i32)].1.head[0], 1);
        assert!(r.floor <= day as i32);
    }
    finish(&mut state.counts, 7, true);
    assert_eq!(state.counts[0].units[&6].1.head[1], 1);
}

#[test]
fn idle_retry_inherits_withholding_even_after_the_older_day_was_cleared() {
    let mut e = Example::new(|r| {
        r.generation = 10;
        r.units
            .get_mut(&10)
            .unwrap()
            .1
            .tools
            .push(("private_tool".into(), 7, 1));
    });
    let mut prior = UploadAck::default();
    prior.windows.insert(
        "a/10/9".into(),
        Receipt {
            revision: 1,
            withheld: true,
            answered: true,
            ..Default::default()
        },
    );
    prior.save(&ack_path(&e.dir, SOURCE, SCOPE)).unwrap();
    e.run(false);
    assert!(saved_record(&e).withheld);
    assert_eq!(e.relay.bodies[0]["units"][0]["names_withheld"], true);
    assert!(!e.relay.bodies[0].to_string().contains("private_tool"));
}
