//! Shard selection, recovery and receipt ownership.
use super::*;

pub(super) fn two_shards(day: i64) -> (Example, u16) {
    let mut e = Example::new(|r| r.generation = 41);
    let other = (0..100)
        .map(|n| format!("other-{n}.jsonl"))
        .find(|k| shard_id(k) != shard_id(KEY))
        .unwrap();
    let id = shard_id(&other);
    let path = scope_path(&e.dir, SOURCE, SCOPE);
    let mut scope = super::super::super::scope::load_scope(&path, SOURCE, SCOPE)
        .unwrap()
        .unwrap();
    let (_, mut state) = enabled();
    state.counts[0].generation = 77;
    state.counts[0]
        .window
        .as_mut()
        .unwrap()
        .tool_list([("private_tool".into(), 7)]);
    request(&mut state, day);
    scope
        .files
        .insert(other, checkpoint(&save(&mut state, 1, 30)));
    scope.save_shard(&path, id, 1, |_, _| {}).unwrap();
    save_scope(&path, SOURCE, &scope, &mut 0).unwrap();
    e.index
        .owed_shards
        .insert(SCOPE.into(), BTreeSet::from([shard_id(KEY)]));
    e.index
        .window_masks
        .insert(SCOPE.into(), e.index.gate.mask_stamp());
    (e, id)
}

pub(super) fn edit_shard(e: &Example, id: u16, edit: impl FnOnce(&mut Record)) {
    let path = scope_path(&e.dir, SOURCE, SCOPE);
    let mut scope = super::super::super::scope::load_scope(&path, SOURCE, SCOPE)
        .unwrap()
        .unwrap();
    scope.load_shard(&path, id).unwrap();
    edit(&mut scope.files.values_mut().next().unwrap().parse.counts[0]);
    scope.save_shard(&path, id, 1, |_, _| {}).unwrap();
    save_scope(&path, SOURCE, &scope, &mut 0).unwrap();
}

pub(super) fn receipt(id: u16) -> Receipt {
    Receipt {
        revision: 1,
        wire_revision: Some(47),
        shard: Some(id),
        ..Default::default()
    }
}

fn save_receipt(e: &Example, day: i64, receipt: Receipt) {
    let mut ack = UploadAck::default();
    ack.windows.insert(format!("a/77/{day}"), receipt);
    ack.save(&ack_path(&e.dir, SOURCE, SCOPE)).unwrap();
}

#[test]
fn first_count_of_a_file_is_not_split_over_bodies() {
    let (mut e, other) = two_shards(10);
    e.index.owed_shards.clear();
    let here = shard_id(KEY);
    // Two of these days fit together, but three do not.
    edit_shard(&e, here.min(other), |r| {
        r.units.insert(10, (1, rows(1800, 56)));
    });
    edit_shard(&e, here.max(other), |r| {
        for day in [10, 11] {
            let mut sums = rows(1800, 56);
            sums.day = day;
            r.units.insert(day, (1, sums));
        }
    });
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 2);
    let first = e.relay.bodies[0]["units"].as_array().unwrap();
    let second = e.relay.bodies[1]["units"].as_array().unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(second.len(), 2);
    assert_ne!(first[0]["file_key"], second[0]["file_key"]);
    assert_eq!(second[0]["file_key"], second[1]["file_key"]);
    assert_ne!(second[0]["day"], second[1]["day"]);
}

#[test]
fn owed_only_skips_settled_shard_and_totals() {
    let (mut e, id) = two_shards(10);
    let mut prior = receipt(id);
    prior.answered = true;
    save_receipt(&e, 10, prior.clone());
    let path = scope_path(&e.dir, SOURCE, SCOPE);
    fs::remove_file(path.with_extension(format!("s{id:03}.1.zst"))).unwrap();
    fs::remove_file(path.with_extension("totals.1.zst")).unwrap();
    let stats = e.run(false);
    assert!(!stats.windows.contains_key("full_scan"));
    assert_eq!(e.relay.bodies[0]["units"].as_array().unwrap().len(), 1);
    assert_eq!(e.relay.bodies[0]["units"][0]["generation"], 41);
    assert_eq!(json!(e.ack().windows["a/77/10"]), json!(prior));
    assert!(!e.index.owed_windows.contains(SCOPE));

    let (mut full, _) = two_shards(10);
    save_receipt(&full, 10, prior);
    full.index.owed_shards.clear();
    assert_eq!(full.run(false).windows["full_scan"], 1);
    assert_eq!(full.relay.bodies, e.relay.bodies);
}

#[test]
fn unvisited_unanswered_invalid_and_future_receipts_stay_owed_until_sent() {
    for (day, invalid) in [(10, false), (10, true), (13, false)] {
        let (mut e, id) = two_shards(day);
        let mut prior = receipt(id);
        prior.withheld = true;
        if invalid {
            prior.invalid_build = Some(
                ottto_core::compiled_build_id()
                    .unwrap_or_else(ottto_core::compiled_release_version),
            );
        }
        save_receipt(&e, day, prior.clone());
        let key = format!("a/77/{day}");
        assert!(!e.run(false).windows.contains_key("full_scan"));
        assert_eq!(e.relay.bodies[0]["units"].as_array().unwrap().len(), 1);
        assert_eq!(e.relay.bodies[0]["units"][0]["generation"], 41);
        assert_eq!(json!(e.ack().windows[&key]), json!(prior));
        assert_eq!(e.index.owed_shards[SCOPE], BTreeSet::from([id]));
        if invalid || day > 12 {
            e.run(false);
            assert_eq!(e.relay.bodies.len(), 1);
            assert_eq!(e.index.owed_shards[SCOPE], BTreeSet::from([id]));
            if invalid {
                let mut saved = e.ack();
                saved.windows.get_mut(&key).unwrap().invalid_build = Some("previous-build".into());
                saved.save(&ack_path(&e.dir, SOURCE, SCOPE)).unwrap();
            } else {
                e.relay.live = Some(hint("a", day));
            }
        }
        assert!(!e.run(false).windows.contains_key("full_scan"));
        let unit = &e.relay.bodies[1]["units"][0];
        assert_eq!(unit["generation"], 77);
        assert!(unit["revision"].as_u64().unwrap() > 48);
        assert_eq!(unit["names_withheld"], true);
        assert!(!unit.to_string().contains("private_tool"));
        assert!(e.ack().windows[&key].answered);
        assert!(!e.index.owed_windows.contains(SCOPE));
    }
}

#[test]
fn unknown_shard_coverage_counts_one_full_scan_and_finds_both_days() {
    for reason in [
        "missing",
        "empty",
        "absent shard",
        "generation",
        "missing stamp",
        "mask",
        "unknown owner",
        "absent owner",
    ] {
        let (mut e, id) = two_shards(10);
        let mut prior = receipt(id);
        match reason {
            "missing" => e.index.owed_shards.clear(),
            "empty" => e.index.owed_shards.get_mut(SCOPE).unwrap().clear(),
            "absent shard" => {
                e.index.owed_shards.get_mut(SCOPE).unwrap().insert(u16::MAX);
            }
            "generation" => *e.index.scope_generations.get_mut(SCOPE).unwrap() += 1,
            "missing stamp" => e.index.window_masks.clear(),
            "mask" => e.index.window_masks.get_mut(SCOPE).unwrap().2 = None,
            "unknown owner" => prior.shard = None,
            "absent owner" => prior.shard = Some(u16::MAX),
            _ => unreachable!(),
        }
        save_receipt(&e, 10, prior);
        let stats = e.run(false);
        assert_eq!(stats.windows.get("full_scan"), Some(&1), "{reason}");
        assert_eq!(
            e.relay.bodies[0]["units"].as_array().unwrap().len(),
            2,
            "{reason}"
        );
        assert_eq!(e.ack().windows["a/77/10"].shard, Some(id));
        assert!(!e.index.owed_windows.contains(SCOPE));
    }
}

#[test]
fn changed_labels_scan_and_mask_even_an_answered_neighbour() {
    let (mut e, id) = two_shards(10);
    let mut prior = receipt(id);
    prior.answered = true;
    save_receipt(&e, 10, prior);
    e.relay.live.as_mut().unwrap().labels_on_since = None;
    assert_eq!(e.run(false).windows["full_scan"], 1);
    let path = scope_path(&e.dir, SOURCE, SCOPE);
    let mut scope = super::super::super::scope::load_scope(&path, SOURCE, SCOPE)
        .unwrap()
        .unwrap();
    scope.load_shard(&path, id).unwrap();
    let r = &scope.files.values().next().unwrap().parse.counts[0];
    assert!(r.withheld);
    assert!(!json!(r).to_string().contains("private_tool"));
    assert!(e.ack().windows["a/77/10"].answered);
}

#[test]
fn conflicting_receipt_owner_scans_once_and_skips_both_copies() {
    let (mut e, other) = two_shards(10);
    for (id, day) in [(shard_id(KEY), 8), (other, 9)] {
        edit_shard(&e, id, |r| {
            r.generation = 77;
            let (revision, mut sums) = r.units[&10].clone();
            sums.day = day;
            r.units.insert(day, (revision, sums.clone()));
            if id == other {
                sums.day = 13;
                r.units.insert(13, (revision, sums));
            }
        });
    }
    save_receipt(&e, 10, receipt(other));
    let stats = e.run(false);
    assert_eq!(stats.windows["full_scan"], 1);
    assert_eq!(stats.windows["bad_day"], 1);
    let units = e.relay.bodies[0]["units"].as_array().unwrap();
    assert_eq!(units.len(), 2);
    for day in ["1970-01-09", "1970-01-10"] {
        assert!(units.iter().any(|u| u["day"] == day));
    }
    assert_eq!(e.index.owed_shards[SCOPE], BTreeSet::from([other]));
    assert_eq!(e.ack().windows["a/77/10"].wire_revision, Some(47));
    e.relay.live = Some(hint("a", 13));
    e.run(false);
    let later = e.relay.bodies[1]["units"].as_array().unwrap();
    assert_eq!(later.len(), 1);
    assert_eq!(later[0]["day"], "1970-01-14");
    assert!(!e.index.owed_windows.contains(SCOPE));
}

#[test]
fn unreadable_shard_keeps_receipts_while_healthy_work_settles() {
    for conflict in [false, true] {
        let (mut e, other) = two_shards(10);
        if conflict {
            edit_shard(&e, shard_id(KEY), |r| {
                r.generation = 77;
                let (revision, mut sums) = r.units[&10].clone();
                sums.day = 9;
                r.units.insert(9, (revision, sums));
            });
        } else {
            e.index.owed_shards.clear();
        }
        let mut prior = receipt(other);
        prior.withheld = true;
        save_receipt(&e, 10, prior.clone());
        let file = scope_path(&e.dir, SOURCE, SCOPE).with_extension(format!("s{other:03}.1.zst"));
        let original = fs::read(&file).unwrap();
        fs::write(&file, b"damaged").unwrap();
        let stats = e.run(false);
        assert_eq!(stats.windows["shard_failed"], 1);
        assert_eq!(stats.windows["full_scan"], 1);
        assert_eq!(stats.windows["stored"], 1);
        let unit = &e.relay.bodies[0]["units"][0];
        assert_eq!(
            unit["day"],
            if conflict { "1970-01-10" } else { "1970-01-11" }
        );
        assert_eq!(json!(e.ack().windows["a/77/10"]), json!(prior));
        assert!(e.index.owed_shards[SCOPE].contains(&other));
        fs::write(file, original).unwrap();
        let retry = e.run(false);
        if conflict {
            assert_eq!(retry.windows["bad_day"], 1);
            assert_eq!(e.relay.bodies.len(), 1);
        } else {
            assert_eq!(retry.windows["stored"], 1);
            assert_eq!(e.relay.bodies[1]["units"][0]["generation"], 77);
            assert_eq!(e.relay.bodies[1]["units"][0]["names_withheld"], true);
        }
        assert!(!e.index.owed_windows.contains(SCOPE));
    }
}

#[test]
fn send_uses_the_committed_copy_only_while_the_manifest_names_it() {
    let id = shard_id(KEY);
    let path = |e: &Example| scope_path(&e.dir, SOURCE, SCOPE);
    let committed = |e: &mut Example| {
        let mut scope = super::super::super::scope::load_scope(&path(e), SOURCE, SCOPE)
            .unwrap()
            .unwrap();
        scope.load_shard(&path(e), id).unwrap();
        let mut files = scope.files.clone();
        files.values_mut().next().unwrap().parse.counts[0].generation = 42;
        e.handed
            .keep(SCOPE, vec![(id, scope.shards[&id].clone(), files)]);
    };

    let mut e = Example::new(|r| r.generation = 41);
    committed(&mut e);
    assert_eq!(e.run(false).windows["shard_handed"], 1);
    assert_eq!(e.relay.bodies[0]["units"][0]["generation"], 42);

    // A later rewrite of the shard: the file is read, not the copy.
    let mut e = Example::new(|r| r.generation = 41);
    committed(&mut e);
    edit_shard(&e, id, |r| r.generation = 43);
    assert!(!e.run(false).windows.contains_key("shard_handed"));
    assert_eq!(e.relay.bodies[0]["units"][0]["generation"], 43);

    // Damaged after publication: skipped and counted as on a reload.
    let mut e = Example::new(|r| r.generation = 41);
    committed(&mut e);
    let file = path(&e).with_extension(format!("s{id:03}.1.zst"));
    fs::write(&file, b"damaged").unwrap();
    let stats = e.run(false);
    assert!(!stats.windows.contains_key("shard_handed"));
    assert_eq!(stats.windows["shard_failed"], 1);
    assert!(e.relay.bodies.iter().all(|b| b["units"] == json!([])));
}

#[test]
fn parsed_command_parts_count_toward_the_handed_bound() {
    use super::super::super::checkpoint::StoredParse;
    let parsed = vec![json!(["read", "a"]); 1000];
    let parse: StoredParse = serde_json::from_value(json!({"open_calls": [{"items": [
        {"Command": {"command": "x", "parsed": parsed, "output_chars": 0}}
    ]}]}))
    .unwrap();
    assert!(parse.accounted_bytes() >= 1000 * std::mem::size_of::<(String, Option<String>)>());
}

#[test]
fn shard_over_the_buffer_cap_is_dropped_and_streamed() {
    use super::super::super::checkpoint::{read_state, IO_BYTES, SHARDS_STREAMED};
    let support = ScratchDir::new("shard-cap");
    let file = support.join("s000.1.zst");
    let value = json!({"keys": vec!["x"; 100]});
    let json = value.to_string().len() as u64;
    let packed = zstd::encode_all(value.to_string().as_bytes(), 0).unwrap();
    fs::write(&file, packed).unwrap();
    let opened = fs::metadata(&file).unwrap().len() + 4;
    // At the cap the shard is buffered; one byte under, it is streamed from
    // the same open file. Both decode the same value with one open.
    for (cap, streamed) in [(1 << 20, 0), (json, 0), (json - 1, 1), (8, 1)] {
        IO_BYTES.with(|io| io.set((0, 0)));
        SHARDS_STREAMED.with(|n| n.set(0));
        let read: serde_json::Value = read_state(&file, Some(cap)).unwrap().unwrap();
        assert_eq!(read, value);
        assert_eq!(IO_BYTES.with(|io| io.get().0), opened);
        assert_eq!(SHARDS_STREAMED.with(|n| n.get()), streamed, "cap {cap}");
    }
}

#[test]
fn send_uses_kept_receipts_only_while_their_file_is_unchanged() {
    let example = || {
        let e = Example::new(|r| r.generation = 41);
        save_receipt(&e, 9, receipt(shard_id(KEY)));
        e
    };
    let keep = |e: &mut Example| {
        let stamp = super::super::super::upload::ack_stamp(&ack_path(&e.dir, SOURCE, SCOPE));
        let ack = e.ack();
        e.handed.keep_ack(SCOPE, stamp.unwrap(), ack);
    };
    let mut plain = example();
    assert!(!plain.run(false).windows.contains_key("ack_handed"));

    // Kept by an earlier step of the pass: used, with the same result.
    let mut e = example();
    keep(&mut e);
    assert_eq!(e.run(false).windows["ack_handed"], 1);
    assert_eq!(e.relay.bodies, plain.relay.bodies);
    assert_eq!(json!(e.ack()), json!(plain.ack()));

    // Rewritten after it was kept: the file is read instead.
    let mut e = example();
    keep(&mut e);
    save_receipt(&e, 9, receipt(shard_id(KEY)));
    assert!(!e.run(false).windows.contains_key("ack_handed"));
    assert_eq!(e.relay.bodies, plain.relay.bodies);
}

#[test]
fn a_failed_replacement_discards_only_unpublished_shards() {
    use super::super::super::scope::{load_manifest, DAMAGE_REPLACEMENT};

    let (e, other) = two_shards(10);
    let path = scope_path(&e.dir, SOURCE, SCOPE);
    let load = || load_manifest(&path, SOURCE, SCOPE, false).unwrap().unwrap();
    let mut scope = load();
    let generation = scope.replacement_generation(&path, &mut None).unwrap();
    let ids = [shard_id(KEY), other];
    for id in ids {
        scope.files.clear();
        scope.load_shard(&path, id).unwrap();
        scope.save_shard(&path, id, generation, |_, _| {}).unwrap();
    }
    // One damaged shard also leaves a complete sibling to reclaim.
    DAMAGE_REPLACEMENT.set(true);
    assert!(scope
        .publish_replacements(&path, SOURCE, generation, &mut 0)
        .is_err());
    for id in ids {
        assert!(!path
            .with_extension(format!("s{id:03}.{generation}.zst"))
            .exists());
        load().load_shard(&path, id).unwrap();
    }

    // A failed check of a generation already named by the manifest must
    // leave every file intact. Give one shard the other shard's hash.
    let mut saved = load();
    saved
        .shards
        .insert(other, saved.shards[&shard_id(KEY)].clone());
    assert!(saved
        .publish_replacements(&path, SOURCE, 1, &mut 0)
        .is_err());
    for id in ids {
        load().load_shard(&path, id).unwrap();
    }
}
