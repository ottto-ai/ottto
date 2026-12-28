//! One layout per pass, with row width selected independently for each day.
mod billing;
use super::*;
use crate::context_counter::WakeReason;
use columns::tests::{decode, inline_names};

// A body can grow when most names occur only once. Check the original
// packing size with the names back in their cells, before gzip.
pub(super) fn check_large_body(body: &[u8]) {
    let packed = inline_names(serde_json::from_slice(body).unwrap());
    if packed.to_string().len() > POST_BYTES {
        assert_eq!(packed["units"].as_array().unwrap().len(), 1);
    }
}

#[test]
fn masked_tools_and_unsafe_models_merge_before_the_join() {
    let mut e = Example::new(|record| {
        let mut sums = rows(2, 1);
        let mut types = Vec::new();
        for (i, (key, model, _)) in sums.windows[0].1.iter_mut().enumerate() {
            *model = Some(format!("unsafe-{i}.txt").into());
            types.push((key.clone(), model.clone(), [1 + i as u64, 2, 3, 4, 5]));
        }
        // A type-only row must pass through both name checks as well.
        types.push((
            Key(
                "tool_call_text".into(),
                Some("secret_tool".into()),
                None,
                None,
            ),
            Some("unsafe-only.txt".into()),
            [0, 0, 0, 0, 7],
        ));
        sums.types.push((1000, types));
        sums.wake_ups = Some(vec![
            (WakeReason::Unknown, None, [1, 0, 0, 0, 1]),
            (
                WakeReason::User,
                Some("unsafe-0.txt".into()),
                [1, 1, 2, 3, 4],
            ),
            (
                WakeReason::User,
                Some("unsafe-1.txt".into()),
                [2, 5, 5, 1, 1],
            ),
        ]);
        record.window = None;
        record.units.insert(10, (7, sums));
    });
    e.relay.live = Some(Hint {
        labels_on_since: None,
        token_types: true,
        ..hint("a", 12)
    });
    e.run(false);
    let body = &e.relay.bodies[0];
    let text = body.to_string();
    for raw in ["tool_0", "tool_1", "secret_tool", "unsafe"] {
        assert!(!text.contains(raw));
    }
    let decoded = decode(body);
    assert_eq!(
        decoded["units"][0]["wake_ups"],
        json!([
            ["user", null, 3, 6, 7, 4, 5],
            ["unknown", null, 1, 0, 0, 0, 1]
        ])
    );
    let rows = decoded["units"][0]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row[1], "other");
        assert!(row[4].is_null());
    }
    assert_eq!(rows[0][0], "addon");
    assert_eq!(rows[0][5], 2);
    assert_eq!(
        json!(&rows[0].as_array().unwrap()[17..]),
        json!([3, 4, 6, 8, 10])
    );
    assert_eq!(rows[1][0], "tool_call_text");
    assert_eq!(rows[1][21], 7);
}

#[test]
fn codex_sends_token_types_only_on_a_fresh_hint_that_accepts_this_builds_rules() {
    // The hint names the lowest counting rules the server accepts.
    let rules = u64::from(crate::context_counter::TYPE_RULES);
    for (least, accepted) in [
        (json!(rules), true),
        (json!(rules + 1), false),
        (json!(true), false),
    ] {
        let (mut index, mut state) = counted();
        state.counts[0].window = None;
        state.counts[0].units.insert(10, (7, rows(1, 1)));
        let decoded = crate::snapshot_client::decode_activity_hint(json!({
            "source":"codex", "server_time":"1970-01-13T00:00:00Z",
            "record_count_15m":0, "record_count_24h":0,
            "local_usage_reconciliation_enabled":true, "backfill_window_days":183,
            "recommended_scan_after":"1970-01-13T00:05:00Z",
            "context_composition_session_days_contract":"context_composition_session_days:v2",
            "session_days_token_types_ok":least
        }))
        .unwrap();
        let fetched = FetchedHint::from_response(decoded, || Ok(Some("a".into()))).unwrap();
        index.gate.observe(fetched.settings.unwrap(), 2);
        assert!(!index.gate.claude);
        for fresh in [true, false] {
            index.gate.fresh_hint = fresh;
            let sender = Sender {
                start: None,
                gate: &index.gate,
                build: "test",
                folders: None,
            };
            let mut staged = Projections {
                first_day: None,
                prior: BTreeMap::new(),
                sequence: 7,
                bad_days: BTreeSet::new(),
                owner_conflict: false,
                held_days: BTreeMap::new(),
                delivery: Delivery::default(),
            };
            staged.stage(
                &sender,
                (0, &state.counts[0], false),
                Path::new(KEY),
                KEY,
                &info(),
                &mut SourceStats::default(),
            );
            let receipt = staged.delivery.ack.windows.values().next().unwrap();
            let piece: Value = serde_json::from_str(receipt.frozen[0].get()).unwrap();
            assert!(piece.get("names").is_none());
            if fresh && accepted {
                assert_eq!(piece["rows"][0], 1);
                assert_eq!(piece["rows"][1], "addon");
                assert_eq!(piece["rows"].as_array().unwrap().len(), 23);
                assert_eq!(piece["start_parts"], json!([0]));
            } else {
                assert!(piece.get("start_parts").is_none());
                assert_eq!(piece["rows"][0].as_array().unwrap().len(), 16);
                assert!(json!(receipt).get("by_column").is_none());
            }
            assert_eq!(receipt.by_column, fresh && accepted);
        }
    }
}

#[test]
fn deferred_rows_split_on_bytes_and_rebuild_with_the_saved_shape() {
    let mut sums = rows(4200, 400);
    for (window, items) in &sums.windows {
        let types = items
            .iter()
            .enumerate()
            .map(|(i, (key, model, _))| {
                (key.clone(), model.clone(), [i64::MAX as u64 - i as u64; 5])
            })
            .collect();
        sums.types.push((*window, types));
    }
    let mut first = Receipt {
        revision: 7,
        by_column: true,
        claude: true,
        ..Default::default()
    };
    let mut e = Example::new(|record| {
        record.window = None;
        first.freeze(record, &sums, KEY, &info()).unwrap();
        record.units.insert(10, (7, sums));
    });
    assert!(first.frozen.iter().map(|p| p.get().len()).sum::<usize>() > POST_BYTES);
    e.relay.live.as_mut().unwrap().token_types = true;
    e.run(false);
    let mut posted = Vec::new();
    let mut count = 0u64;
    for body in &e.relay.bodies {
        assert!(body["names"].is_array());
        for piece in body["units"].as_array().unwrap() {
            assert!(piece.to_string().len() <= PIECE_BYTES);
            assert_eq!(piece["rows"].as_array().unwrap().len(), 23);
            count += piece["rows"][0].as_u64().unwrap();
        }
        let mut packed = inline_names(body.clone());
        posted.append(packed["units"].as_array_mut().unwrap());
    }
    assert!(posted.len() > 1);
    assert_eq!(posted[0]["pieces"], posted.len());
    // Measured, with no start in it to divide; only the first piece says so.
    assert_eq!(posted[0]["start_parts"], json!([0]));
    assert!(posted[1..].iter().all(|p| p.get("start_parts").is_none()));
    assert_eq!(posted[0]["wake_ups"], json!([0]));
    assert!(posted[1..]
        .iter()
        .all(|unit| unit.get("wake_ups").is_none()));
    assert_eq!(count, 4200);

    let receipt = e.ack().windows.into_values().next().unwrap();
    assert!(receipt.answered && receipt.by_column);
    assert_eq!(first.frozen.len(), posted.len());
    for (rebuilt, original) in posted.iter().zip(&first.frozen) {
        assert!(original.get().len() <= PIECE_BYTES);
        assert_eq!(rebuilt.to_string(), original.get());
    }
}

#[test]
fn unrepresentable_total_does_not_send_a_partial_unit() {
    let mut e = Example::new(|record| {
        let mut sums = rows(1, 1);
        sums.types.push((
            1000,
            vec![(Key::part("reply_text"), None, [0, 0, 0, 0, u64::MAX])],
        ));
        record.window = None;
        record.units.insert(10, (7, sums));
    });
    e.relay.live.as_mut().unwrap().token_types = true;
    assert_eq!(e.run(false).windows["oversize"], 1);
    assert!(e.relay.bodies.is_empty());
    assert!(e.index.owed_windows.contains(SCOPE));
}

#[test]
fn same_key_keeps_its_window_and_model_and_omits_all_zero_rows() {
    let mut sums = rows(1, 1);
    let key = sums.windows[0].1[0].0.clone();
    sums.types = vec![
        (2000, vec![(key.clone(), None, [0, 0, 0, 0, 8])]),
        (
            1000,
            vec![
                (key.clone(), Some("model-b".into()), [0, 0, 0, 0, 7]),
                (key, None, [0, 0, 0, 0, 6]),
                (Key::part("opening"), None, [0; 5]),
            ],
        ),
    ];
    let rows = json!(sums.column_rows(false, false));
    let actual: Vec<_> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|row| json!([row[14], row[4], row[5], row[21]]))
        .collect();
    assert_eq!(
        json!(actual),
        json!([
            [1000, null, 1, 6],
            [1000, "model-b", 0, 7],
            [2000, null, 0, 8]
        ])
    );
}

#[test]
fn a_day_whose_measured_requests_credited_no_tokens_goes_out_without_types() {
    let width = |sums: &DaySums| {
        json!(sums.column_rows(false, false))[0]
            .as_array()
            .unwrap()
            .len()
    };
    let mut sums = rows(1, 1);
    let key = sums.windows[0].1[0].0.clone();
    // Two requests, both measured, and no token of any type credited.
    sums.head[0] = 2;
    assert!(sums.counted_by_type());
    assert_eq!(width(&sums), 17);
    // A row of zeros is still nothing credited.
    sums.types = vec![(1000, vec![(key.clone(), None, [0; 5])])];
    assert_eq!(width(&sums), 17);
    // An unmeasured request explains the zeros, and so does a day without requests.
    sums.head[1] = 1;
    assert_eq!(width(&sums), 22);
    sums.head = [0; 9];
    assert_eq!(width(&sums), 22);
    // One credited token keeps the types.
    sums.head[0] = 2;
    sums.types = vec![(1000, vec![(key, None, [0, 0, 0, 0, 1])])];
    assert_eq!(width(&sums), 22);
}

#[test]
fn a_day_sent_without_types_carries_no_start_table() {
    let (_, state) = counted();
    let receipt = Receipt {
        by_column: true,
        ..Default::default()
    };
    let start = |sums: &DaySums| {
        let (_, mut pieces) = receipt
            .pieces(&state.counts[0], sums, KEY, &info())
            .unwrap();
        pieces.next().unwrap().envelope.get("start_parts").cloned()
    };
    let mut sums = rows(1, 1);
    assert_eq!(start(&sums), Some(json!([0])));
    // Measured requests and no credited token: no types, so no start table.
    sums.head[0] = 2;
    assert_eq!(start(&sums), None);
}

fn charge_prompt(w: &mut Window, types: [u64; 4], output: u64) {
    w.measured_with_charge(
        crate::context_counter::Usage {
            input: Some(types.iter().sum()),
            output: Some(output),
            thinking: None,
        },
        Some(crate::context_counter::Charge {
            types,
            output,
            done: true,
            ..Default::default()
        }),
    );
}

#[test]
fn only_the_unsettled_typed_day_waits_across_restart() {
    for (flag, counted) in [(true, true), (false, true), (true, false)] {
        let mut e = Example::new(|r| {
            let mut earlier = rows(1, 1);
            earlier.day = 9;
            r.units.insert(9, (1, earlier));
            charge_prompt(r.window.as_mut().unwrap(), [0, 0, 0, 10], 40);
            finish(std::slice::from_mut(r), 2, false);
            if !counted {
                r.units.get_mut(&10).unwrap().1.type_rules = 0;
            }
        });
        e.relay.live.as_mut().unwrap().token_types = flag;
        e.run(false);
        assert_eq!(e.relay.bodies[0].get("names").is_some(), flag);
        let decoded = decode(&e.relay.bodies[0]);
        let first = decoded["units"].as_array().unwrap();
        assert_eq!(first[0]["day"], "1970-01-10");
        if flag && counted {
            assert_eq!(first.len(), 1);
            assert_eq!(first[0]["rows"][0].as_array().unwrap().len(), 22);
            assert!(e.index.owed_windows.contains(SCOPE));
        } else {
            assert_eq!(first.len(), 2);
            assert_eq!(first[1]["day"], "1970-01-11");
            assert_eq!(
                first[1]["rows"][0].as_array().unwrap().len(),
                if flag { 17 } else { 16 }
            );
            // The next shard save puts the changed legacy day back on the list.
            e.index.owed_windows.insert(SCOPE.into());
        }

        shards::edit_shard(&e, shard_id(KEY), |r| {
            let w = r.window.as_mut().unwrap();
            assert!(w.current_reply_measured() && !w.current_reply_settled());
            w.reply_item(Key::part("reply_text"), 40);
            finish(std::slice::from_mut(r), 3, true);
        });
        e.run(false);
        e.run(false);
        assert_eq!(e.relay.bodies.len(), 2);
        let decoded = decode(&e.relay.bodies[1]);
        let units = decoded["units"].as_array().unwrap();
        assert_eq!(units.len(), 1);
        assert_eq!(units[0]["day"], "1970-01-11");
        let rows = units[0]["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        let width = match (flag, counted) {
            (true, true) => 22,
            (true, false) => 17,
            (false, _) => 16,
        };
        for row in rows {
            assert_eq!(row.as_array().unwrap().len(), width);
        }
        if flag && counted {
            assert_eq!(rows[0][20], 10);
            assert_eq!(rows[0][21], 0);
            assert_eq!(rows[1][21], 40);
        }
    }
}

fn waiting_day() -> (Example, u16) {
    let (mut e, other) = shards::two_shards(10);
    shards::edit_shard(&e, shard_id(KEY), |r| {
        let w = r.window.as_mut().unwrap();
        charge_prompt(w, [0, 0, 0, 10], 0);
        w.reply_starts(Some(10 * DAY + 1), None);
        charge_prompt(w, [10, 0, 0, 0], 40);
        finish(std::slice::from_mut(r), 1, false);
        assert_eq!(r.window.as_ref().unwrap().unsettled_reply_day(), Some(10));
    });
    e.index.files.insert(
        KEY.into(),
        serde_json::from_value(json!({
            "path": e.dir.join(KEY), "dev": 0, "ino": 0, "scope": SCOPE,
            "start": 30, "size": 30, "mtime": [0, 0], "last_seen": 12
        }))
        .unwrap(),
    );
    e.relay.live.as_mut().unwrap().token_types = true;
    e.run(false);
    assert!(e.relay.bodies.is_empty());
    assert!(e.index.owed_windows.contains(SCOPE));
    (e, other)
}

#[test]
fn a_typed_day_stops_waiting_for_owed_output_after_two_days() {
    let (mut e, _) = waiting_day();
    e.relay.live.as_mut().unwrap().at += DAY * 1_000_000;
    // Publication succeeded. The retry must reload the landed charge.
    marker::FAIL_MARKER.set(true);
    e.relay.fail_after = Some(0);
    let stats = e.run(false);
    assert!(!stats.windows.contains_key("scope_failed"));
    assert_eq!(stats.windows["reservations"], 1);
    assert!(e.relay.bodies.is_empty());
    assert!(e.index.owed_windows.contains(SCOPE));
    assert!(marker::saved_record(&e)
        .window
        .unwrap()
        .current_reply_settled());
    e.relay.fail_after = None;
    e.run(false);
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 1);
    let decoded = decode(&e.relay.bodies[0]);
    let unit = &decoded["units"][0];
    assert_eq!(unit["day"], "1970-01-11");
    assert_eq!(unit["requests"], 2);
    let rows = unit["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0][0], "opening");
    assert_eq!(rows[0][6], 10);
    assert_eq!(rows[0][17], 10);
    assert_eq!(rows[0][20], 10);
    assert_eq!(rows[1][21], 40);
}

#[test]
fn a_first_visit_after_the_retry_days_still_settles() {
    let (mut e, _) = waiting_day();
    e.relay.live.as_mut().unwrap().at = hint("a", 17).at;
    let stats = e.run(false);
    assert!(!stats.windows.contains_key("charge_left_waiting"));
    assert_eq!(marker::saved_record(&e).pending_day(), None);
    let decoded = decode(&e.relay.bodies[0]);
    let unit = &decoded["units"][0];
    assert_eq!(unit["day"], "1970-01-11");
    assert_eq!(unit["rows"][0][17], 10);
    assert_eq!(unit["rows"][1][21], 40);
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 1);
}

#[test]
fn a_failed_save_keeps_the_day_held() {
    for recover in [true, false] {
        let (mut e, _) = waiting_day();
        let release = if recover { 5 } else { 6 };
        for age in 3..release {
            e.relay.live.as_mut().unwrap().at = hint("a", 10 + age).at;
            super::super::super::scope::DAMAGE_REPLACEMENT.set(true);
            let stats = e.run(false);
            assert!(!stats.windows.contains_key("scope_failed"));
            assert!(!stats.windows.contains_key("charge_left_waiting"));
            assert_eq!(marker::saved_record(&e).pending_day(), Some(10));
            assert!(e.index.owed_windows.contains(SCOPE));
            assert!(e.relay.bodies.is_empty());
        }
        e.relay.live.as_mut().unwrap().at = hint("a", 10 + release).at;
        super::super::super::scope::DAMAGE_REPLACEMENT.set(!recover);
        let stats = e.run(false);
        assert!(!super::super::super::scope::DAMAGE_REPLACEMENT.get());
        assert_eq!(e.relay.bodies.len(), 1);
        e.run(false);
        assert_eq!(e.relay.bodies.len(), 1);
        let decoded = decode(&e.relay.bodies[0]);
        let rows = decoded["units"][0]["rows"].as_array().unwrap();
        if recover {
            assert_eq!(rows[1][21], 40);
            assert!(!stats.windows.contains_key("charge_left_waiting"));
            assert_eq!(marker::saved_record(&e).pending_day(), None);
        } else {
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0][17], 0);
            assert_eq!(stats.windows["charge_left_waiting"], 1);
            assert_eq!(marker::saved_record(&e).pending_day(), Some(10));
        }
    }
}

#[test]
fn a_failed_charge_save_still_sends_the_other_days() {
    let (mut e, other) = waiting_day();
    e.index.owed_shards.get_mut(SCOPE).unwrap().insert(other);
    e.relay.live.as_mut().unwrap().at = hint("a", 13).at;
    super::super::super::scope::DAMAGE_REPLACEMENT.set(true);
    let stats = e.run(false);
    assert!(!stats.windows.contains_key("scope_failed"));
    assert!(!stats.windows.contains_key("charge_left_waiting"));
    assert_eq!(stats.windows["charge_days_held"], 1);
    assert_eq!(e.relay.bodies.len(), 1);
    let units = e.relay.bodies[0]["units"].as_array().unwrap();
    assert_eq!(units.len(), 1);
    assert_eq!(units[0]["generation"], 77);
    assert_eq!(marker::saved_record(&e).pending_day(), Some(10));
    assert_eq!(e.index.owed_shards[SCOPE], BTreeSet::from([shard_id(KEY)]));

    let stats = e.run(false);
    assert!(!stats.windows.contains_key("charge_left_waiting"));
    assert!(!stats.windows.contains_key("charge_days_held"));
    assert_eq!(e.relay.bodies.len(), 2);
    let decoded = decode(&e.relay.bodies[1]);
    let units = decoded["units"].as_array().unwrap();
    assert_eq!(units.len(), 1);
    assert_eq!(units[0]["generation"], 41);
    assert_eq!(units[0]["day"], "1970-01-11");
    assert_eq!(units[0]["rows"][0][17], 10);
    assert_eq!(units[0]["rows"][1][21], 40);
    assert_eq!(marker::saved_record(&e).pending_day(), None);
    assert!(!e.index.owed_windows.contains(SCOPE));
}

#[test]
fn a_failed_fallback_counts_the_scope_once() {
    let (mut e, other) = waiting_day();
    e.index.owed_shards.get_mut(SCOPE).unwrap().insert(other);
    e.relay.live.as_mut().unwrap().at = hint("a", 13).at;
    super::super::super::scope::DAMAGE_REPLACEMENT.set(true);
    marker::FAIL_MARKER.set(true);
    let stats = e.run(false);
    assert!(!marker::FAIL_MARKER.get());
    assert_eq!(stats.windows["scope_failed"], 1);
    assert!(e.relay.bodies.is_empty());
    assert_eq!(marker::saved_record(&e).pending_day(), Some(10));
    assert!(e.index.owed_windows.contains(SCOPE));
}

#[test]
fn a_failed_save_releases_only_the_day_past_its_retries() {
    let (mut e, other) = waiting_day();
    shards::edit_shard(&e, other, |r| {
        let w = r.window.as_mut().unwrap();
        w.reply_starts(Some(12 * DAY), None);
        charge_prompt(w, [0, 0, 0, 10], 40);
        finish(std::slice::from_mut(r), 1, false);
        r.units.remove(&10);
        assert_eq!(r.pending_day(), Some(12));
    });
    let other_key = (0..100)
        .map(|n| format!("other-{n}.jsonl"))
        .find(|k| shard_id(k) == other)
        .unwrap();
    e.index.files.insert(other_key, e.index.files[KEY].clone());
    e.index.owed_shards.get_mut(SCOPE).unwrap().insert(other);
    e.relay.live.as_mut().unwrap().at = hint("a", 16).at;
    super::super::super::scope::DAMAGE_REPLACEMENT.set(true);
    let stats = e.run(false);
    assert_eq!(stats.windows["charge_left_waiting"], 1);
    assert_eq!(stats.windows["units"], 1);
    assert_eq!(e.relay.bodies[0]["units"][0]["day"], "1970-01-11");
    assert_eq!(e.index.owed_shards[SCOPE], BTreeSet::from([other]));
    e.run(false);
    assert_eq!(e.relay.bodies[1]["units"][0]["day"], "1970-01-13");
    assert!(!e.index.owed_windows.contains(SCOPE));
}

#[test]
fn only_a_saved_acceptance_counts_a_charge_left_waiting() {
    let (mut e, _) = waiting_day();
    e.index.files.get_mut(KEY).unwrap().waiting = true;
    e.relay.live.as_mut().unwrap().at = hint("a", 13).at;
    e.relay.fail_after = Some(0);
    let failed = e.run(false);
    assert_eq!(failed.windows["units"], 1);
    assert!(!failed.windows.contains_key("charge_left_waiting"));
    e.relay.fail_after = None;
    e.relay
        .replies
        .push_back(json!({"accepted":true,"results":["not_applied"]}));
    let retry = e.run(false);
    assert_eq!(retry.windows["not_applied"], 1);
    assert!(!retry.windows.contains_key("charge_left_waiting"));
    marker::FAIL_ACK.set(true);
    let lost = e.run(false);
    assert_eq!(lost.windows["scope_failed"], 1);
    assert!(!lost.windows.contains_key("charge_left_waiting"));
    e.relay
        .replies
        .push_back(json!({"accepted":true,"results":["duplicate"]}));
    assert_eq!(e.run(false).windows["charge_left_waiting"], 1);
    assert!(!e.run(false).windows.contains_key("charge_left_waiting"));
    assert_eq!(e.relay.bodies.len(), 3);
}

#[test]
fn a_changed_account_or_label_fence_blocks_settlement_publication() {
    // Change one field at a time so the other checks cannot hide a missed fence.
    let changes: [fn(&mut Gate); 3] = [
        |gate| gate.epoch += 1,
        |gate| gate.current.labels_on_since = None,
        |gate| gate.labels_confirmed_at = None,
    ];
    for change in changes {
        let (mut e, _) = waiting_day();
        e.relay.live.as_mut().unwrap().at = hint("a", 16).at;
        let path = scope_path(&e.dir, SOURCE, SCOPE);
        let before = fs::read(&path).unwrap();
        BEFORE_SETTLEMENT.set(Some(change));
        let stats = e.run(false);
        assert!(BEFORE_SETTLEMENT.take().is_none());
        assert_eq!(stats.windows["scope_failed"], 1);
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(marker::saved_record(&e).pending_day(), Some(10));
        assert!(e.index.owed_windows.contains(SCOPE));
        assert!(e.relay.bodies.is_empty());
    }
}

#[test]
fn deferred_pieces_use_the_settled_shard_without_loading_other_history() {
    let (mut e, other) = waiting_day();
    shards::edit_shard(&e, shard_id(KEY), |r| {
        r.units.get_mut(&10).unwrap().1.merge(&rows(11000, 56));
    });
    let path = scope_path(&e.dir, SOURCE, SCOPE);
    fs::remove_file(path.with_extension(format!("s{other:03}.1.zst"))).unwrap();
    fs::remove_file(path.with_extension("totals.1.zst")).unwrap();
    e.relay.live.as_mut().unwrap().at = hint("a", 13).at;
    let stats = e.run(false);
    assert!(!stats.windows.contains_key("full_scan"));
    assert!(!stats.windows.contains_key("shard_failed"));
    assert_eq!(stats.windows["units"], 1);
    assert!(stats.windows["pieces"] > 1);
    assert!(!e.index.owed_windows.contains(SCOPE));
    let mut output = 0u64;
    for body in &e.relay.bodies {
        let decoded = decode(body);
        for unit in decoded["units"].as_array().unwrap() {
            for row in unit["rows"].as_array().unwrap() {
                output += row[21].as_u64().unwrap();
            }
        }
    }
    assert_eq!(output, 40);
}

fn closed_day(r: &mut Record) {
    r.window = None;
    r.generation = 41;
    r.units.insert(10, (7, rows(1, 1)));
}

/// The same state folder in a new process, with nothing kept in memory.
fn restarted(e: Example) -> Example {
    // The worker saves the index after send, even on timeout.
    write_json(&index_path(&e.dir, SOURCE), &e.index).unwrap();
    let lock_path = admission_path(&e.dir).unwrap();
    admission_cache().unwrap().remove(&lock_path);
    let support = e._support;
    let dir = state_dir(&support);
    Example {
        _support: support,
        index: read_json(&index_path(&dir, SOURCE)).unwrap().unwrap(),
        dir,
        handed: Handed::default(),
        now: instant(12 * DAY * 1_000_000),
        start: e.start,
        relay: Relay {
            live: Some(Hint {
                token_types: true,
                ..hint("a", 12)
            }),
            replies: Default::default(),
            bodies: Vec::new(),
            last_body: Vec::new(),
            compositions: Vec::new(),
            status: 200,
            statuses: Default::default(),
            fail_after: None,
            pause_after: None,
            paused: Cell::new(false),
            interrupt_first: false,
            finished: None,
        },
    }
}

#[test]
fn half_sent_split_day_restarts_from_piece_zero_under_the_next_rule_number() {
    let (mut e, highest_before_restart) = {
        let mut e = Example::new(|r| {
            closed_day(r);
            r.units.insert(10, (7, rows(11000, 56)));
        });
        e.relay.fail_after = Some(1);
        let (stats, _) = e.execute(false, Some(true));
        assert_eq!(e.relay.bodies.len(), 1);
        let body = &e.relay.bodies[0];
        assert_eq!(body["counting_version"], 1);
        let pieces = body["units"].as_array().unwrap();
        assert!(!pieces.is_empty());
        assert_eq!(pieces[0]["day"], "1970-01-11");
        assert_eq!(pieces[0]["generation"], 41);
        assert!(pieces[0]["pieces"].as_u64().unwrap() > pieces.len() as u64);
        assert_eq!(stats.windows["stored"], pieces.len());
        assert!(stats.windows["pieces"] > pieces.len());
        assert!(e.ack().windows.is_empty());
        let highest = pieces
            .iter()
            .map(|piece| piece["revision"].as_u64().unwrap())
            .max()
            .unwrap();
        (restarted(e), highest)
    };

    e.pass(true);
    let mut pieces: Vec<&Value> = Vec::new();
    for body in &e.relay.bodies {
        assert_eq!(body["counting_version"], TYPE_RULES);
        pieces.extend(body["units"].as_array().unwrap());
    }
    assert!(pieces.len() > 1);
    assert_eq!(pieces[0]["pieces"], pieces.len());
    let revision = pieces[0]["revision"].as_u64().unwrap();
    assert!(revision > highest_before_restart);
    for (i, piece) in pieces.iter().enumerate() {
        assert_eq!(piece["day"], "1970-01-11");
        assert_eq!(piece["generation"], 41);
        assert_eq!(piece["piece"], i);
        assert_eq!(piece["revision"], revision);
    }
    let ack = e.ack();
    let receipt = &ack.windows["a/41/10"];
    assert!(receipt.answered && receipt.by_column);
    assert_eq!(receipt.wire_revision, Some(revision));
    assert!(!e.index.owed_windows.contains(SCOPE));

    let posts = e.relay.bodies.len();
    e.run(false);
    assert_eq!(e.relay.bodies.len(), posts);
}

#[test]
fn an_unanswered_day_gets_a_higher_revision_after_a_restart() {
    // Counted under this build's rules, and under those of the build before.
    for (rules, width) in [(TYPE_RULES, 22), (TYPE_RULES - 1, 17)] {
        let mut e = Example::new(|r| {
            closed_day(r);
            r.units.get_mut(&10).unwrap().1.type_rules = rules;
        });
        e.relay.live.as_mut().unwrap().token_types = true;
        e.relay.replies.push_back(json!({"accepted":false}));
        e.run(false);
        let before = e.relay.bodies[0]["units"][0]["revision"].as_u64().unwrap();

        let mut e = restarted(e);
        e.pass(true);
        assert_eq!(e.relay.bodies.len(), 1);
        let unit = &decode(&e.relay.bodies[0])["units"][0];
        assert_eq!(unit["pieces"], 1);
        assert!(unit["revision"].as_u64().unwrap() > before);
        assert_eq!(unit["rows"][0].as_array().unwrap().len(), width);
    }
}

#[test]
fn older_same_day_hint_cannot_enable_token_types() {
    let mut legacy = Example::new(closed_day);
    legacy.run(false);
    let mut e = Example::new(closed_day);
    let t = e.index.gate.current.at;
    let mut h = hint("a", 12);
    h.at = t + 2;
    e.index.gate = refresh_at(&e.dir, SOURCE, t, h);
    let path = install_path(&e.dir, SOURCE.label());
    let saved = read_json::<InstallRecord>(&path).unwrap().unwrap();
    assert_eq!(saved.gate.current.at, t);
    assert_eq!(e.index.gate.latest["a"], t + 2);
    let live = e.relay.live.as_mut().unwrap();
    live.at = t + 1;
    live.token_types = true;
    // Leave the day owed for a later hint.
    e.relay.replies.push_back(json!({"accepted":false}));
    e.run(false);
    assert_eq!(e.relay.last_body, legacy.relay.last_body);
    e.relay.live.as_mut().unwrap().at = t + 3;
    e.run(false);
    assert!(e.relay.bodies[1]["names"].is_array());
    let row = &decode(&e.relay.bodies[1])["units"][0]["rows"][0];
    assert_eq!(row.as_array().unwrap().len(), 22);
}

#[test]
fn invalid_day_retries_only_when_the_shape_changes_on_the_same_build() {
    for (rules, width) in [(TYPE_RULES, 22), (0, 17)] {
        invalid_day_retry(rules, width);
    }
}

fn invalid_day_retry(rules: u8, column_width: usize) {
    let mut e = Example::new(|r| {
        closed_day(r);
        r.units.get_mut(&10).unwrap().1.type_rules = rules;
    });
    for _ in 0..2 {
        e.relay
            .replies
            .push_back(json!({"accepted":true, "results":["invalid"]}));
    }
    for (flag, posts) in [(true, 1), (true, 1), (false, 2), (false, 2), (true, 3)] {
        e.relay.live.as_mut().unwrap().token_types = flag;
        e.run(false);
        assert_eq!(e.relay.bodies.len(), posts);
    }
    let mut revision = 0;
    for (body, width) in e.relay.bodies.iter().zip([column_width, 16, column_width]) {
        assert_eq!(body.get("names").is_some(), width == column_width);
        let unit = &decode(body)["units"][0];
        assert_eq!(unit["rows"][0].as_array().unwrap().len(), width);
        let next = unit["revision"].as_u64().unwrap();
        assert!(next > revision);
        revision = next;
    }
}

#[test]
fn wake_table_requires_complete_typed_rows() {
    let (_, state) = enabled();
    let pieces = |day: &DaySums| {
        let mut receipt = Receipt {
            revision: 1,
            by_column: true,
            ..Default::default()
        };
        receipt.freeze(&state.counts[0], day, KEY, &info()).unwrap();
        serde_json::from_str::<Value>(receipt.frozen[0].get()).unwrap()
    };
    let mut day = rows(1, 1);
    assert_eq!(pieces(&day)["wake_ups"], json!([0]));
    assert!(pieces(&rows(0, 1)).get("wake_ups").is_none());
    let mut old = json!(day);
    old.as_object_mut().unwrap().remove("wake_ups");
    let old: DaySums = serde_json::from_value(old).unwrap();
    assert!(pieces(&old).get("wake_ups").is_none());
    day.merge(&old);
    assert!(pieces(&day).get("wake_ups").is_none());
    let mut narrow = rows(1, 1);
    narrow.type_rules = 0;
    assert!(pieces(&narrow).get("wake_ups").is_none());
    // Measured requests and no credited token: no types, so no table either.
    let mut empty = rows(1, 1);
    empty.head[0] = 2;
    assert!(pieces(&empty).get("wake_ups").is_none());
}

#[test]
fn wake_overflow_keeps_the_whole_day_owed() {
    let mut e = Example::new(|record| {
        let mut day = rows(1, 1);
        day.wake_ups = Some(vec![(WakeReason::Unknown, None, [1, u64::MAX, 0, 0, 0])]);
        record.window = None;
        record.units.insert(10, (7, day));
    });
    e.relay.live.as_mut().unwrap().token_types = true;
    assert_eq!(e.run(false).windows["oversize"], 1);
    assert!(e.relay.bodies.is_empty());
    assert!(e.index.owed_windows.contains(SCOPE));
}

#[test]
fn a_wake_alone_cannot_create_a_unit() {
    use crate::context_counter::{Charge, Usage};
    let (_, mut state) = enabled();
    let w = state.counts[0].window.as_deref_mut().unwrap();
    for at in [10 * DAY, 11 * DAY] {
        w.reply_starts(Some(10 * DAY), None);
        w.measured_with_charge(
            Usage {
                input: Some(0),
                ..Default::default()
            },
            Some(Charge {
                at: Some(at),
                done: true,
                ..Default::default()
            }),
        );
    }
    // A saved unit takes the counts without changing its revision or rows.
    let mut saved = state.counts.clone();
    let mut day = rows(1, 1);
    day.day = 11;
    saved[0].units.insert(11, (1, day.clone()));
    finish(&mut saved, 2, false);
    day.wake_ups = Some(vec![(WakeReason::Unknown, None, [1, 0, 0, 0, 0])]);
    assert_eq!(saved[0].units[&11], (1, day));

    finish(&mut state.counts, 2, false);
    assert!(!state.counts[0].units.contains_key(&11));
    let w = state.counts[0].window.as_deref_mut().unwrap();
    w.reply_starts(Some(11 * DAY + 1), None);
    w.measured_with_charge(
        Usage {
            input: Some(1),
            ..Default::default()
        },
        Some(Charge {
            at: Some(11 * DAY + 1),
            types: [0, 0, 0, 1],
            ..Default::default()
        }),
    );
    finish(&mut state.counts, 3, true);
    assert_eq!(
        json!(state.counts[0].units[&11].1.wake_ups),
        json!([["unknown", null, [1, 0, 0, 0, 0]]])
    );
}

#[test]
fn worked_wake_example_uses_the_sent_reason_and_model_positions() {
    let (_, state) = enabled();
    let mut day = rows(4, 1);
    let model = Some(Box::<str>::from("claude-opus-5-6"));
    let keys = [
        Key(
            "file_tool".into(),
            Some("Read".into()),
            None,
            Some("py".into()),
        ),
        Key(
            "shell_read".into(),
            Some("Bash".into()),
            Some("cat".into()),
            None,
        ),
        Key::part("start_fixed_front"),
        Key::part("not_placed"),
    ];
    for ((key, name, _), expected) in day.windows[0].1.iter_mut().zip(keys) {
        *key = expected;
        *name = model.clone();
    }
    day.wake_ups = Some(vec![(WakeReason::User, model, [3, 20680, 10380, 0, 12])]);
    let receipt = Receipt {
        by_column: true,
        claude: true,
        ..Default::default()
    };
    let (_, pieces) = receipt
        .pieces(&state.counts[0], &day, KEY, &info())
        .unwrap();
    let mut units: Vec<_> = pieces
        .map(|piece| serde_json::to_value(piece).unwrap())
        .collect();
    let names = columns::name_positions(&mut units);
    assert_eq!(names[8], "claude-opus-5-6");
    assert_eq!(names[9], "user");
    assert!(units[0]
        .to_string()
        .contains(r#""wake_ups":[1,9,8,3,20680,10380,0,12]"#));
}

const DAYS: [&str; 3] = ["1970-01-11", "1970-01-12", "1970-01-13"];

/// Three days whose rows differ only by window: small as sent, large by row.
fn repeating_days() -> Example {
    let cells = [1; 11];
    let mut e = Example::new(|record| {
        record.window = None;
        for day in 10..13 {
            let row = |window| (window, vec![(Key::part("user"), None, cells)]);
            let sums = DaySums {
                day,
                windows: (1000..3000).map(row).collect(),
                ..Default::default()
            };
            record.units.insert(day, (7, sums));
        }
    });
    e.relay.live.as_mut().unwrap().token_types = true;
    e
}

fn sent_days(body: &Value) -> Vec<&str> {
    let units = body["units"].as_array().unwrap().iter();
    units.map(|unit| unit["day"].as_str().unwrap()).collect()
}

#[test]
fn a_request_refused_for_its_size_holds_its_days_and_the_rest_go_on() {
    let mut e = repeating_days();
    e.relay.statuses.push_back(413);
    let stats = e.run(false);
    let sent: Vec<_> = e.relay.bodies.iter().map(sent_days).collect();
    assert_eq!(sent, [&DAYS[..2], &DAYS[2..]]);
    assert_eq!(stats.windows["days_held_for_size"], 2);
    assert_eq!(stats.windows["stored"], 1);
    assert!(!stats.windows.contains_key("refused"));

    // Only the held days are owed, and they go again at the next pass.
    let stats = e.run(false);
    assert_eq!(e.relay.bodies.len(), 3);
    assert_eq!(sent_days(&e.relay.bodies[2]), DAYS[..2]);
    assert_eq!(stats.windows["stored"], 2);
    assert!(!stats.windows.contains_key("days_held_for_size"));
}

#[test]
fn each_row_takes_a_share_of_a_request_when_its_cells_repeat() {
    let mut e = repeating_days();
    e.run(false);
    let sent: Vec<_> = e.relay.bodies.iter().map(sent_days).collect();
    assert_eq!(sent, [&DAYS[..2], &DAYS[2..]]);
    for body in &e.relay.bodies {
        assert!(inline_names(body.clone()).to_string().len() < POST_BYTES / 4);
        for unit in body["units"].as_array().unwrap() {
            assert_eq!(unit["rows"][0], 2000);
        }
    }
}
