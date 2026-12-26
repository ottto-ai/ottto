//! Synthetic Claude lines, diagnostic parity and session-day projection.
use super::*;
use crate::context_composition::v2::claude;
use crate::context_counter::CacheChange;
use crate::snapshots::claude_request_money::e2::cache_oracle as money;
use crate::upload_policy::withheld_window_tool;

fn change(id: &str, kind: &str, tokens: u64) -> Value {
    json!({"type":"assistant","timestamp":"1970-01-11T00:00:00Z","requestId":id,
        "message":{"id":id,"model":"claude-haiku-4-5","usage":{"input_tokens":10},
        "diagnostics":{"cache_miss_reason":{"type":kind,"cache_missed_input_tokens":tokens}}}})
}

fn feed(out: &mut LineSink, s: &mut ParseState, v: &Value) {
    claude::handle_line(out, s, v.to_string().as_bytes());
}

fn resume(index: &mut Index, state: &mut ParseState, n: u64) {
    *state = save(state, n, n);
    index
        .begin_counts(state, Mode::Forward, n, n + 1, None, n + 1, 100)
        .unwrap();
}

type Trace = Vec<(usize, Option<String>)>;

fn counter(lines: &[Value], chunked: bool, before: Option<i64>) -> (Trace, DaySums) {
    let (mut index, mut s) = enabled();
    index.gate.claude = true;
    index.gate.current.skills_cache = true;
    index
        .begin_counts(&mut s, Mode::Forward, 0, 30, None, 1, 100)
        .unwrap();
    let mut trace = Vec::new();
    with_sink(|out| {
        out.copied_before = before;
        for (i, line) in lines.iter().enumerate() {
            feed(out, &mut s, line);
            if let Some(key) = s.cache_credit.take() {
                trace.push((i, key));
            }
            if chunked {
                resume(&mut index, &mut s, i as u64 + 1);
            }
        }
        assert_eq!(out.stats.bad_lines, 0);
    });
    finish(&mut s.counts, 100, true);
    let mut sums = DaySums::default();
    for (_, day) in s.counts[0].units.values() {
        sums.merge(day);
    }
    (trace, sums)
}

fn resolved(lines: &[Value], conflicts: usize) -> Trace {
    let (slots, lost) = money::resolve(lines);
    assert_eq!(lost, conflicts);
    let mut expected = Vec::new();
    for (key, ordinals) in slots {
        if let Some(i) = ordinals.into_iter().find(|&i| {
            matches!(
                lines[i]["message"]["diagnostics"]["cache_miss_reason"]["type"].as_str(),
                Some("messages_changed" | "model_changed" | "system_changed" | "tools_changed")
            )
        }) {
            let keyed = !key.starts_with("u\u{1f}");
            expected.push((i, keyed.then_some(key)));
        }
    }
    expected.sort();
    expected
}

fn parity(lines: &[Value], expected: Value) {
    let money = resolved(lines, 0);
    for chunked in [false, true] {
        let (trace, sums) = counter(lines, chunked, None);
        assert_eq!(trace, money);
        assert_eq!(json!(sums.cache), expected);
    }
}

#[test]
fn progressive_response_and_duplicate_request_ids() {
    let a = change("a", "messages_changed", 1000);
    let mut lines = vec![a; 4];
    for (i, v) in lines.iter_mut().enumerate() {
        v["message"]["usage"]["output_tokens"] = json!(i + 1);
    }
    parity(&lines, json!([["messages_changed", 1, 1000, 0]]));
    let a = change("a", "system_changed", 50);
    let mut b = a.clone();
    b["message"]["id"] = json!("b");
    parity(&[a, b], json!([["system_changed", 2, 100, 0]]));
}

#[test]
fn unmarked_aba_rewrite_and_checkpoint() {
    let a = change("a", "model_changed", 700);
    let mut b = change("b", "unused", 1);
    b["message"]["diagnostics"] = Value::Null;
    parity(&[a.clone(), b, a], json!([["model_changed", 1, 700, 0]]));
}

#[test]
fn restart_mid_reply_compaction_and_restart_at_end() {
    let a = change("a", "model_changed", 17);
    parity(
        &[a.clone(), a.clone(), a.clone()],
        json!([["model_changed", 1, 17, 0]]),
    );
    for mode in [Mode::Forward, Mode::RestartAtEnd, Mode::Full] {
        let (mut index, mut s) = enabled();
        with_sink(|out| {
            feed(out, &mut s, &a);
            s = save(&mut s, 1, 1);
            s = StoredParse::from_state(&s).restart_state();
            let offset = if mode == Mode::RestartAtEnd { 99 } else { 1 };
            index
                .begin_counts(&mut s, mode, offset, 99, None, 2, 101)
                .unwrap();
            if mode != Mode::Forward {
                assert!(s.counts.last().unwrap().window.is_none());
                assert_eq!(s.counts.last().unwrap().start, 99);
                index
                    .begin_counts(&mut s, Mode::Forward, 99, 100, None, 3, 102)
                    .unwrap();
            }
            feed(
                out,
                &mut s,
                &json!({"type":"system","subtype":"compact_boundary","uuid":"break"}),
            );
            assert!(s.counts.last().unwrap().window.is_some());
            for _ in 0..2 {
                feed(out, &mut s, &a);
            }
            finish(&mut s.counts, 4, false);
            assert_eq!(s.cache_counted.len(), 1);
            assert_eq!(
                s.counts
                    .iter()
                    .flat_map(|r| r.units.values())
                    .flat_map(|(_, d)| &d.cache)
                    .map(|row| row.1)
                    .sum::<u64>(),
                1
            );
        });
    }
}

#[test]
fn idless_copied_and_other_types() {
    let mut a = change("a", "tools_changed", 10);
    a.as_object_mut().unwrap().remove("requestId");
    a["message"].as_object_mut().unwrap().remove("id");
    parity(
        &[a.clone(), a.clone()],
        json!([["tools_changed", 2, 20, 0]]),
    );
    let mut copy = a.clone();
    copy["forkedFrom"] = json!({"sessionId":"parent","messageUuid":"copy"});
    parity(&[a, copy], json!([["tools_changed", 1, 10, 0]]));
    let mut null = change("c", "other", 10);
    null["message"]["diagnostics"]["cache_miss_reason"] = Value::Null;
    parity(
        &[
            change("a", "previous_message_not_found", 10),
            change("b", "unavailable", 10),
            change("d", "after_compaction", 10),
            null,
        ],
        json!([]),
    );
}

fn boundary() -> Value {
    json!({"type":"system","subtype":"compact_boundary","uuid":"boundary"})
}

#[test]
fn the_first_reply_after_a_compaction_is_counted_apart() {
    let opening = change("a", "messages_changed", 100);
    let first = change("b", "system_changed", 2000);
    let mut lines = vec![
        opening,
        boundary(),
        first.clone(),
        first,
        change("c", "model_changed", 30),
    ];
    let expected = json!([
        ["messages_changed", 1, 100, 0],
        ["model_changed", 1, 30, 0],
        ["after_compaction", 1, 2000, 0],
    ]);
    for chunked in [false, true] {
        let (_, sums) = counter(&lines, chunked, None);
        assert_eq!(json!(sums.cache_rows()), expected);
        assert_eq!(wire(&sums, true, true)[0]["cache_changes"], expected);
        // Saved whole under the reported types, with the moved part beside.
        let saved = json!(sums);
        assert_eq!(
            saved["cache"],
            json!([
                ["messages_changed", 1, 100, 0],
                ["model_changed", 1, 30, 0],
                ["system_changed", 1, 2000, 0],
            ])
        );
        let moved = json!([["system_changed", 1, 2000, 0]]);
        assert_eq!(saved["after_compaction"], moved);
        assert_eq!(serde_json::from_value::<DaySums>(saved).unwrap(), sums);
    }

    // Two replies under one message id: only one can be the first.
    let mut twin = lines[2].clone();
    twin["requestId"] = json!("another");
    let mut twins = lines.clone();
    twins[3] = twin;
    for chunked in [false, true] {
        let (_, sums) = counter(&twins, chunked, None);
        assert_eq!(
            json!(sums.cache_rows()),
            json!([
                ["messages_changed", 1, 100, 0],
                ["model_changed", 1, 30, 0],
                ["system_changed", 1, 2000, 0],
                ["after_compaction", 1, 2000, 0],
            ])
        );
    }

    // The compaction of a copied history opened no window here.
    lines[1] = inherited(boundary());
    let (_, sums) = counter(&lines, true, None);
    assert_eq!(sums.after_compaction, []);

    // The first reply had no reason: the second one's is its own.
    lines[1] = boundary();
    for line in &mut lines[2..4] {
        line["message"]["diagnostics"] = Value::Null;
    }
    let (_, sums) = counter(&lines, true, None);
    assert_eq!(sums.after_compaction, []);
    assert_eq!(sums.cache.len(), 2);
}

/// What an earlier build saves back: it does not know the two fields.
fn saved_by_earlier(state: &mut ParseState) {
    fn strip(v: &mut Value) {
        match v {
            Value::Object(map) => {
                map.remove("after_compaction");
                map.values_mut().for_each(strip);
            }
            Value::Array(list) => list.iter_mut().for_each(strip),
            _ => {}
        }
    }
    let mut counts = json!(state.counts);
    strip(&mut counts);
    state.counts = serde_json::from_value(counts).unwrap();
}

fn cache_total(rows: &[(CacheChange, u64, u64, u64)]) -> [u64; 3] {
    rows.iter()
        .fold([0; 3], |t, r| [t[0] + r.1, t[1] + r.2, t[2] + r.3])
}

/// An earlier build may read any run of lines between two saves. No change is
/// lost or counted twice, on any day, and the moved part stays within the type
/// that reported it.
#[test]
fn going_back_to_an_earlier_build_keeps_every_cache_change() {
    let mut lines = vec![
        change("a", "messages_changed", 100),
        boundary(),
        change("b", "system_changed", 2000),
        change("c", "system_changed", 7),
        boundary(),
        numberless(),
        change("e", "model_changed", 30),
        boundary(),
        change("f", "tools_changed", 9),
    ];
    lines[5]["requestId"] = json!("d");
    lines[5]["message"]["id"] = json!("d");
    for line in &mut lines[4..7] {
        line["timestamp"] = json!("1970-01-12T00:00:00Z");
    }
    for line in &mut lines[7..] {
        line["timestamp"] = json!("1970-01-13T00:00:00Z");
    }
    let days = |back: usize, forward: usize| {
        let (mut index, mut s) = enabled();
        index.gate.claude = true;
        index.gate.current.skills_cache = true;
        index
            .begin_counts(&mut s, Mode::Forward, 0, 30, None, 1, 100)
            .unwrap();
        with_sink(|out| {
            for (i, line) in lines.iter().enumerate() {
                feed(out, &mut s, line);
                let n = i as u64 + 1;
                s = save(&mut s, n, n);
                if (back..forward).contains(&i) {
                    saved_by_earlier(&mut s);
                }
                index
                    .begin_counts(&mut s, Mode::Forward, n, n + 1, None, n + 1, 100)
                    .unwrap();
            }
        });
        finish(&mut s.counts, 100, true);
        s.counts[0]
            .units
            .iter()
            .map(|(day, (_, sums))| (*day, sums.clone()))
            .collect::<Vec<_>>()
    };
    let whole = days(0, 0);
    let sent: Vec<_> = whole.iter().map(|(_, sums)| sums.cache_rows()).collect();
    assert_eq!(
        json!(sent),
        json!([
            [
                ["messages_changed", 1, 100, 0],
                ["system_changed", 1, 7, 0],
                ["after_compaction", 1, 2000, 0],
            ],
            [["model_changed", 1, 30, 0], ["after_compaction", 1, 0, 1]],
            [["after_compaction", 1, 9, 0]],
        ])
    );
    for back in 0..lines.len() {
        for forward in back..=lines.len() {
            let read = days(back, forward);
            assert_eq!(read.len(), whole.len());
            for ((day, sums), (same_day, all)) in read.iter().zip(&whole) {
                assert_eq!(day, same_day);
                // An earlier build sends `cache` as it is.
                assert_eq!(sums.cache, all.cache, "{back}..{forward}");
                assert_eq!(cache_total(&sums.cache_rows()), cache_total(&all.cache));
                for part in &sums.after_compaction {
                    let held = sums.cache.iter().find(|row| row.0 == part.0).unwrap();
                    assert!(part.1 <= held.1 && part.2 <= held.2 && part.3 <= held.3);
                }
            }
        }
    }
    // Even a part larger than its type moves no more than the type holds.
    let mut sums = whole[1].1.clone();
    sums.after_compaction = vec![
        (CacheChange::Model, 9, 90, 9),
        (CacheChange::Tools, 1, 5, 0),
    ];
    assert_eq!(
        json!(sums.cache_rows()),
        json!([
            ["messages_changed", 1, 0, 1],
            ["after_compaction", 1, 30, 0]
        ])
    );
}

#[test]
fn the_compaction_type_is_the_last_row_of_the_column_layout() {
    let mut first = change("z", "tools_changed", 9);
    first["message"]["diagnostics"]["cache_miss_reason"]
        .as_object_mut()
        .unwrap()
        .remove("cache_missed_input_tokens");
    let lines = [
        boundary(),
        first,
        change("t", "tools_changed", 4),
        change("s", "system_changed", 3),
        change("m", "model_changed", 2),
        change("a", "messages_changed", 1),
    ];
    let (_, sums) = counter(&lines, true, None);
    let (_, state) = counted();
    for skills_cache in [true, false] {
        let mut receipt = Receipt {
            revision: 7,
            claude: true,
            by_column: true,
            skills_cache,
            ..Default::default()
        };
        receipt
            .freeze(&state.counts[0], &sums, KEY, &info())
            .unwrap();
        let unit: Value = serde_json::from_str(receipt.frozen[0].get()).unwrap();
        let types = [
            "messages_changed",
            "model_changed",
            "system_changed",
            "tools_changed",
            "after_compaction",
        ];
        let sent = json!([5, types, 1, [1, 2, 3, 4, 0], [0, 0, 0, 0, 1]]);
        assert_eq!(unit.get("cache_changes"), skills_cache.then_some(&sent));
    }
}

#[test]
fn a_compaction_after_skipped_bytes_opens_a_window_too() {
    let (mut index, mut s) = enabled();
    index
        .begin_counts(&mut s, Mode::RestartAtEnd, 99, 99, None, 2, 101)
        .unwrap();
    index
        .begin_counts(&mut s, Mode::Forward, 99, 100, None, 3, 102)
        .unwrap();
    assert!(s.counts.last().unwrap().window.is_none());
    with_sink(|out| {
        feed(out, &mut s, &boundary());
        feed(out, &mut s, &change("a", "messages_changed", 9));
    });
    finish(&mut s.counts, 4, false);
    let (_, sums) = &s.counts.last().unwrap().units[&10];
    assert_eq!(
        json!(sums.cache_rows()),
        json!([["after_compaction", 1, 9, 0]])
    );
}

fn numberless() -> Value {
    let mut v = change("a", "messages_changed", 500);
    v["message"]["diagnostics"]["cache_miss_reason"]
        .as_object_mut()
        .unwrap()
        .remove("cache_missed_input_tokens");
    v
}

#[test]
fn missing_number() {
    parity(&[numberless()], json!([["messages_changed", 1, 0, 1]]));
    let (_, mut s) = enabled();
    with_sink(|out| {
        feed(out, &mut s, &numberless());
        assert_eq!(s.cache_counted.len(), 1);
        assert_eq!(out.stats.cache_ignored_late_numbers, 0);
    });
}

#[test]
fn numberless_then_numbered() {
    let lines = [numberless(), change("a", "messages_changed", 500)];
    parity(&lines, json!([["messages_changed", 1, 0, 1]]));
    let (mut index, mut s) = enabled();
    with_sink(|out| {
        feed(out, &mut s, &lines[0]);
        resume(&mut index, &mut s, 1);
        feed(out, &mut s, &lines[1]);
        resume(&mut index, &mut s, 2);
        feed(out, &mut s, &lines[1]);
        assert_eq!(out.stats.cache_ignored_late_numbers, 1);
    });
}

#[test]
fn resolver_conflict() {
    let a = change("a", "model_changed", 10);
    let mut b = a.clone();
    b["message"]["model"] = json!("other-model");
    let lines = [a.clone(), b, change("clean", "tools_changed", 11)];
    let money = resolved(&lines, 1);
    assert_eq!(money.len(), 1);
    assert_eq!(money[0].0, 2);
    let mut expected = resolved(&[a], 0);
    expected.extend(money);
    for chunked in [false, true] {
        let (trace, sums) = counter(&lines, chunked, None);
        assert_eq!(trace, expected);
        assert_eq!(
            json!(sums.cache),
            json!([["model_changed", 1, 10, 0], ["tools_changed", 1, 11, 0]])
        );
    }
}

#[test]
fn same_message_new_request_single_ids_alias_and_blanks() {
    let a = change("a", "system_changed", 20);
    let mut b = a.clone();
    b["requestId"] = json!("b");
    parity(&[a.clone(), b], json!([["system_changed", 2, 40, 0]]));
    let mut m = a.clone();
    m.as_object_mut().unwrap().remove("requestId");
    let mut r = a;
    r["message"].as_object_mut().unwrap().remove("id");
    let mut alias = r.clone();
    alias["requestId"] = json!("  ");
    alias["request_id"] = json!(" a ");
    parity(
        &[m.clone(), m, r, alias],
        json!([["system_changed", 2, 40, 0]]),
    );
    let mut blank = change(" ", "system_changed", 20);
    let mut lines = vec![blank.clone(); 2];
    blank["message"].as_object_mut().unwrap().remove("id");
    lines.push(blank);
    parity(&lines, json!([["system_changed", 3, 60, 0]]));
}

#[test]
fn late_only_reason_changed_reason_and_provider_clock_order() {
    let a = change("a", "system_changed", 20);
    let mut early = a.clone();
    early["message"]["diagnostics"] = Value::Null;
    parity(&[early, a.clone()], json!([["system_changed", 1, 20, 0]]));
    for time in [
        json!("1970-01-10T23:59:00Z"),
        a["timestamp"].clone(),
        Value::Null,
    ] {
        let mut b = change("a", "tools_changed", 42);
        b["timestamp"] = time;
        let (_, mut s) = enabled();
        with_sink(|out| {
            feed(out, &mut s, &a);
            feed(out, &mut s, &a);
            feed(out, &mut s, &b);
            assert_eq!(out.stats.cache_ignored_late_numbers, 0);
        });
        parity(&[a.clone(), b], json!([["system_changed", 1, 20, 0]]));
    }
}

fn midnight_lines() -> [Value; 2] {
    let mut a = change("a", "system_changed", 20);
    let mut b = a.clone();
    a["timestamp"] = json!("1970-01-11T23:59:59Z");
    a["message"]["diagnostics"] = Value::Null;
    b["timestamp"] = json!("1970-01-12T00:00:00Z");
    [a, b]
}

fn midnight_counts([a, b]: &[Value; 2]) -> ParseState {
    let (mut index, mut s) = enabled();
    with_sink(|out| {
        feed(out, &mut s, a);
        resume(&mut index, &mut s, 1);
        feed(out, &mut s, b);
    });
    finish(&mut s.counts, 2, true);
    s
}

#[test]
fn midnight_credits_request_start_even_for_late_diagnostics() {
    let lines = midnight_lines();
    parity(&lines, json!([["system_changed", 1, 20, 0]]));
    let s = midnight_counts(&lines);
    let units = &s.counts[0].units;
    assert_eq!(units.len(), 2);
    let first = &units[&10].1;
    assert_eq!(first.cache, [(CacheChange::System, 1, 20, 0)]);
    assert_eq!(first.head[0], 1);
    assert!(first.types.is_empty() && first.starts.is_empty());

    // Only the charge follows the final usage line across midnight.
    let last = &units[&11].1;
    assert!(last.cache.is_empty() && last.windows.is_empty() && last.tools.is_empty());
    assert_eq!(last.head, [0; 9]);
    assert!(last.counted_by_type());
    let start = 11 * DAY - 1000;
    let model = Some(Box::<str>::from("claude-haiku-4-5"));
    assert_eq!(
        last.types,
        [(
            start,
            vec![(Key::part("opening"), model.clone(), [0, 0, 0, 10, 0])]
        )]
    );
    assert_eq!(last.starts, [(start, model, [10, 0, 0, 0], 1)]);
}

#[test]
fn midnight_charge_alone_only_sends_in_a_typed_layout() {
    let send = |s: &ParseState, columns| {
        let mut e = Example::new(|_| {});
        rewrite_scope(&mut e, SCOPE, s);
        let hint = e.relay.live.as_mut().unwrap();
        hint.labels_on_since = None;
        hint.token_types = columns;
        e.run(false);
        assert_eq!(e.relay.bodies.len(), 1);
        e
    };
    for columns in [false, true] {
        let mut s = midnight_counts(&midnight_lines());
        if columns {
            // A day counted under different rules gets only 17 columns.
            for (_, day) in s.counts[0].units.values_mut() {
                day.type_rules = 0;
            }
        }
        let mut e = send(&s, columns);
        let body = columns::tests::decode(&e.relay.bodies[0]);
        let units = body["units"].as_array().unwrap();
        assert_eq!(units.len(), 1);
        assert_eq!(units[0]["day"], "1970-01-11");
        assert_eq!(
            units[0]["rows"][0].as_array().unwrap().len(),
            if columns { 17 } else { 16 }
        );
        s.counts[0].units.remove(&11);
        assert_eq!(e.relay.last_body, send(&s, columns).relay.last_body);
        assert_eq!(e.index.owed_windows.contains(SCOPE), !columns);
        if !columns {
            // The saved charge is still sendable when a later hint accepts it.
            e.relay.live.as_mut().unwrap().token_types = true;
            e.run(false);
            assert_eq!(e.relay.bodies.len(), 2);
            let retry = columns::tests::decode(&e.relay.bodies[1]);
            let units = retry["units"].as_array().unwrap();
            assert_eq!(units.len(), 1);
            assert_eq!(units[0]["day"], "1970-01-12");
            assert_eq!(units[0]["rows"][0][20], 10);
            assert!(!e.index.owed_windows.contains(SCOPE));
        }
    }
}

#[test]
fn usage_admission_and_copied_then_owned() {
    let mut missing = change("a", "tools_changed", 12);
    missing["message"].as_object_mut().unwrap().remove("usage");
    let mut zero = change("b", "tools_changed", 13);
    zero["message"]["usage"]["input_tokens"] = json!(0);
    parity(
        &[missing.clone(), zero],
        json!([["tools_changed", 1, 13, 0]]),
    );
    missing["payload"]["usage"] = json!({"outputTokens":1});
    parity(
        std::slice::from_ref(&missing),
        json!([["tools_changed", 1, 12, 0]]),
    );
    missing["usage"] = json!({"input_tokens":0});
    parity(
        std::slice::from_ref(&missing),
        json!([["tools_changed", 1, 12, 0]]),
    );
    missing["usage"] = json!({"input_tokens":"bad"});
    parity(&[missing], json!([]));
    let a = change("a", "tools_changed", 10);
    let mut copy = a.clone();
    copy["forkedFrom"] = json!({"sessionId":"parent","messageUuid":"copy"});
    parity(&[copy, a], json!([["tools_changed", 1, 10, 0]]));
}

#[test]
fn money_decode_refusal_skips_cache_credit() {
    // The typed reader can skip an unknown field that a full JSON decode rejects.
    let raw = br#"{"type":"assistant","message":{"id":"m","usage":{"input_tokens":1},"diagnostics":{"cache_miss_reason":{"type":"model_changed","cache_missed_input_tokens":500}}},"unused":1e999}"#;
    assert!(serde_json::from_slice::<Value>(raw).is_err());
    let (_, mut s) = enabled();
    with_sink(|out| claude::handle_line(out, &mut s, raw));
    assert!(s.cache_counted.is_empty() && s.cache_credit.is_none());
}

#[test]
fn not_from_zero() {
    // Repair visits the skipped prefix without an active counting window.
    let (mut index, mut s) = enabled();
    index
        .begin_counts(&mut s, Mode::Full, 0, 99, None, 2, 101)
        .unwrap();
    with_sink(|out| feed(out, &mut s, &change("a", "tools_changed", 10)));
    assert_eq!(s.counts.last().unwrap().start, 99);
    assert!(s.counts.last().unwrap().window.is_none());
    assert!(s.cache_counted.is_empty() && s.cache_credit.is_none());
}

#[test]
fn copy_margin() {
    for age in [1, 30, 90] {
        let mut control = money::change(1);
        control["requestId"] = json!("own");
        control["message"]["id"] = json!("own");
        control["message"]["diagnostics"] = Value::Null;
        let lines = [money::change(-age), control];
        let keys = resolved(&lines, 0);
        assert_eq!(keys.len(), 1);
        for proved in [false, true] {
            let removed = u64::from(proved && age > 2);
            assert_eq!(
                money::prefix(&lines, proved),
                (2 - removed, removed, false),
                "{age} {proved}"
            );
        }
        for chunked in [false, true] {
            let (trace, sums) = counter(&lines, chunked, Some(money::birth() - 60));
            if age > 60 {
                assert!(trace.is_empty() && sums.cache.is_empty());
            } else {
                assert_eq!(trace, keys);
                assert_eq!(json!(sums.cache), json!([["tools_changed", 1, 10, 0]]));
            }
        }
    }
}

#[test]
fn twins_across_files() {
    let a = [money::change(10)];
    for conflict in [false, true] {
        let mut b = a.clone();
        if conflict {
            b[0]["message"]["usage"] = json!({"input_tokens":9,"output_tokens":2});
        }
        let decisions = money::twins(&a, &b, false);
        assert_eq!(decisions[0], (1, 0, false));
        assert_eq!(
            decisions[1],
            if conflict {
                (1, 0, false)
            } else {
                (0, 1, false)
            }
        );
        for file in [&a, &b] {
            parity(file, json!([["tools_changed", 1, 10, 0]]));
        }
    }
    // Only money applies the cross-file subagent decision.
    let root = [money::change(10)];
    let mut child = root.clone();
    child[0]["isSidechain"] = json!(true);
    child[0]["agentId"] = json!("abc");
    assert_eq!(
        money::twins(&root, &child, true),
        [(1, 0, false), (0, 1, false)]
    );
    for file in [&root, &child] {
        parity(file, json!([["tools_changed", 1, 10, 0]]));
    }
}

fn call(id: &str, name: &str) -> Value {
    json!({"type":"assistant","timestamp":"1970-01-11T00:00:01Z","message":{"id":"first",
        "usage":{"input_tokens":100},"content":[{"type":"tool_use","id":id,"name":"Skill","input":{"skill":name}}]}})
}
fn result(id: &str) -> Value {
    json!({"type":"user","timestamp":"1970-01-11T00:00:02Z","toolUseResult":{"success":true},
        "message":{"content":[{"type":"tool_result","tool_use_id":id,"content":"note"}]}})
}
fn body(id: &str) -> Value {
    json!({"type":"user","timestamp":"1970-01-11T00:00:03Z","isMeta":true,
        "sourceToolUseID":id,"message":{"content":"instructions"}})
}
fn cells(sums: &DaySums, part: &str, tool: &str) -> [u64; 11] {
    sums.windows
        .iter()
        .flat_map(|(_, rows)| rows)
        .find_map(|(k, _, c)| {
            (k.0.as_ref() == part && k.1.as_deref() == Some(tool) && k.2.is_none()).then_some(*c)
        })
        .unwrap_or_default()
}

fn inherited(mut line: Value) -> Value {
    line["forkedFrom"] = json!({"sessionId":"parent","messageUuid":"copy"});
    line
}

#[test]
fn forked_skill_result_keeps_the_files_read_composition_slot() {
    use crate::composition_kinds::{Kind, Part};
    let (_, mut s) = enabled();
    let day = OffsetDateTime::from_unix_timestamp(10 * 86400)
        .unwrap()
        .date()
        .to_julian_day();
    with_sink(|out| {
        out.sink.window = aggregate::Window::ending(day);
        feed(out, &mut s, &inherited(call("x", "demo")));
        assert!(s.open_calls["x"].skill.is_none());
        feed(out, &mut s, &inherited(result("x")));
        assert!(s.open_calls.is_empty() && s.skill_links.is_empty());
        let slot = aggregate::Slot::plain(Kind::FilesRead, Part::SkillFile);
        assert_eq!(s.open, vec![(day, slot, 1)]);
        assert_eq!(s.copied_lines, 2);
    });
}

#[test]
fn copied_compaction_closes_calls_and_counts_unanswered() {
    let (_, mut s) = enabled();
    with_sink(|out| {
        feed(out, &mut s, &inherited(call("x", "demo")));
        feed(
            out,
            &mut s,
            &inherited(json!({
                "type":"system","subtype":"compact_boundary","uuid":"boundary"
            })),
        );
        assert!(s.open_calls.is_empty() && s.last_call.is_none());
        assert_eq!(out.stats.unanswered_calls, 1);
        assert_eq!(s.copied_lines, 2);
    });
}

#[test]
fn only_linked_instructions_grow_the_named_call_even_across_checkpoints() {
    let mut next = change("b", "unused", 0);
    next["message"]["usage"]["input_tokens"] = json!(200);
    let mut receipt = result("x");
    receipt["toolUseResult"]["commandName"] = json!("Demo");
    let mut copy = body("x");
    copy["forkedFrom"] = json!({"sessionId":"parent","messageUuid":"copy"});
    let mut copied_result = receipt.clone();
    copied_result["forkedFrom"] = copy["forkedFrom"].clone();
    let mut blob = call("x", "wrong");
    blob["type"] = json!("api-request-blob");
    let mut synthetic = call("x", "wrong");
    synthetic["message"]["model"] = json!("<synthetic>");
    let lines = [
        call("x", " /Demo "),
        inherited(call("x", "wrong")),
        synthetic,
        blob,
        copied_result,
        receipt,
        copy,
        body("x"),
        body("x"),
        next,
    ];
    for chunked in [false, true] {
        let (_, sums) = counter(&lines, chunked, None);
        let named = cells(&sums, "skill_file", "Skill/Demo");
        assert_eq!((named[0], named[2], named[4]), (1, 3, 0));
        assert!(named[1] > 0);
        let generic = cells(&sums, "skill_file", "Skill");
        assert_eq!((generic[0], generic[2]), (0, 1));
        assert!(cells(&sums, "tool_call_text", "Skill")[2] > 0);
        assert_eq!(cells(&sums, "tool_call_text", "Skill/Demo"), [0; 11]);
    }
}

#[test]
fn explicit_failure_rejection_contradiction_and_unclear_results() {
    for (success, error, rejected, command, named, failed) in [
        (json!(true), false, false, "demo", true, 0),
        (json!(false), false, false, "demo", true, 1),
        (Value::Null, true, false, "demo", true, 1),
        (json!(true), true, false, "demo", false, 1),
        (json!(true), false, false, "other", false, 0),
        (json!(false), true, true, "demo", false, 0),
        (Value::Null, false, false, "demo", false, 0),
        (json!("true"), false, false, "demo", false, 0),
    ] {
        let mut r = result("x");
        r["toolUseResult"] = json!({"success":success,"commandName":command});
        r["message"]["content"][0]["is_error"] = json!(error);
        if rejected {
            r["permissionDecision"] = json!({"decision":"reject"});
        }
        let (_, sums) = counter(&[call("x", "demo"), r, body("x")], true, None);
        let c = cells(
            &sums,
            "skill_file",
            if named { "Skill/demo" } else { "Skill" },
        );
        assert_eq!((c[0], c[4]), (1, failed));
        let specific = cells(&sums, "skill_file", "Skill/demo");
        assert_eq!(specific[0], u64::from(named));
        assert_eq!(specific[2], if named && failed == 0 { 3 } else { 0 });
    }
    let (_, fork) = counter(&[call("x", "demo"), result("x")], true, None);
    let c = cells(&fork, "skill_file", "Skill/demo");
    assert_eq!((c[0], c[1], c[2]), (1, 0, 0));
}

#[test]
fn interleaved_links_clear_on_request_compaction_close_restart_and_gap() {
    let (mut index, mut s) = enabled();
    with_sink(|out| {
        for v in [
            call("a", "demo"),
            call("b", "review"),
            result("b"),
            result("a"),
            body("b"),
        ] {
            feed(out, &mut s, &v);
        }
        resume(&mut index, &mut s, 1);
        assert_eq!(s.skill_links.len(), 1);
        assert_eq!(&*s.skill_links["a"], "Skill/demo");
        for boundary in [
            change("next", "unused", 1),
            json!({"type":"system","subtype":"compact_boundary"}),
        ] {
            let mut branch = s.clone();
            feed(out, &mut branch, &boundary);
            assert!(branch.skill_links.is_empty());
        }
        let mut cold = checkpoint(&s);
        assert!(cold.parse.restart_state().skill_links.is_empty());
        cold.compact(2);
        assert!(cold.parse.skill_links.is_empty());
        index
            .begin_counts(&mut s, Mode::Forward, 30, 40, None, 3, 110)
            .unwrap();
        assert!(s.skill_links.is_empty());
    });
}

#[test]
fn checked_at_call_result_body_and_projection_with_labels_off() {
    use crate::composition_kinds::names::skill_name;
    assert!(skill_name(&"a".repeat(58), true).is_some());
    for bad in [
        "",
        "/",
        "a/b",
        "//x",
        "bearer token",
        "0123456789abcdef0123456789abcdef",
        &"a".repeat(59),
    ] {
        assert_eq!(skill_name(bad, true), None);
    }
    for name in ["review", "test", "Bash", "foo", "anthropic-skills:demo"] {
        for withheld in 0..3 {
            let mut lines = [call("x", name), result("x"), body("x")];
            lines[withheld].as_object_mut().unwrap().remove("timestamp");
            let (_, sums) = counter(&lines, true, None);
            let named = cells(&sums, "skill_file", &format!("Skill/{name}"));
            if name == "review" {
                assert_eq!((named[0], named[2]), (1, 3));
            } else if withheld == 2 {
                assert_eq!((named[0], named[2]), (1, 0));
            } else {
                assert_eq!(named, [0; 11]);
            }
        }
    }
    let mut sums = rows(5, 1);
    let mut w = Window::default();
    for ((key, _, _), tool) in sums.windows[0]
        .1
        .iter_mut()
        .zip(["review", "test", "Bash", "foo", "review"])
    {
        key.0 = "skill_file".into();
        key.1 = Some(format!("Skill/{tool}").into());
    }
    sums.windows[0].1[4].0 .0 = "addon".into();
    for (key, _, _) in &sums.windows[0].1 {
        w.entered(key.clone(), 1);
    }
    mask_window(&mut w, true);
    let saved = json!(w);
    assert_eq!(saved["rows"][0]["k"][1], "Skill/review");
    assert_eq!(saved["rows"][1]["k"][1], "Skill");
    assert_eq!(saved["rows"][4]["k"][1], "other");
    let masked = projected_sums(&sums, true, true, true);
    assert_eq!(cells(&masked, "skill_file", "Skill")[0], 3);
    assert_eq!(cells(&masked, "skill_file", "Skill/review")[0], 1);
    assert_eq!(cells(&masked, "addon", "other")[0], 1);
    assert_eq!(
        cells(
            &projected_sums(&sums, false, true, true),
            "skill_file",
            "other"
        )[0],
        4
    );
    assert_eq!(withheld_window_tool("Skill/review"), "other");
}

#[test]
fn a_skill_loaded_without_a_call_is_named_by_its_folder() {
    use crate::composition_kinds::names::loaded_skill;
    let text = |folder: &str| format!("Base directory for this skill: {folder}\n\n# Steps");
    let cwd = Some(std::path::Path::new("/work/app"));
    for (folder, name) in [
        ("/work/app/.claude/skills/demo", Some("Skill/demo")),
        ("/home/me/.claude/skills/demo", Some("Skill/demo")),
        ("/tmp/bundled-skills/2.1/ab12/review", Some("Skill/review")),
        // Named by a call with a prefix, or not a skill the app bundles.
        ("/work/app/web/.claude/skills/demo", None),
        ("/home/me/.claude/plugins/cache/p/1.0/skills/demo", None),
        ("/tmp/bundled-skills/2.1/ab12/demo", None),
        ("/work/app/bundled-skills/web/.claude/skills/review", None),
        ("/work/app/bundled-skills/web/x/review", None),
        ("/work/app/.claude/skills/bearer token", None),
    ] {
        assert_eq!(
            loaded_skill(&text(folder), cwd).as_deref(),
            name,
            "{folder}"
        );
    }
    let own = text("/home/me/.claude/skills/demo");
    assert_eq!(loaded_skill(&own, None), None);

    let mut loaded = body("x");
    loaded.as_object_mut().unwrap().remove("sourceToolUseID");
    loaded["cwd"] = json!("/work/app");
    loaded["message"]["content"] = json!(text("/work/app/.claude/skills/demo"));
    let named = |line: &Value, tool: &str| {
        let mut lines = [
            change("a", "unused", 1),
            line.clone(),
            change("b", "unused", 1),
        ];
        lines[2]["message"]["usage"]["input_tokens"] = json!(500);
        cells(&counter(&lines, true, None).1, "skill_file", tool)
    };
    let row = named(&loaded, "Skill/demo");
    assert!(row[0] == 0 && row[1] > 0 && row[2] > 0);
    // A call that proved no name keeps its text unnamed.
    let mut unproved = loaded.clone();
    unproved["sourceToolUseID"] = json!("x");
    assert_eq!(named(&unproved, "Skill/demo"), [0; 11]);
    // Labels off: only a bundled name is kept.
    loaded.as_object_mut().unwrap().remove("timestamp");
    assert_eq!(named(&loaded, "Skill/demo"), [0; 11]);
    assert!(named(&loaded, "Skill")[2] > 0);
}

fn wire(sums: &DaySums, claude: bool, skills_cache: bool) -> Vec<Value> {
    let (_, state) = counted();
    let mut receipt = Receipt {
        revision: 7,
        claude,
        skills_cache,
        ..Default::default()
    };
    receipt
        .freeze(&state.counts[0], sums, KEY, &info())
        .unwrap();
    receipt
        .frozen
        .iter()
        .map(|v| serde_json::from_str(v.get()).unwrap())
        .collect()
}

#[test]
fn fresh_unit_via_or_default_is_counted() {
    let (_, s) = counted();
    assert!(s.counts[0].units[&10].1.cache_counted);
    let bytes = serde_json::to_vec(&checkpoint(&s)).unwrap();
    let saved: Checkpoint = serde_json::from_slice(&bytes).unwrap();
    assert!(saved.parse.counts[0].units[&10].1.cache_counted);
}

#[test]
fn codex_unit() {
    // Even a rich hint and populated cache rows cannot enable Codex.
    let (_, sums) = counter(&[change("a", "model_changed", 7)], false, None);
    assert!(!sums.cache.is_empty());
    for rich in [false, true] {
        assert!(wire(&sums, false, rich)
            .iter()
            .all(|piece| piece.get("cache_changes").is_none()));
    }
}

#[test]
fn wire_order() {
    let lines = [
        change("t", "tools_changed", 4),
        change("s", "system_changed", 3),
        change("m", "model_changed", 2),
        change("a", "messages_changed", 1),
    ];
    let expected = json!([
        ["messages_changed", 1, 1, 0],
        ["model_changed", 1, 2, 0],
        ["system_changed", 1, 3, 0],
        ["tools_changed", 1, 4, 0],
    ]);
    parity(&lines, expected.clone());
    let (_, sums) = counter(&lines, true, None);
    assert_eq!(wire(&sums, true, true)[0]["cache_changes"], expected);
    assert!(wire(&sums, true, false)[0].get("cache_changes").is_none());
    assert!(wire(&sums, false, true)[0].get("cache_changes").is_none());
}

#[test]
fn fresh_renamed_old_mixed_and_split_piece_zero() {
    let mut sums = rows(5001, 3);
    assert_eq!(wire(&sums, true, true)[0]["cache_changes"], json!([]));
    let mut w = Window::default();
    w.cache_change(CacheChange::Tools, Some(u64::MAX));
    w.cache_change(CacheChange::Messages, None);
    sums.merge(&w.drain()[0]);
    let projected = sums.renamed(Clone::clone, |s| s.into());
    let pieces = wire(&projected, true, true);
    assert_eq!(
        pieces[0]["cache_changes"],
        json!([
            ["messages_changed", 1, 0, 1],
            ["tools_changed", 1, i64::MAX, 0]
        ])
    );
    assert!(pieces.len() > 1 && pieces[1..].iter().all(|p| p.get("cache_changes").is_none()));
    for p in [wire(&sums, true, false), wire(&sums, false, true)] {
        assert!(p[0].get("cache_changes").is_none());
    }
    let old: DaySums =
        serde_json::from_value(json!({"day":10,"head":vec![0;9],"windows":[],"tools":[]})).unwrap();
    sums.merge(&old);
    assert!(!sums.cache_counted);
    assert!(wire(&sums, true, true)[0].get("cache_changes").is_none());
}

#[test]
fn plain_hint_diagnostic_alone_neither_creates_a_day_nor_reopens_a_receipt() {
    let (mut index, mut s) = enabled();
    let reason = change("a", "model_changed", 7);
    let mut first = reason.clone();
    first["message"]["diagnostics"] = Value::Null;
    with_sink(|out| feed(out, &mut s, &first));
    resume(&mut index, &mut s, 1);
    let before = s.counts[0].units[&10].clone();
    let mut rich = s.clone();
    rich.counts[0].skills_cache = true;
    with_sink(|out| feed(out, &mut rich, &reason));
    finish(&mut rich.counts, 2, false);
    assert!(rich.counts[0].changed(2));

    let mut e = Example::new(|_| {});
    rewrite_scope(&mut e, SCOPE, &s);
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 1);
    assert!(e.ack().windows.values().next().unwrap().answered);

    with_sink(|out| feed(out, &mut s, &reason));
    finish(&mut s.counts, 2, false);
    let (revision, sums) = &s.counts[0].units[&10];
    assert_eq!(*revision, before.0);
    assert!(!s.counts[0].changed(2));
    assert_eq!(json!(sums.cache), json!([["model_changed", 1, 7, 0]]));
    assert_eq!(sums.head, before.1.head);
    assert_eq!(sums.windows, before.1.windows);
    assert_eq!(sums.tools, before.1.tools);

    // Force another visit to the updated shard, as for an unrelated owed day.
    rewrite_scope(&mut e, SCOPE, &s);
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 1);
    assert!(!e.index.owed_windows.contains(SCOPE));

    // A copied start followed by an owned continuation has no plain request.
    let (mut index, mut s) = enabled();
    with_sink(|out| {
        feed(out, &mut s, &inherited(first));
        feed(out, &mut s, &reason);
        resume(&mut index, &mut s, 1);
        assert!(s.counts[0].units.is_empty());
        let mut next = change("b", "unused", 0);
        next["message"]["diagnostics"] = Value::Null;
        feed(out, &mut s, &next);
    });
    finish(&mut s.counts, 2, false);
    assert_eq!(
        json!(s.counts[0].units[&10].1.cache),
        json!([["model_changed", 1, 7, 0]])
    );
}

#[test]
fn stale_hint_keeps_late_diagnostic_owed_until_fresh_retry() {
    let (_, mut s) = enabled();
    let reason = change("late", "model_changed", 7);
    let mut first = reason.clone();
    first["message"]["diagnostics"] = Value::Null;
    with_sink(|out| feed(out, &mut s, &first));
    let mut s = save(&mut s, 1, 30);
    let mut e = Example::new(|_| {});
    rewrite_scope(&mut e, SCOPE, &s);
    let rich = Hint {
        skills_cache: true,
        ..hint("a", 12)
    };
    e.relay.live = Some(rich.clone());
    e.run(false);
    let first = &e.relay.bodies[0]["units"][0];
    assert_eq!(first["cache_changes"], json!([]));
    let revision = first["revision"].as_u64().unwrap();
    assert!(e.ack().windows.values().next().unwrap().skills_cache);

    // Reload the saved settings without a fresh hint, then finish the same reply.
    e.relay.live = None;
    e.pass(true);
    assert!(!e.index.gate.fresh_hint && e.index.gate.current.skills_cache);
    e.index
        .begin_counts(&mut s, Mode::Forward, 30, 60, None, 2, 101)
        .unwrap();
    with_sink(|out| feed(out, &mut s, &reason));
    let s = save(&mut s, 2, 60);
    assert!(s.counts[0].changed(2));
    rewrite_scope(&mut e, SCOPE, &s);
    assert_eq!(e.run(false).windows["fenced"], 1);
    assert_eq!(e.relay.bodies.len(), 1);
    assert!(e.index.owed_windows.contains(SCOPE));

    e.relay.live = Some(rich);
    e.run(false);
    let updated = &e.relay.bodies[1]["units"][0];
    assert!(updated["revision"].as_u64().unwrap() > revision);
    assert_eq!(
        updated["cache_changes"],
        json!([["model_changed", 1, 7, 0]])
    );
    assert!(!e.index.owed_windows.contains(SCOPE));
}

#[test]
fn failed_hint_holds_rich_retry_at_reserved_revision() {
    let mut e = Example::new(|_| {});
    let rich = Hint {
        skills_cache: true,
        ..hint("a", 12)
    };
    e.relay.live = Some(rich.clone());
    e.relay.status = 500;
    e.run(false);
    let path = scope_path(&e.dir, SOURCE, SCOPE).with_extension("committed");
    let reserved = read_json::<u64>(&path).unwrap().unwrap();
    assert_eq!(e.relay.bodies[0]["units"][0]["revision"], reserved);
    assert_eq!(e.relay.bodies[0]["units"][0]["cache_changes"], json!([]));
    assert!(e.ack().windows.is_empty());

    e.relay.live = None;
    e.relay.status = 200;
    assert_eq!(e.run(false).windows["fenced"], 1);
    assert_eq!(e.relay.bodies.len(), 1);
    assert!(e.index.owed_windows.contains(SCOPE));
    assert_eq!(read_json::<u64>(&path).unwrap(), Some(reserved));

    e.relay.live = Some(rich);
    e.run(false);
    marker::assert_retry(&e.relay.bodies[0], &e.relay.bodies[1]);
}

#[test]
fn flag_loss_rebuilds_rich_retry_merging_names() {
    let mut e = Example::new(|r| {
        let sums = &mut r.units.get_mut(&10).unwrap().1;
        *sums = rows(2, 1);
        for ((k, _, _), tool) in sums.windows[0]
            .1
            .iter_mut()
            .zip(["Skill/review", "Skill/demo"])
        {
            k.0 = "skill_file".into();
            k.1 = Some(tool.into());
        }
    });
    e.relay.live = Some(Hint {
        skills_cache: true,
        ..hint("a", 12)
    });
    e.relay.status = 500;
    e.run(false);
    assert!(e.ack().windows.is_empty());
    let rich = &e.relay.bodies[0]["units"][0];
    let revision = rich["revision"].as_u64().unwrap();
    let marker = scope_path(&e.dir, SOURCE, SCOPE).with_extension("committed");
    assert_eq!(read_json::<u64>(&marker).unwrap(), Some(revision));
    assert_eq!(rich["cache_changes"], json!([]));
    assert_eq!(rich["rows"].as_array().unwrap().len(), 2);
    e.relay.status = 200;
    e.relay.live = Some(hint("a", 12));
    let stats = e.run(false);
    assert!(!stats.windows.contains_key("refused"));
    let ack = e.ack();
    let receipt = ack.windows.values().next().unwrap();
    assert!(receipt.answered && !receipt.skills_cache && receipt.frozen.is_empty());
    let plain = &e.relay.bodies[1]["units"][0];
    assert!(plain["revision"].as_u64().unwrap() > revision);
    assert!(plain.get("cache_changes").is_none());
    assert_eq!(plain["rows"].as_array().unwrap().len(), 1);
    assert_eq!(plain["rows"][0][1], "Skill");
    assert_eq!(plain["rows"][0][5], 2);

    // Dropping the hint only changes the projection. Re-open the saved shard.
    let path = scope_path(&e.dir, SOURCE, SCOPE);
    let mut scope = crate::context_composition::v2::scope::load_scope(&path, SOURCE, SCOPE)
        .unwrap()
        .unwrap();
    scope.load_shard(&path, shard_id(KEY)).unwrap();
    let saved = &scope.files[KEY].parse.counts[0].units[&10].1;
    assert_eq!(cells(saved, "skill_file", "Skill/review")[0], 1);
    assert_eq!(cells(saved, "skill_file", "Skill/demo")[0], 1);
    assert_eq!(
        wire(saved, true, true)[0]["rows"].as_array().unwrap().len(),
        2
    );
}

#[test]
fn state_loss_on_rollback() {
    // Simulate the generation boundary by draining the old units.
    let (mut index, mut s) = enabled();
    let lines = [
        change("a", "model_changed", 1),
        change("b", "model_changed", 2),
    ];
    let repeated = [lines.as_slice(), lines.as_slice()].concat();
    parity(&repeated, json!([["model_changed", 2, 3, 0]]));
    let expected = resolved(&repeated, 0);
    with_sink(|out| {
        for v in &lines {
            feed(out, &mut s, v);
        }
        resume(&mut index, &mut s, 1);
        let mut saved = json!(StoredParse::from_state(&s));
        saved.as_object_mut().unwrap().remove("cache_counted");
        let mut old = serde_json::from_value::<StoredParse>(saved)
            .unwrap()
            .into_state()
            .unwrap();
        index
            .begin_counts(&mut old, Mode::Forward, 1, 2, None, 2, 101)
            .unwrap();
        for state in [&mut s, &mut old] {
            state.counts[0].units.clear();
            state.counts[0].generation += 1;
            for v in &lines {
                feed(out, state, v);
            }
            finish(&mut state.counts, 3, false);
        }
        assert!(s.counts[0].units[&10].1.cache.is_empty());
        assert_eq!(
            json!(old.counts[0].units[&10].1.cache),
            json!([["model_changed", 2, 3, 0]])
        );
        assert_eq!(old.cache_counted, s.cache_counted);
        assert_eq!(
            s.cache_counted,
            expected
                .into_iter()
                .map(|(_, key)| key.unwrap())
                .collect::<std::collections::BTreeSet<_>>()
        );
        index.gate.erased_all_through = index.gate.epoch;
        let mut parsed = StoredParse::from_state(&s);
        assert!(index.gate.erase_parse(&mut parsed));
        assert!(parsed.cache_counted.is_empty() && parsed.counts.is_empty());
    });
}

#[test]
fn sender_persists_erase_even_without_a_label_change() {
    let mut e = Example::new(|_| {});
    let (_, mut s) = enabled();
    with_sink(|out| feed(out, &mut s, &numberless()));
    let s = save(&mut s, 1, 30);
    assert_eq!(s.cache_numberless.len(), 1);
    rewrite_scope(&mut e, SCOPE, &s);
    discarding_logout(&e.dir);
    let (stats, _) = e.execute(false, Some(true));
    assert!(stats.session_writes.session_shards > 0);
    assert!(e.relay.bodies.is_empty());
    let path = scope_path(&e.dir, SOURCE, SCOPE);
    let mut scope = crate::context_composition::v2::scope::load_scope(&path, SOURCE, SCOPE)
        .unwrap()
        .unwrap();
    scope.load_shard(&path, shard_id(KEY)).unwrap();
    let saved = &scope.files[KEY].parse;
    assert!(saved.counts.is_empty());
    assert!(saved.cache_counted.is_empty() && saved.cache_numberless.is_empty());
}

#[test]
fn partial_erase_discards_keys_on_read_repair_restart_and_idle_prune() {
    let (mut index, mut s) = enabled();
    with_sink(|out| feed(out, &mut s, &numberless()));
    assert_eq!(s.cache_numberless.len(), 1);
    s.skill_links.insert("x".into(), "Skill/demo".into());
    let mut other = s.counts[0].clone();
    other.epoch += 1;
    s.counts.push(other);
    let mut cp: Checkpoint =
        serde_json::from_slice(&serde_json::to_vec(&checkpoint(&s)).unwrap()).unwrap();
    index.gate.erased_all_through = index.gate.epoch;
    assert!(index.gate.erase_parse(&mut cp.parse));
    assert_eq!(cp.parse.counts.len(), 1);
    assert!(cp.parse.cache_numberless.is_empty());
    assert!(cp.parse.restart_state().cache_counted.is_empty());
    let forward = cp.parse.clone().into_state().unwrap();
    assert!(forward.cache_counted.is_empty() && forward.skill_links.is_empty());
    let mut full = ParseState::default();
    cp.parse.clone().carry_counts(&mut full);
    assert!(full.cache_counted.is_empty());
    cp.prune(0);
    assert!(cp.parse.cache_counted.is_empty() && cp.parse.skill_links.is_empty());
}

#[test]
fn restoring_the_counts_restores_only_the_corresponding_keys() {
    let (_, mut prior) = enabled();
    with_sink(|out| feed(out, &mut prior, &numberless()));
    let mut later = prior.clone();
    with_sink(|out| {
        feed(out, &mut later, &change("a", "messages_changed", 500));
        feed(out, &mut later, &change("b", "tools_changed", 1));
    });
    assert!(later.cache_numberless.is_empty());
    later.skill_links.insert("x".into(), "Skill/demo".into());
    let mut saved = StoredParse::from_state(&later);
    saved.restore_counts(StoredParse::from_state(&prior));
    assert_eq!(saved.cache_counted, prior.cache_counted);
    assert_eq!(saved.cache_numberless, prior.cache_numberless);
    assert!(saved.skill_links.is_empty());
}

#[test]
fn previous_nested_shapes_load_named_rows_and_withhold_them() {
    #[derive(Deserialize)]
    struct PreviousDay {
        head: [u64; 9],
        windows: Vec<(i64, crate::context_counter::WindowRows)>,
    }
    #[derive(Deserialize)]
    struct PreviousRecord {
        window: Window,
        units: BTreeMap<i32, (u64, PreviousDay)>,
    }
    let (_, mut s) = enabled();
    with_sink(|out| {
        for line in [
            call("a", "demo"),
            result("a"),
            body("a"),
            change("b", "model_changed", 1),
        ] {
            feed(out, &mut s, &line);
        }
    });
    finish(&mut s.counts, 2, false);
    let saved = json!(s.counts[0]);
    let previous: PreviousRecord = serde_json::from_value(saved).unwrap();
    assert!(json!(previous.window).to_string().contains("Skill/demo"));
    let day = &previous.units[&10].1;
    assert_eq!(day.head[0], 2);
    assert!(day
        .windows
        .iter()
        .flat_map(|(_, rows)| rows)
        .any(|(key, _, _)| {
            key.1.as_deref() == Some("Skill/demo")
                && withheld_window_tool(key.1.as_deref().unwrap()) == "other"
        }));
}

/// [privacy] Tools, skills and files whose name holds the shape of a key take
/// the shared name of a hidden one. No amount changes.
#[test]
fn names_with_a_key_shape_are_hidden_and_every_amount_stays() {
    use crate::composition_kinds::names::masked;
    // Made here, so that the repository holds no such text.
    let front = format!("{}p_{}", "gh", "kV7q".repeat(2));
    let shaped = format!("{front}{}", "kV7q".repeat(3));
    let skill = format!("Skill/{shaped}");
    let across = format!("{front}/{}", "kV7q".repeat(2));
    let listed = format!("docs/{shaped}");
    let day = |names: [&str; 5], files: Vec<crate::context_counter::FileRow>| {
        let mut sums = rows(5, 1);
        for ((key, _, _), name) in sums.windows[0].1.iter_mut().zip(names) {
            if name.starts_with("Skill") {
                key.0 = "skill_file".into();
            }
            key.1 = Some(name.into());
        }
        sums.tools = (names.iter().zip(1..))
            .map(|(name, n)| (Box::from(*name), 10 * n, n))
            .collect();
        sums.files = Some(files);
        sums
    };
    // As a request is made: what has no path is folded by type.
    let sent = |sums: &DaySums| {
        let mut sums = projected_sums(sums, true, false, true);
        let mut piece = Piece {
            envelope: json!({"rows":[]}),
            rows: Vec::new(),
            growth: 0,
            expanded: 0,
        };
        Receipt {
            file_reads: true,
            instruction_paths: true,
            ..Default::default()
        }
        .fit_files(&mut piece, &mut sums, true);
        sums
    };
    let file = |path: Option<String>, reads, tokens| {
        (path.map(Into::into), Some("rs".into()), reads, tokens)
    };
    let read = file(Some("src/lib.rs".to_string()), 1, 400);
    let hidden = sent(&day(
        ["docs/list", &shaped, &listed, &across, &skill],
        vec![
            read.clone(),
            file(Some(format!("src/{shaped}.rs")), 2, 900),
            file(Some(format!("{shaped}/main.rs")), 3, 700),
            file(None, 4, 50),
        ],
    ));
    let words = [&*shaped, &*listed, &*across].map(masked);
    let expected = sent(&day(
        ["docs/list", &words[0], &words[1], &words[2], "Skill"],
        vec![read, file(None, 9, 1650)],
    ));
    assert_eq!(hidden.windows, expected.windows);
    assert_eq!(hidden.files, expected.files);
    let total = |sums: &DaySums| -> (u64, u64) {
        (sums.tools.iter()).fold((0, 0), |sum, row| (sum.0 + row.1, sum.1 + row.2))
    };
    assert_eq!(total(&hidden), (150, 15));
    for text in [&shaped, &front] {
        assert!(
            !format!("{:?}{:?}{:?}", hidden.windows, hidden.tools, hidden.files).contains(text)
        );
    }
}
