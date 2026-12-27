//! The same transcript lines through ordinary units and billed item counts.
use super::super::*;
use crate::context_composition::v2::{checkpoint::CopiedMode, claude, codex, replay::ReplayWatch};
use crate::snapshots::claude_request_money::e2::cache_oracle as money;

const SESSION: &str = "0199f7a0-0000-7000-8000-00000000c0de";
const POST: &str = "2026-10-18T10:00:00Z";

struct Case {
    name: &'static str,
    source: Source,
    lines: Vec<Value>,
}

fn assistant(id: &str, time: &str, read: u64, write: u64, output: u64) -> Value {
    let mut line = money::change(0);
    line["timestamp"] = json!(format!("2026-08-02T{time}Z"));
    line["requestId"] = json!(id);
    line["message"] = json!({"id":id,"model":"claude-haiku-4-5","stop_reason":"end_turn",
        "usage":{"input_tokens":0,"cache_read_input_tokens":read,
            "cache_creation_input_tokens":write,"output_tokens":output}});
    line
}

fn cases() -> Vec<Case> {
    let a = assistant("a", "10:00:00", 0, 100, 5);
    let b = assistant("b", "10:00:10", 100, 10, 3);
    let mut same = b.clone();
    same["message"]["id"] = json!("a");
    let tool = json!({"type":"user","timestamp":"2026-08-02T10:00:01Z",
        "message":{"content":[{"type":"tool_result","tool_use_id":"x","content":"ok"}]}});
    let start = assistant("a", "10:00:00", 0, 100, 0);
    let mut first = assistant("a", "10:00:00", 0, 100, 100);
    first["message"]["stop_reason"] = Value::Null;
    first["message"]["content"] = json!([{"type":"text","text":"a short answer"}]);
    let mut last = assistant("a", "10:00:01", 0, 100, 100);
    last["message"]["usage"]["reasoning_output_tokens"] = json!(60);
    let mut down = first.clone();
    down["message"]["usage"]["reasoning_output_tokens"] = json!(60);
    // Lines of one reply written again with lower numbers, at their own times.
    let mut early = assistant("a", "10:00:00", 0, 100, 40);
    early["message"]["stop_reason"] = Value::Null;
    let plain = assistant("a", "10:00:01", 0, 100, 100);
    let mut midnight = assistant("a", "23:59:58", 0, 100, 9);
    midnight["message"]["stop_reason"] = Value::Null;
    let mut next = assistant("a", "00:00:02", 0, 100, 9);
    next["timestamp"] = json!("2026-08-03T00:00:02Z");
    let mut replay = vec![a.clone(), b.clone(), assistant("c", "12:00:00", 110, 0, 1)];
    for _ in 0..12 {
        replay.extend([a.clone(), b.clone()]);
    }
    let claude = |name, lines| Case {
        name,
        source: Source::Claude,
        lines,
    };
    let mut cases = vec![
        claude(
            "order",
            vec![
                start.clone(),
                tool,
                assistant("b", "10:00:10", 100, 20, 0),
                start,
                assistant("c", "10:00:20", 120, 0, 0),
            ],
        ),
        claude("repeat", vec![a.clone(), b, a.clone()]),
        claude("pair", vec![a.clone(), same]),
        claude(
            "user clock",
            vec![
                a.clone(),
                json!({"type":"user","timestamp":"2026-08-02T12:00:00Z"}),
                assistant("b", "10:30:00", 100, 10, 3),
            ],
        ),
        claude(
            "older",
            vec![
                assistant("a", "12:00:00", 0, 100, 5),
                assistant("b", "11:00:00", 100, 10, 3),
            ],
        ),
        claude("late", vec![first.clone(), last.clone()]),
        claude(
            "rewritten",
            vec![first.clone(), last.clone(), plain.clone()],
        ),
        claude(
            "rewritten early",
            vec![first.clone(), last.clone(), early, plain.clone()],
        ),
        claude(
            "rewritten later",
            vec![
                first.clone(),
                last,
                assistant("b", "10:00:10", 100, 10, 3),
                plain.clone(),
            ],
        ),
        claude("rewritten open", vec![down.clone(), first]),
        claude(
            "disagree",
            vec![down.clone(), assistant("a", "10:00:00", 0, 100, 120)],
        ),
        claude("decrease", vec![down, plain]),
        claude(
            "synthetic",
            vec![
                a.clone(),
                json!({"type":"assistant","message":{"model":"<synthetic>","id":"s"}}),
                a,
            ],
        ),
        claude("midnight", vec![midnight, next]),
        claude(
            "birth",
            vec![
                assistant("x", "07:00:00", 0, 100, 5),
                assistant("y", "07:00:29.900", 100, 10, 3),
                assistant("z", "07:00:31.500", 110, 1, 1),
            ],
        ),
        claude("long replay", replay),
    ];
    cases.extend(codex_cases());
    cases
}

fn codex_cases() -> Vec<Case> {
    let event =
        |kind| json!({"timestamp":POST,"type":"event_msg","payload":{"type":kind,"turn_id":"1"}});
    let native = |id, input, cached, output, reasoning, total_in, total_out, total_thinking| {
        let tokens = |i: u64, o: u64, t| {
            json!({"input_tokens":i,"cached_input_tokens":cached,
            "output_tokens":o,"reasoning_output_tokens":t,"total_tokens":i+o})
        };
        json!({"timestamp":POST,"type":"token_usage_record","payload":{"thread_id":SESSION,
            "turn_id":"1","response_id":id,"usage":tokens(input,output,reasoning),
            "thread_token_usage":tokens(total_in,total_out,total_thinking)}})
    };
    let one = native("a", 226675, 225408, 1143, 399, 226675, 1143, 399);
    let mut compact = native("b", 50000, 0, 9000, 0, 276675, 10143, 399);
    let mut last = native("c", 228308, 0, 782, 201, 504983, 10925, 600);
    for line in [&mut compact, &mut last] {
        line["payload"]["thread_token_usage"]["cached_input_tokens"] = json!(225408);
    }
    let mut cold = native("c", 250, 0, 0, 0, 750, 0, 0);
    cold["payload"]["thread_token_usage"]["cached_input_tokens"] = json!(200);
    let mut other = one.clone();
    other["payload"]["thread_id"] = json!("other");
    let mut missing = one.clone();
    missing["payload"]["usage"]
        .as_object_mut()
        .unwrap()
        .remove("reasoning_output_tokens");
    let mut outside = one.clone();
    outside["payload"]["turn_id"] = json!("2");
    let codex = |name, records: Vec<Value>| {
        let mut lines = vec![
            json!({"timestamp":POST,"type":"session_meta","payload":{"id":SESSION,"timestamp":POST,"source":"cli"}}),
            event("task_started"),
            json!({"timestamp":POST,"type":"turn_context","payload":{"turn_id":"1","model":"gpt-5.6-sol"}}),
        ];
        lines.extend(records);
        Case {
            name,
            source: Source::Codex,
            lines,
        }
    };
    let mut inside = codex("inside", vec![one.clone()]);
    inside.lines.remove(1);
    vec![
        codex(
            "restated",
            vec![one.clone(), compact.clone(), compact, last],
        ),
        codex("thread", vec![other]),
        codex("missing", vec![missing]),
        codex("outside", vec![outside]),
        codex(
            "closed",
            vec![event("task_complete"), event("task_started"), one],
        ),
        codex(
            "overlap",
            vec![
                native("a", 200000, 0, 0, 0, 200000, 0, 0),
                native("b", 300000, 0, 0, 0, 400000, 0, 0),
            ],
        ),
        inside,
        codex(
            "cold and smaller",
            vec![
                native("a", 200, 0, 0, 0, 200, 0, 0),
                native("b", 300, 200, 0, 0, 500, 0, 0),
                cold,
            ],
        ),
    ]
}

fn read(case: &Case, cuts: bool) -> Record {
    let birth = money::birth() + if case.name == "birth" { 30 } else { 0 };
    read_from(case, cuts, birth)
}

fn read_from(case: &Case, cuts: bool, birth: i64) -> Record {
    let (mut index, mut state) = enabled();
    state.session = SESSION.into();
    state.copied = CopiedMode::Own;
    state.counts[0].generation = 1;
    index
        .gate
        .latest
        .insert("a".into(), 21000 * 86_400_000_000_000);
    index
        .begin_counts(&mut state, Mode::Forward, 0, 30, None, 1, 100)
        .unwrap();
    with_sink(|out| {
        let mut bytes = Vec::new();
        for line in &case.lines {
            state.own_from = Some(birth * 1000);
            out.copied_before = Some(birth - 60);
            let line = line.to_string();
            match case.source {
                Source::Claude => claude::handle_line(out, &mut state, line.as_bytes()),
                Source::Codex => codex::handle_line(out, &mut state, line.as_bytes()),
            }
            if cuts {
                bytes.extend_from_slice(line.as_bytes());
                bytes.push(b'\n');
                let offset = bytes.len() as u64;
                state = save(&mut state, offset, offset);
                index
                    .begin_counts(
                        &mut state,
                        Mode::Forward,
                        offset,
                        offset + 1,
                        None,
                        offset + 1,
                        100,
                    )
                    .unwrap();
                let start = bytes.len().saturating_sub(4096);
                out.replay = ReplayWatch::from_tail(&bytes[start..], start == 0);
            }
        }
        assert_eq!(out.stats.bad_lines, 0);
    });
    finish(&mut state.counts, 100, true);
    state.counts.remove(0)
}

#[test]
fn ordinary_unit_bytes_include_growth_at_compaction() {
    let (_, state) = counted();
    let bytes = |day: &DaySums| {
        let mut receipt = Receipt {
            revision: 1,
            ..Default::default()
        };
        receipt.freeze(&state.counts[0], day, KEY, &info()).unwrap();
        assert_eq!(receipt.frozen.len(), 1);
        receipt.frozen[0].get().to_owned()
    };
    let mut w = Window::default();
    w.reply_starts(Some(10 * DAY), None);
    w.measured(crate::context_counter::Usage {
        input: Some(1150),
        ..Default::default()
    });
    w.compacted(Some(1200), Some(10 * DAY + 1));
    let expected = DaySums {
        day: 10,
        head: [1, 0, 1, 1150, 1, 1200, 50, 0, 0],
        windows: vec![(
            10 * DAY,
            vec![(
                Key::part("opening"),
                None,
                [0, 1150, 0, 1150, 0, 0, 0, 0, 0, 1150, 0],
            )],
        )],
        ..Default::default()
    };
    assert_eq!(bytes(&w.drain()[0]), bytes(&expected));
}

// Cases added after the bytes below were pinned. The cost comparison covers them.
const UNPINNED: [&str; 6] = [
    "rewritten",
    "rewritten early",
    "rewritten later",
    "rewritten open",
    "disagree",
    "cold and smaller",
];

#[test]
fn ordinary_unit_bytes() {
    let mut hashes = Vec::new();
    for case in cases() {
        if UNPINNED.contains(&case.name) {
            continue;
        }
        let record = read(&case, false);
        let mut bytes = Vec::new();
        for (_, day) in record.units.values() {
            if day.head == [0; 9] && day.windows.is_empty() && day.tools.is_empty() {
                continue;
            }
            let mut receipt = Receipt {
                revision: 1,
                claude: matches!(case.source, Source::Claude),
                ..Default::default()
            };
            receipt.freeze(&record, day, KEY, &info()).unwrap();
            for piece in receipt.frozen {
                bytes.extend_from_slice(piece.get().as_bytes());
            }
        }
        assert!(!bytes.is_empty(), "{}", case.name);
        hashes.push((case.name, crate::hex::sha256_lower(&bytes)));
    }
    // The same cases on the counter before the rules changed, from its test run.
    let expected: &[(&str, &str)] = &[
        (
            "order",
            "303e8b968f121d5e08a0b163bdc9efa487e06cc50c25e369eab2b3e0e07d4ac3",
        ),
        (
            "repeat",
            "49bad8a745f16129d376cfd5b61413e7c7f98d2720e4ea33ed104e52b2cf0826",
        ),
        (
            "pair",
            "637710c9a43c5b54379119e73f349ca5dae85cf5f82a3595af97f4358601434d",
        ),
        (
            "user clock",
            "0d9ca35b6fd4c5ef43976a96caa5521c8abd1e22992cd44aa14b829c58d86767",
        ),
        (
            "older",
            "2612dc6c30804f0cf858386cce55ae13b7d9ce17532995e6238ff51125a3af82",
        ),
        (
            "late",
            "f76a317040eb17d1b8d5a29b997db048ebab60b96f4865d375ada394b028cd47",
        ),
        (
            "decrease",
            "f76a317040eb17d1b8d5a29b997db048ebab60b96f4865d375ada394b028cd47",
        ),
        (
            "synthetic",
            "85567e5b12d17fa05c55bd26bbe0a246e7c60f71d968d8ac3bab27a38bcceb3f",
        ),
        (
            "midnight",
            "7d69d3d932581878db94bf05c5e246c5f42372c9ffe7d178fb3c695e4f00e122",
        ),
        (
            "birth",
            "b873b1f0ed31f69c53b709db204f5bf89e509ba247220e2c0d65f9a36165ded1",
        ),
        (
            "long replay",
            "695b529a9561412a309fe68e245c4a4ea6d90d660601406b090275e8d7280c9d",
        ),
        (
            "restated",
            "e1ee9cf4798762c03d4ef4ff753858d042617a3fc7350712483a7160a715ed06",
        ),
        (
            "thread",
            "77e2698997509236e7e0756f485d4f0c4535d4212ffbef3ccc5adf1a059ee576",
        ),
        (
            "missing",
            "77e2698997509236e7e0756f485d4f0c4535d4212ffbef3ccc5adf1a059ee576",
        ),
        (
            "outside",
            "77e2698997509236e7e0756f485d4f0c4535d4212ffbef3ccc5adf1a059ee576",
        ),
        (
            "closed",
            "77e2698997509236e7e0756f485d4f0c4535d4212ffbef3ccc5adf1a059ee576",
        ),
        (
            "overlap",
            "a134237bda9d544ff06832435c9d89e873169a50d737f94f4c4dd3e0d5fafb72",
        ),
        (
            "inside",
            "77e2698997509236e7e0756f485d4f0c4535d4212ffbef3ccc5adf1a059ee576",
        ),
    ];
    assert_eq!(
        hashes
            .iter()
            .map(|(name, hash)| (*name, hash.as_str()))
            .collect::<Vec<_>>(),
        expected
    );
}

type Totals = BTreeMap<(String, String), [u64; 5]>;

fn add(totals: &mut Totals, date: &str, model: &str, cells: [u64; 5]) {
    if cells != [0; 5] {
        let entry = totals
            .entry((date[..10].to_owned(), model.to_owned()))
            .or_default();
        for (sum, n) in entry.iter_mut().zip(cells) {
            *sum += n;
        }
    }
}

fn item_totals(record: &Record) -> Totals {
    let mut totals = Totals::new();
    for (&day, (_, sums)) in &record.units {
        let date = OffsetDateTime::from_unix_timestamp(i64::from(day) * 86400)
            .unwrap()
            .date()
            .to_string();
        for (_, rows) in &sums.types {
            for (_, model, counts) in rows {
                add(&mut totals, &date, model.as_deref().unwrap(), *counts);
            }
        }
    }
    totals
}

fn claude_cost(items: &[crate::snapshots::SnapshotItem]) -> Totals {
    let mut totals = Totals::new();
    for item in items {
        let entity = &item.claude_money.as_ref().unwrap().entity;
        assert!(!entity.held);
        for (((bucket, model, _), _, _), grain) in &entity.grains {
            let t = &grain.tokens;
            add(
                &mut totals,
                bucket,
                model,
                [t.cache_read, t.cache_1h, t.cache_5m, t.input, t.output],
            );
        }
    }
    totals
}

fn codex_cost(lines: &[Value]) -> Totals {
    let mut totals = Totals::new();
    if let Some(item) = crate::snapshots::codex_billed_item(lines) {
        for bucket in item.usage_buckets {
            for row in bucket.model_usage {
                let read = row.cache_read_tokens;
                let write = row.cache_creation_5m_tokens;
                add(
                    &mut totals,
                    &bucket.bucket_start,
                    &row.model,
                    [
                        read,
                        0,
                        write,
                        row.input_tokens - read - write,
                        row.output_tokens,
                    ],
                );
            }
        }
    }
    totals
}

#[test]
fn billed_requests_match_cost_per_day_model_and_type_across_restores() {
    for case in cases() {
        let record = read(&case, false);
        let actual = item_totals(&record);
        assert_eq!(
            actual,
            item_totals(&read(&case, true)),
            "{} after restore",
            case.name
        );
        let mut cost = match case.source {
            Source::Claude if case.name == "birth" => {
                assert_eq!(record.units.values().next().unwrap().1.head[0], 3);
                assert_eq!(
                    actual.values().copied().collect::<Vec<_>>(),
                    [[110, 0, 1, 0, 1]]
                );
                continue;
            }
            Source::Claude => claude_cost(&money::billed_items(&case.lines, None)),
            Source::Codex => codex_cost(&case.lines),
        };
        let day = &record.units.values().next().unwrap().1;
        let rows = || day.types.iter().flat_map(|(_, rows)| rows);
        let part = |name: &str| rows().find(|(key, _, _)| key.0.as_ref() == name).unwrap().2;
        match case.name {
            "order" => {
                assert_eq!(part("opening"), [200, 0, 100, 0, 0]);
                assert!(rows()
                    .any(|(key, _, t)| key.0.as_ref() != "not_placed" && *t == [20, 0, 20, 0, 0]));
            }
            "pair" => {
                assert_eq!(day.head[0], 1);
                assert_eq!(part("not_placed"), [0, 0, 10, 0, 0]);
            }
            "user clock" => assert_eq!(day.head[8], 1),
            // The last request is smaller and read nothing from the cache.
            "cold and smaller" => {
                assert_eq!(part("opening"), [200, 0, 0, 400, 0]);
                let restored = read(&case, true);
                assert_eq!(restored.units.values().next().unwrap().1.types, day.types);
            }
            "older" => {
                assert_eq!(cost.len(), 1);
                let full = cost.values_mut().next().unwrap();
                assert_eq!(*full, [100, 0, 110, 0, 8]);
                *full = [0, 0, 100, 0, 5];
            }
            "late" | "rewritten" | "rewritten early" | "rewritten open" => {
                assert_eq!(part("thinking")[4], 60);
                assert_eq!(part("reply_text")[4], 40);
            }
            "midnight" => {
                assert_eq!(day.head[0], 1);
                assert!(day.types.is_empty());
                assert_eq!(actual.keys().next().unwrap().0, "2026-08-03");
            }
            "restated" => assert_eq!(
                cost.values().copied().collect::<Vec<_>>(),
                [[225408, 0, 0, 279575, 10925]]
            ),
            "overlap" => {
                assert_eq!(cost.len(), 1);
                let full = cost.values_mut().next().unwrap();
                assert_eq!(*full, [0, 0, 0, 400000, 0]);
                *full = [0, 0, 0, 200000, 0];
            }
            "thread" | "missing" | "outside" | "closed" | "inside" | "decrease" | "disagree" => {
                assert!(actual.is_empty())
            }
            "rewritten later" => assert_eq!(
                actual.values().copied().collect::<Vec<_>>(),
                [[100, 0, 110, 0, 103]]
            ),
            "synthetic" => assert_eq!(
                actual.values().copied().collect::<Vec<_>>(),
                [[0, 0, 100, 0, 5]]
            ),
            "repeat" => assert_eq!(
                actual.values().copied().collect::<Vec<_>>(),
                [[100, 0, 110, 0, 8]]
            ),
            "long replay" => assert_eq!(
                actual.values().copied().collect::<Vec<_>>(),
                [[210, 0, 110, 0, 9]]
            ),
            _ => {}
        }
        assert_eq!(actual, cost, "{}", case.name);
    }
}

#[test]
fn before_birth_counts_one_declined_reply_across_usage_lines() {
    let (_, mut state) = enabled();
    state.own_from = Some((money::birth() + 30) * 1000);
    let mut stats = SourceStats::default();
    with_sink(|out| {
        for time in ["07:00:01", "07:00:02"] {
            let line = assistant("a", time, 0, 100, 5);
            claude::handle_line(out, &mut state, line.to_string().as_bytes());
        }
        stats.lines = *out.stats;
    });
    finish(&mut state.counts, 1, true);
    assert!(item_totals(&state.counts[0]).is_empty());
    assert_eq!(stats.lines.replies_before_birth, 1);
    assert!(stats
        .session_days(Source::Claude)
        .contains(r#""replies_before_birth": 1"#));
}

#[test]
fn copied_replies_are_billed_once_on_the_owning_file() {
    let mut birth = cases().into_iter().find(|c| c.name == "birth").unwrap();
    // The older cache fixtures predate the same-session page proof.
    let first_birth = money::copy_birth();
    for (line, ms) in birth.lines.iter_mut().zip([0, 29900, 31500]) {
        let at = OffsetDateTime::from_unix_timestamp(first_birth).unwrap()
            + time::Duration::milliseconds(ms);
        line["timestamp"] = json!(at.format(&Rfc3339).unwrap());
    }
    for (index, child, expected) in [(0, false, [0, 0, 100, 0, 5]), (1, true, [100, 0, 10, 0, 3])] {
        let parent = Case {
            name: "parent",
            source: Source::Claude,
            lines: vec![birth.lines[index].clone()],
        };
        let mut second = Case {
            name: "birth",
            source: Source::Claude,
            lines: vec![birth.lines[index].clone(), birth.lines[2].clone()],
        };
        if child {
            for line in &mut second.lines {
                line["isSidechain"] = json!(true);
                line["agentId"] = json!("abc");
            }
        }
        let items = money::billed_items(&parent.lines, Some((&second.lines, child)));
        assert_eq!(items.len(), 2);
        let owner = claude_cost(&items[..1]);
        let other = claude_cost(&items[1..]);
        assert_eq!(owner.values().copied().collect::<Vec<_>>(), [expected]);
        assert_eq!(
            other.values().copied().collect::<Vec<_>>(),
            [[110, 0, 1, 0, 1]]
        );
        for cuts in [false, true] {
            let first = read_from(&parent, cuts, first_birth);
            let next = read_from(&second, cuts, first_birth + 30);
            assert_eq!(item_totals(&first), owner);
            assert_eq!(item_totals(&next), other);
            assert_eq!(next.units.values().next().unwrap().1.head[0], 2);
            assert_eq!(next.units.values().next().unwrap().1.wake_ups, Some(vec![]));
        }
    }
}

#[test]
fn quiet_window_survives_fourteen_days_but_never_skipped_bytes() {
    const DAY_SECS: i64 = 86_400;
    let (mut index, mut state) = enabled();
    let line = assistant("a", "10:00:00", 0, 100, 5);
    with_sink(|out| claude::handle_line(out, &mut state, line.to_string().as_bytes()));
    let saved = save(&mut state, 1, 30);
    let mut cp = checkpoint(&saved);
    let mut closed = cp.clone();
    assert!(closed.compact(2));
    assert!(cp.compact_idle(2, 2 * DAY_SECS + 1));
    assert!(cp.parse.counts[0].window.is_some());
    let expected = &closed.parse.counts[0].units;
    assert_eq!(expected.keys().copied().collect::<Vec<_>>(), [13]);
    assert_eq!(&cp.parse.counts[0].units, expected);
    assert!(!cp.compact_idle(3, 14 * DAY_SECS));
    assert_eq!(&cp.parse.counts[0].units, expected);

    // A build that still closes at two days sees the same drained window.
    let bytes = serde_json::to_vec(&cp).unwrap();
    let mut restart: Checkpoint = serde_json::from_slice(&bytes).unwrap();
    assert!(restart.compact(4));
    assert!(restart.parse.counts[0].window.is_none());
    assert_eq!(&restart.parse.counts[0].units, expected);
    let mut resumed = cp.parse.clone().into_state().unwrap();
    index
        .begin_counts(&mut resumed, Mode::Forward, 30, 60, None, 4, 102)
        .unwrap();
    let line = assistant("b", "12:01:00", 100, 10, 3);
    with_sink(|out| claude::handle_line(out, &mut resumed, line.to_string().as_bytes()));
    finish(&mut resumed.counts, 4, true);
    let record = &resumed.counts[0];
    assert_eq!(record.generation, cp.parse.counts[0].generation);
    let day = &record.units.values().next().unwrap().1;
    assert_eq!((day.head[0], day.head[2]), (2, 1));
    assert_eq!(
        json!(day.wake_ups),
        json!([["unknown", "claude-haiku-4-5", [1, 100, 0, 10, 0]]])
    );
    assert_eq!(
        item_totals(record).values().copied().collect::<Vec<_>>(),
        [[100, 0, 110, 0, 8]]
    );

    assert!(cp.compact_idle(5, 14 * DAY_SECS + 1));
    assert!(cp.parse.counts[0].window.is_none());
    assert_eq!(&cp.parse.counts[0].units, expected);
    assert!(!cp.compact_idle(6, 15 * DAY_SECS));
    let mut resumed = cp.parse.into_state().unwrap();
    index
        .begin_counts(&mut resumed, Mode::Forward, 30, 60, None, 7, 103)
        .unwrap();
    with_sink(|out| {
        out.compacted(&mut resumed, false, None, None);
        claude::handle_line(out, &mut resumed, line.to_string().as_bytes());
    });
    finish(&mut resumed.counts, 7, true);
    assert!(resumed.counts[0]
        .units
        .values()
        .next()
        .unwrap()
        .1
        .wake_ups
        .is_none());
}

#[test]
fn wake_inputs_match_the_charge_on_its_own_day() {
    let first = assistant("a", "22:59:59", 0, 100, 5);
    let mut next = assistant("b", "00:00:00", 90, 30, 7);
    next["timestamp"] = json!("2026-08-03T00:00:00Z");
    next["message"]["usage"]["input_tokens"] = json!(8);
    next["message"]["usage"]["cache_creation"] = json!({
        "ephemeral_1h_input_tokens": 20, "ephemeral_5m_input_tokens": 10
    });
    let case = Case {
        name: "overnight",
        source: Source::Claude,
        lines: vec![first, next],
    };
    let cost = claude_cost(&money::billed_items(&case.lines, None));
    let [read, hour, short, input, output] = *cost.values().next_back().unwrap();
    assert_eq!([read, hour, short, input, output], [90, 20, 10, 8, 7]);
    for cuts in [false, true] {
        let record = read_from(&case, cuts, money::birth());
        assert_eq!(item_totals(&record), cost);
        let (_, day) = record.units.values().next_back().unwrap();
        assert_eq!(
            json!(day.wake_ups),
            json!([["unknown", "claude-haiku-4-5", [1, read, hour, short, input]]])
        );
    }
}

#[test]
fn claude_arrivals_need_proof_and_count_each_reason_once() {
    let user = json!({"type":"user","origin":{"kind":"human"},"message":{"content":"x"}});
    let reminder = json!([
        {"type":"text","text":"<system-reminder>notice</system-reminder>"},
        {"type":"text","text":"typed text"}
    ]);
    let peer = json!({"type":"attachment","attachment":{"type":"queued_command",
        "commandMode":"prompt","origin":{"kind":"peer"},"prompt":"x"}});
    let notice = |summary: &str| {
        json!({"type":"user",
        "origin":{"kind":"task-notification","producer":"session-task"},
        "message":{"content":format!("<task-notification>\n<task-id>x</task-id>\n<tool-use-id>y</tool-use-id>\n<output-file>z</output-file>\n<status>completed</status>\n<summary>{summary}</summary>\n</task-notification>")}})
    };
    for (reason, arrivals) in [
        ("other_session", vec![peer.clone(), peer.clone()]),
        ("user", vec![user.clone()]),
        (
            "user",
            vec![json!({"type":"user","origin":{"kind":"human"},
            "message":{"content":reminder}})],
        ),
        (
            "unknown",
            vec![json!({"type":"user","humanTurn":true,
            "message":{"content":reminder}})],
        ),
        (
            "user",
            vec![json!({"type":"user","humanTurn":true,"message":{"content":"x"}})],
        ),
        ("several", vec![peer, user]),
        (
            "background_command",
            vec![notice("Background command finished")],
        ),
        ("unknown", vec![notice("Agent finished")]),
        (
            "unknown",
            vec![notice("Agent quoted Background command finished")],
        ),
        (
            "unknown",
            vec![json!({"type":"user","message":{"content":"<cross-session-message>"}})],
        ),
        (
            "unknown",
            vec![json!({"type":"attachment","attachment":{"type":"session_cron_carry"}})],
        ),
    ] {
        let mut lines = vec![assistant("a", "10:00:00", 0, 100, 0)];
        lines.extend(arrivals);
        lines.push(assistant("b", "11:00:00.001", 100, 0, 0));
        let case = Case {
            name: "arrival",
            source: Source::Claude,
            lines,
        };
        let record = read(&case, true);
        let (_, day) = record.units.values().next_back().unwrap();
        assert_eq!(
            json!(day.wake_ups),
            json!([[reason, "claude-haiku-4-5", [1, 100, 0, 0, 0]]])
        );
    }
}

#[test]
fn codex_restatement_does_not_move_the_clock_or_prove_a_reason() {
    let mut case = codex_cases().remove(0);
    assert_eq!(case.name, "restated");
    let n = case.lines.len();
    case.lines[n - 3]["timestamp"] = json!("2026-10-18T10:30:00Z");
    case.lines[n - 2]["timestamp"] = json!("2026-10-18T11:00:00Z");
    case.lines[n - 1]["timestamp"] = json!("2026-10-18T11:30:00.001Z");
    case.lines
        .insert(n - 1, json!({"type":"compacted","payload":{}}));
    case.lines.insert(
        n,
        json!({"type":"response_item","payload":{"type":"message",
        "role":"user","content":[{"type":"input_text","text":"x"}]}}),
    );
    for cuts in [false, true] {
        let record = read(&case, cuts);
        let (_, day) = record.units.values().next_back().unwrap();
        assert_eq!(
            json!(day.wake_ups),
            json!([["unknown", "gpt-5.6-sol", [1, 0, 0, 0, 228308]]])
        );
    }
}

#[test]
fn a_copied_reply_cannot_interrupt_a_pause() {
    let mut copy = assistant("copy", "11:15:00", 0, 50, 0);
    copy["forkedFrom"] = json!({"sessionId":"parent","messageUuid":"copy"});
    let case = Case {
        name: "copy",
        source: Source::Claude,
        lines: vec![
            assistant("a", "10:00:00", 0, 100, 0),
            copy,
            assistant("b", "11:30:00", 100, 0, 0),
        ],
    };
    for cuts in [false, true] {
        let record = read(&case, cuts);
        let (_, day) = record.units.values().next_back().unwrap();
        assert_eq!(
            json!(day.wake_ups),
            json!([["unknown", "claude-haiku-4-5", [1, 100, 0, 0, 0]]])
        );
    }
}

#[test]
fn a_gap_in_codex_usage_withholds_the_table() {
    let mut case = codex_cases().remove(0);
    let last = case.lines.last_mut().unwrap();
    last["timestamp"] = json!("2026-10-18T12:00:00Z");
    let totals = &mut last["payload"]["thread_token_usage"];
    for key in ["input_tokens", "total_tokens"] {
        totals[key] = json!(totals[key].as_u64().unwrap() + 1);
    }
    let record = read(&case, true);
    let (_, day) = record.units.values().next_back().unwrap();
    assert!(day.wake_ups.is_none());
}

#[test]
fn claude_lost_interval_omits_only_the_next_charged_day() {
    let mut declined = assistant("other", "09:00:00", 0, 50, 0);
    declined["message"]["id"] = json!("a");
    let mut without_usage = assistant("b", "12:30:00", 100, 20, 0);
    without_usage["message"]
        .as_object_mut()
        .unwrap()
        .remove("usage");
    for (kind, between) in [
        (
            "cancelled",
            vec![
                assistant("b", "12:30:00", 100, 20, 0).to_string(),
                assistant("b", "12:30:01", 100, 10, 0).to_string(),
            ],
        ),
        ("declined", vec![declined.to_string()]),
        ("no usage", vec![without_usage.to_string()]),
        ("malformed", vec!["{".to_owned()]),
    ] {
        let (_, mut state) = enabled();
        state.counts[0].window.as_mut().unwrap().limit_day(21000);
        with_sink(|out| {
            let first = assistant("a", "10:00:00", 0, 100, 0);
            claude::handle_line(out, &mut state, first.to_string().as_bytes());
            finish(&mut state.counts, 1, false);
            for line in between {
                claude::handle_line(out, &mut state, line.as_bytes());
            }
            assert_eq!(out.stats.bad_lines, u64::from(kind == "malformed"));
            for (id, date) in [("c", "2026-08-03"), ("d", "2026-08-04")] {
                let mut line = assistant(id, "10:00:00", 100, 0, 0);
                line["timestamp"] = json!(format!("{date}T10:00:00Z"));
                claude::handle_line(out, &mut state, line.to_string().as_bytes());
            }
        });
        finish(&mut state.counts, 2, true);
        let record = &state.counts[0];
        let mut receipt = Receipt {
            by_column: true,
            claude: true,
            ..Default::default()
        };
        let units: Vec<Value> = record
            .units
            .values()
            .map(|(_, day)| {
                receipt.freeze(record, day, KEY, &info()).unwrap();
                serde_json::from_str(receipt.frozen[0].get()).unwrap()
            })
            .collect();
        assert_eq!(units.len(), 3, "{kind}");
        assert_eq!(units[0]["wake_ups"], json!([0]), "{kind}");
        assert!(units[1].get("wake_ups").is_none(), "{kind}");
        assert_eq!(
            units[2]["wake_ups"],
            json!([1, "unknown", "claude-haiku-4-5", 1, 100, 0, 0, 0]),
            "{kind}"
        );
    }
}

#[test]
fn claude_keeps_arrivals_for_the_next_distinct_request_key() {
    let mut synthetic = assistant("s", "11:15:00", 0, 80, 0);
    synthetic["message"]["model"] = json!("<synthetic>");
    for kind in ["synthetic", "repeat", "same message"] {
        let first = assistant("a", "10:00:00", 0, 100, 0);
        let mut lines = vec![first.clone()];
        let mut next = assistant("b", "11:30:00", 100, 10, 0);
        if kind == "same message" {
            next["message"]["id"] = json!("a");
        } else {
            // A different message ID makes the repeated line open a reply.
            lines.push(synthetic.clone());
        }
        lines.push(json!({"type":"user","origin":{"kind":"human"},"message":{"content":"x"}}));
        if kind == "repeat" {
            lines.push(first);
        }
        lines.push(next);
        let case = Case {
            name: kind,
            source: Source::Claude,
            lines,
        };
        for cuts in [false, true] {
            let record = read(&case, cuts);
            let (_, day) = record.units.values().next().unwrap();
            assert_eq!(
                json!(day.wake_ups),
                json!([["user", "claude-haiku-4-5", [1, 100, 0, 10, 0]]]),
                "{kind}"
            );
        }
    }
}

#[test]
fn codex_backwards_time_keeps_the_later_clock_across_midnight() {
    let mut case = codex_cases().remove(0);
    let n = case.lines.len();
    case.lines.remove(n - 2); // Remove the restatement.
    case.lines[n - 4]["timestamp"] = json!("2026-10-18T23:50:00Z");
    case.lines[n - 3]["timestamp"] = json!("2026-10-18T22:40:00Z");
    case.lines[n - 2]["timestamp"] = json!("2026-10-19T00:00:00Z");
    let record = read(&case, true);
    let days: Vec<_> = record.units.values().map(|(_, day)| day).collect();
    assert_eq!(days.len(), 2);
    assert!(days[0].wake_ups.is_none());
    assert_eq!(days[1].wake_ups, Some(vec![]));
}

#[test]
fn codex_outside_turn_or_reset_breaks_the_interval() {
    for reset in [false, true] {
        let mut case = codex_cases().remove(0);
        let n = case.lines.len();
        case.lines.remove(n - 2);
        if reset {
            let payload = &mut case.lines[n - 2]["payload"];
            payload["thread_token_usage"] = payload["usage"].clone();
        } else {
            case.lines[n - 3]["payload"]["turn_id"] = json!("2");
        }
        case.lines[n - 2]["timestamp"] = json!("2026-10-19T00:00:00Z");
        let record = read(&case, true);
        let (_, day) = record.units.values().next_back().unwrap();
        assert!(day.wake_ups.is_none());
        assert_eq!(
            *item_totals(&record).values().next_back().unwrap(),
            [0, 0, 0, 228308, 782]
        );
    }
}

#[test]
fn reply_lines_older_than_their_file_are_counted_on_the_pass_line() {
    let (_, mut state) = enabled();
    let mut stats = SourceStats::default();
    with_sink(|out| {
        // The boundary is 2026-08-02T07:00:02Z: one reply line before it, one after.
        out.copied_before = Some(1_785_654_002);
        for time in ["07:00:01", "07:00:03"] {
            let line = assistant("a", time, 0, 100, 5);
            claude::handle_line(out, &mut state, line.to_string().as_bytes());
        }
        stats.lines = *out.stats;
    });
    assert_eq!(stats.lines.reply_lines_older_than_file, 1);
    assert!(stats
        .session_days(Source::Claude)
        .contains(r#""reply_lines_older_than_file": 1"#));
}
